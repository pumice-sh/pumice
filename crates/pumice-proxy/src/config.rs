use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::ProxyError;
use crate::policy::{
    AllowRule, ConnectMode, EgressPolicy, HostPattern, HttpCapabilityRule, PrivateIpPolicy,
};
use crate::sandbox::{SandboxId, SandboxProfile};
use crate::secret::{
    InjectionTargets, PlaceholderMismatchAction, PlaceholderToken, SecretBinding, SecretValue,
    SecretVault,
};
use crate::tls::{
    EphemeralMitmCa, MitmCaConfig, MitmPolicy, RootTrustPolicy, SandboxTlsPolicy,
    UpstreamTlsConfig, UpstreamTlsPolicy, UpstreamTlsRule,
};

const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

const DEFAULT_TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// Resource bounds and timeouts protecting the host proxy against slowloris or memory exhaustion
/// from a compromised guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyLimits {
    /// Maximum allowed HTTP request body size in bytes.
    pub max_request_body_bytes: usize,
    /// Maximum allowed HTTP response body size in bytes.
    pub max_response_body_bytes: usize,
    /// Timeout for dialing upstream TCP sockets.
    pub connect_timeout: Duration,
    /// Timeout for upstream HTTP request/response completion.
    pub request_timeout: Duration,
    /// Idle timeout for a `CONNECT` tunnel before teardown (resets on bidirectional traffic).
    pub tunnel_idle_timeout: Duration,
    /// Maximum concurrent accepted guest connections.
    pub max_concurrent_connections: usize,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            tunnel_idle_timeout: DEFAULT_TUNNEL_IDLE_TIMEOUT,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        }
    }
}

/// Source for loading a host-side secret value without embedding raw credentials in config files.
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretSource {
    /// Read the secret value from a host environment variable.
    Env {
        /// Host environment variable name.
        var: String,
    },
    /// Read the secret value from a host file (trailing `\r`/`\n` trimmed).
    File {
        /// Host filesystem path.
        path: PathBuf,
    },
    /// Inline literal value (intended for ephemeral tests or programmatic callers).
    Literal {
        /// Raw credential string.
        value: String,
    },
}

impl Drop for SecretSource {
    fn drop(&mut self) {
        if let Self::Literal { value } = self {
            value.zeroize();
        }
    }
}

impl std::fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Env { var } => f.debug_struct("Env").field("var", var).finish(),
            Self::File { path } => f.debug_struct("File").field("path", path).finish(),
            Self::Literal { .. } => f
                .debug_struct("Literal")
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

impl SecretSource {
    /// Resolve the secret source into a zeroizing [`SecretValue`].
    ///
    /// # Errors
    /// Returns [`ProxyError::Config`] or [`ProxyError::Secret`] if the env var or file cannot be
    /// read or the resulting secret is invalid.
    pub fn load(&self, secret_name: &str) -> Result<SecretValue, ProxyError> {
        let raw = match self {
            Self::Env { var } => std::env::var(var).map_err(|_| {
                ProxyError::Config(format!(
                    "secret `{secret_name}` references missing host env var `{var}`"
                ))
            })?,
            Self::File { path } => {
                let mut contents = fs::read_to_string(path).map_err(|err| {
                    ProxyError::Config(format!(
                        "secret `{secret_name}` failed to read file `{}`: {err}",
                        path.display()
                    ))
                })?;
                while contents.ends_with(['\r', '\n']) {
                    contents.pop();
                }
                contents
            }
            Self::Literal { value } => value.clone(),
        };
        Ok(SecretValue::try_new(secret_name, raw)?)
    }
}

/// JSON-serializable declaration of a single secret binding.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    /// Logical secret name (e.g. `OPENAI_API_KEY`).
    pub name: String,
    /// Optional explicit placeholder token; auto-generated if omitted.
    #[serde(default)]
    pub placeholder: Option<PlaceholderToken>,
    /// Where to load the real secret value on the host.
    pub source: SecretSource,
    /// Host patterns where this secret may be injected (must be non-empty).
    pub allowed_hosts: Vec<HostPattern>,
    /// Request components where injection is permitted (defaults to headers only).
    #[serde(default)]
    pub targets: InjectionTargets,
    /// Optional HTTP methods where this secret may be injected (empty = all methods).
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    /// Optional URL path prefixes (starting with `/`) where this secret may be injected (empty = all paths).
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
}

/// Declarative Mode 1 HTTP -> HTTPS upstream upgrade mode in [`ProxyTlsFileConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamTlsFileMode {
    /// Disable HTTP -> HTTPS upstream upgrade.
    Disabled,
    /// Upgrade only plain HTTP requests matching `upstream_upgrade_hosts`.
    MatchedHosts,
    /// Upgrade all allowlisted plain HTTP requests to HTTPS (`443` unless overridden in
    /// `upstream_upgrade_hosts`).
    AllAllowlisted,
}

/// JSON-serializable TLS upgrade (Mode 1), custom root CA, and opt-in MITM (Mode 2) settings.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyTlsFileConfig {
    /// Mode 1 upgrade mode (`disabled`, `matched_hosts`, or `all_allowlisted`).
    ///
    /// When omitted, defaults to `matched_hosts` if `upstream_upgrade_hosts` is non-empty, or
    /// `disabled` otherwise.
    #[serde(default)]
    pub upstream_upgrade_mode: Option<UpstreamTlsFileMode>,
    /// Mode 1 host specs (for example `"api.openai.com"` or `"api.example.com:8443"`).
    #[serde(default)]
    pub upstream_upgrade_hosts: Vec<String>,
    /// Upstream server certificate trust policy (defaults to `webpki_and_custom`).
    #[serde(default)]
    pub upstream_root_trust: RootTrustPolicy,
    /// Host paths to PEM root CA files appended to the upstream TLS trust store.
    #[serde(default)]
    pub upstream_ca_certs: Vec<PathBuf>,
    /// Mode 2: generate an ephemeral host-only root CA for opt-in `CONNECT` MITM.
    #[serde(default)]
    pub mitm_enabled: bool,
    /// Mode 2: host/port specs (for example `"api.openai.com:443"`) opted into `CONNECT` MITM.
    #[serde(default)]
    pub mitm_hosts: Vec<String>,
    /// Optional Common Name for the generated ephemeral MITM root CA.
    #[serde(default)]
    pub mitm_ca_common_name: Option<String>,
    /// Optional host path where the generated ephemeral MITM root CA PEM certificate is exported.
    #[serde(default)]
    pub mitm_ca_export_pem_path: Option<PathBuf>,
}

impl ProxyTlsFileConfig {
    fn build_sandbox_tls_policy(&self) -> Result<SandboxTlsPolicy, ProxyError> {
        let mut upgrade_rules = Vec::with_capacity(self.upstream_upgrade_hosts.len());
        for spec in &self.upstream_upgrade_hosts {
            upgrade_rules.push(UpstreamTlsRule::parse_spec(spec)?);
        }

        let upstream_tls = match self.upstream_upgrade_mode {
            None => {
                if upgrade_rules.is_empty() {
                    UpstreamTlsPolicy::Disabled
                } else {
                    UpstreamTlsPolicy::MatchedHosts {
                        rules: upgrade_rules,
                    }
                }
            }
            Some(UpstreamTlsFileMode::Disabled) => {
                if !upgrade_rules.is_empty() {
                    return Err(ProxyError::Config(
                        "tls.upstream_upgrade_hosts cannot be set when tls.upstream_upgrade_mode \
                         is `disabled`"
                            .to_owned(),
                    ));
                }
                UpstreamTlsPolicy::Disabled
            }
            Some(UpstreamTlsFileMode::MatchedHosts) => UpstreamTlsPolicy::MatchedHosts {
                rules: upgrade_rules,
            },
            Some(UpstreamTlsFileMode::AllAllowlisted) => UpstreamTlsPolicy::AllAllowlisted {
                overrides: upgrade_rules,
            },
        };

        if !self.mitm_enabled && !self.mitm_hosts.is_empty() {
            return Err(ProxyError::Config(
                "tls.mitm_hosts requires tls.mitm_enabled = true".to_owned(),
            ));
        }
        if !self.mitm_enabled && self.mitm_ca_export_pem_path.is_some() {
            return Err(ProxyError::Config(
                "tls.mitm_ca_export_pem_path requires tls.mitm_enabled = true".to_owned(),
            ));
        }

        let mitm = if self.mitm_enabled {
            let mut mitm_rules = Vec::with_capacity(self.mitm_hosts.len());
            for spec in &self.mitm_hosts {
                mitm_rules.push(AllowRule::parse_spec(spec)?);
            }
            MitmPolicy::AllowlistedHosts { rules: mitm_rules }
        } else {
            MitmPolicy::Disabled
        };

        Ok(SandboxTlsPolicy::new(upstream_tls, mitm))
    }

    fn build_runtime(&self) -> Result<(UpstreamTlsConfig, Option<EphemeralMitmCa>), ProxyError> {
        let mut upstream_builder = UpstreamTlsConfig::builder();
        upstream_builder.root_policy(self.upstream_root_trust);
        for path in &self.upstream_ca_certs {
            upstream_builder.add_custom_ca_pem_file(path)?;
        }
        let upstream_tls = upstream_builder.build()?;

        let mitm_ca = if self.mitm_enabled {
            let mut ca_cfg = MitmCaConfig::default();
            if let Some(cn) = &self.mitm_ca_common_name {
                ca_cfg.common_name = cn.clone();
            }
            Some(EphemeralMitmCa::generate(ca_cfg)?)
        } else {
            None
        };

        Ok((upstream_tls, mitm_ca))
    }
}

/// Materialized runtime configuration produced from a [`ProxyFileConfig`].
#[derive(Debug)]
pub struct ProxyRuntimeConfig {
    /// Validated sandbox identifier.
    pub sandbox_id: SandboxId,
    /// Complete sandbox policy, secret vault, and per-host TLS/MITM rules.
    pub profile: SandboxProfile,
    /// Upstream TLS verification configuration.
    pub upstream_tls: UpstreamTlsConfig,
    /// Optional host-only ephemeral MITM CA when `tls.mitm_enabled` is `true`.
    pub mitm_ca: Option<EphemeralMitmCa>,
    /// Optional path to export the public MITM CA PEM certificate on startup.
    pub mitm_ca_export_pem_path: Option<PathBuf>,
}

/// JSON-serializable configuration file for standalone `pumice-proxy` execution.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyFileConfig {
    /// Optional sandbox ID label for audit events (defaults to `"default"`).
    #[serde(default)]
    pub sandbox_id: Option<String>,
    /// Allowlisted outbound host/CIDR/port specs (empty = strict default-deny).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Host patterns restricted to read-only HTTP methods (`GET` and `HEAD`).
    #[serde(default)]
    pub read_only_hosts: Vec<HostPattern>,
    /// Optional L7 HTTP capability rules restricting allowed methods and URL path prefixes.
    #[serde(default)]
    pub capabilities: Vec<HttpCapabilityRule>,
    /// Private/loopback/metadata IP policy (defaults to `block_all`).
    #[serde(default)]
    pub private_ip_policy: PrivateIpPolicy,
    /// Whether HTTP `CONNECT` tunneling is allowed (defaults to `allowed`).
    #[serde(default)]
    pub connect_mode: ConnectMode,
    /// Action on placeholder host/target mismatch (defaults to `reject_request`).
    #[serde(default)]
    pub mismatch_action: PlaceholderMismatchAction,
    /// Host-side secret bindings.
    #[serde(default)]
    pub secrets: Vec<SecretSpec>,
    /// Optional Mode 1 TLS upgrade, custom CA, and Mode 2 opt-in MITM settings.
    #[serde(default)]
    pub tls: ProxyTlsFileConfig,
}

impl ProxyFileConfig {
    /// Load and parse a [`ProxyFileConfig`] from a JSON file path.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if reading or parsing the file fails.
    pub fn from_json_file(path: &Path) -> Result<Self, ProxyError> {
        let mut raw = fs::read_to_string(path).map_err(|err| {
            ProxyError::Config(format!(
                "failed to read proxy config `{}`: {err}",
                path.display()
            ))
        })?;
        let parsed = serde_json::from_str(&raw).map_err(|err| {
            ProxyError::Config(format!(
                "failed to parse proxy config `{}`: {err}",
                path.display()
            ))
        });
        raw.zeroize();
        parsed
    }

    /// Materialize this declarative configuration into a [`SandboxId`] and [`SandboxProfile`].
    ///
    /// # Errors
    /// Returns [`ProxyError`] if any allowlist spec, TLS rule, sandbox ID, or secret source is
    /// invalid.
    pub fn into_profile(self) -> Result<(SandboxId, SandboxProfile), ProxyError> {
        let sandbox_id =
            SandboxId::try_new(self.sandbox_id.unwrap_or_else(|| "default".to_owned()))?;
        let tls_policy = self.tls.build_sandbox_tls_policy()?;

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_specs(&self.allowed_hosts)?
            .private_ip_policy(self.private_ip_policy)
            .connect_mode(self.connect_mode)
            .read_only_hosts(self.read_only_hosts)
            .capabilities(self.capabilities)?;
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(self.mismatch_action);
        for spec in self.secrets {
            let placeholder = spec.placeholder.unwrap_or_else(PlaceholderToken::generate);
            let value = spec.source.load(&spec.name)?;
            let binding = SecretBinding::try_new_scoped(
                spec.name,
                placeholder,
                value,
                spec.allowed_hosts,
                spec.targets,
                spec.allowed_methods,
                spec.allowed_path_prefixes,
            )?;
            vault_builder.add_binding(binding);
        }
        let vault = vault_builder.build()?;

        Ok((
            sandbox_id,
            SandboxProfile::with_tls(policy, vault, tls_policy),
        ))
    }

    /// Materialize this declarative configuration into a complete [`ProxyRuntimeConfig`],
    /// including custom upstream CA trust roots and an optional ephemeral MITM CA.
    ///
    /// # Errors
    /// Returns [`ProxyError`] if any policy, secret, CA file, or TLS option is invalid.
    pub fn into_runtime_config(self) -> Result<ProxyRuntimeConfig, ProxyError> {
        let tls_cfg = self.tls.clone();
        let (upstream_tls, mitm_ca) = tls_cfg.build_runtime()?;
        let mitm_ca_export_pem_path = tls_cfg.mitm_ca_export_pem_path;
        let (sandbox_id, profile) = self.into_profile()?;

        Ok(ProxyRuntimeConfig {
            sandbox_id,
            profile,
            upstream_tls,
            mitm_ca,
            mitm_ca_export_pem_path,
        })
    }
}

#[cfg(test)]
mod tests {
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn loads_json_config_with_file_secret_source() {
        let secret_file = NamedTempFile::new().expect("temp secret file");
        fs::write(secret_file.path(), "sk-from-file-12345\n").expect("write secret");

        let config_json = serde_json::json!({
            "sandbox_id": "sb-01",
            "allowed_hosts": ["api.openai.com:443", "*.github.com"],
            "private_ip_policy": "block_all",
            "secrets": [
                {
                    "name": "OPENAI_API_KEY",
                    "source": {
                        "kind": "file",
                        "path": secret_file.path()
                    },
                    "allowed_hosts": ["api.openai.com"]
                }
            ]
        });

        let config_file = NamedTempFile::new().expect("temp config file");
        fs::write(config_file.path(), config_json.to_string()).expect("write config");

        let cfg = ProxyFileConfig::from_json_file(config_file.path()).expect("load config");
        let (sandbox_id, profile) = cfg.into_profile().expect("build profile");
        assert_eq!(sandbox_id.as_str(), "sb-01");
        assert_eq!(profile.policy().rules().len(), 2);
        assert_eq!(profile.vault().len(), 1);
        let env = profile.guest_env();
        let placeholder = env.get("OPENAI_API_KEY").expect("placeholder exists");
        assert!(placeholder.starts_with("pumice_secret_"));
        assert!(!placeholder.contains("sk-from-file"));
    }

    #[test]
    fn tls_config_validates_mode1_mode2_and_rejects_contradictions() {
        let ca = EphemeralMitmCa::generate_default().expect("ephemeral ca");
        let ca_pem_file = NamedTempFile::new().expect("temp ca pem");
        fs::write(ca_pem_file.path(), ca.root_cert_pem()).expect("write ca pem");

        let valid_json = serde_json::json!({
            "sandbox_id": "sb-tls",
            "allowed_hosts": ["api.openai.com:443", "github.com:443"],
            "tls": {
                "upstream_upgrade_hosts": ["api.openai.com"],
                "upstream_root_trust": "custom_only",
                "upstream_ca_certs": [ca_pem_file.path()],
                "mitm_enabled": true,
                "mitm_hosts": ["api.openai.com:443"],
                "mitm_ca_common_name": "Test Sandbox CA"
            }
        });

        let cfg: ProxyFileConfig =
            serde_json::from_value(valid_json).expect("valid tls config parses");
        let runtime = cfg.into_runtime_config().expect("materialize runtime");
        assert_eq!(
            runtime.upstream_tls.root_policy(),
            RootTrustPolicy::CustomOnly
        );
        assert_eq!(runtime.upstream_tls.custom_root_count(), 1);
        assert!(runtime.mitm_ca.is_some());
        assert_eq!(
            runtime
                .profile
                .tls()
                .upstream_tls
                .resolve_upgrade("api.openai.com", 80),
            Some(443)
        );
        assert!(
            runtime
                .profile
                .tls()
                .mitm
                .matches_target("api.openai.com", 443)
        );
        assert!(!runtime.profile.tls().mitm.matches_target("github.com", 443));

        let bad_mitm = serde_json::json!({
            "allowed_hosts": ["api.openai.com:443"],
            "tls": {
                "mitm_enabled": false,
                "mitm_hosts": ["api.openai.com:443"]
            }
        });
        let cfg: ProxyFileConfig = serde_json::from_value(bad_mitm).expect("json");
        cfg.into_runtime_config()
            .expect_err("mitm_hosts without mitm_enabled must fail");

        let empty_custom = serde_json::json!({
            "tls": {
                "upstream_root_trust": "custom_only"
            }
        });
        let cfg: ProxyFileConfig = serde_json::from_value(empty_custom).expect("json");
        cfg.into_runtime_config()
            .expect_err("custom_only with empty CA list must fail");

        let unknown_tls = r#"{"tls": {"unknown_tls_flag": true}}"#;
        serde_json::from_str::<ProxyFileConfig>(unknown_tls)
            .expect_err("unknown tls field must be rejected");
    }

    #[test]
    fn loads_capability_rules_read_only_hosts_and_scoped_secrets_from_json() {
        let json = serde_json::json!({
            "sandbox_id": "sb-l7",
            "allowed_hosts": ["api.github.com:443", "docs.github.com:443"],
            "read_only_hosts": ["docs.github.com"],
            "capabilities": [
                {
                    "host": "api.github.com",
                    "methods": ["get", "post"],
                    "path_prefixes": ["/repos/myorg"]
                }
            ],
            "secrets": [
                {
                    "name": "GITHUB_TOKEN",
                    "source": { "kind": "literal", "value": "ghp_test1234567890" },
                    "allowed_hosts": ["api.github.com"],
                    "allowed_methods": ["get"],
                    "allowed_path_prefixes": ["/repos/myorg"]
                }
            ]
        });

        let cfg: ProxyFileConfig = serde_json::from_value(json).expect("valid L7 config parses");
        let (_, profile) = cfg.into_profile().expect("materialize L7 profile");
        assert_eq!(profile.policy().read_only_hosts().len(), 1);
        assert_eq!(profile.policy().capabilities().len(), 1);
        assert_eq!(
            profile.policy().capabilities()[0].methods,
            vec!["GET", "POST"]
        );
        profile
            .policy()
            .check_http_capability("docs.github.com", "GET", "/en")
            .expect("read_only_hosts allows GET");
        profile
            .policy()
            .check_http_capability("docs.github.com", "POST", "/en")
            .expect_err("read_only_hosts denies POST");
        profile
            .policy()
            .check_http_capability("api.github.com", "POST", "/repos/myorg/issues")
            .expect("capability allows POST /repos/myorg/issues");
        profile
            .policy()
            .check_http_capability("api.github.com", "GET", "/repos/other")
            .expect_err("capability denies /repos/other");

        let gh_ph = profile
            .guest_env()
            .get("GITHUB_TOKEN")
            .expect("placeholder")
            .clone();
        let mut ok_headers = http::HeaderMap::new();
        ok_headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
        );
        let mut ok_uri: http::Uri = "/repos/myorg/pulls?state=open".parse().expect("uri");
        let mut ok_body = bytes::Bytes::new();
        let report = profile
            .vault()
            .inject_request_for_method(
                "api.github.com",
                "GET",
                &mut ok_headers,
                &mut ok_uri,
                &mut ok_body,
            )
            .expect("scoped secret injects on GET /repos/myorg/pulls");
        assert_eq!(report.injected_secret_names, vec!["GITHUB_TOKEN"]);
        assert_eq!(
            ok_headers.get(http::header::AUTHORIZATION).expect("hdr"),
            "Bearer ghp_test1234567890"
        );

        let mut bad_headers = http::HeaderMap::new();
        bad_headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {gh_ph}")).expect("hdr"),
        );
        let mut bad_uri: http::Uri = "/repos/myorg/issues".parse().expect("uri");
        let mut bad_body = bytes::Bytes::new();
        assert!(matches!(
            profile.vault().inject_request_for_method(
                "api.github.com",
                "POST",
                &mut bad_headers,
                &mut bad_uri,
                &mut bad_body,
            ),
            Err(crate::error::SecretInjectionError::ScopeDenied { .. })
        ));
    }
}

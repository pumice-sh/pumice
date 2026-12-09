use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;

use pumice_proto::v1::{
    NetworkConfig, ProxyUpstreamTlsMode, SandboxNetworkInfo, SecretPlaceholderConfig,
};
use pumice_proxy::{
    AllowRule, ConnectMode, EgressPolicy, HostPattern, InjectionTargets, MitmPolicy,
    PlaceholderMismatchAction, PlaceholderToken, PrivateIpPolicy, SandboxProfile, SandboxTlsPolicy,
    SecretBinding, SecretSource, SecretVault, UpstreamTlsPolicy, UpstreamTlsRule,
};

use crate::archive::validate_guest_path;
use crate::sandbox_state::SandboxError;

/// Default guest path where an ephemeral Mode 2 MITM root CA certificate PEM is installed.
pub const DEFAULT_MITM_CA_GUEST_PATH: &str = "/etc/pumice/mitm-ca.pem";

/// Environment variables injected when Mode 2 MITM is active so common TLS stacks trust the
/// sandbox's ephemeral root CA certificate.
pub const MITM_CA_ENV_KEYS: [&str; 5] = [
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Validated, host-side ready network & secret specification constructed before VM boot/fork.
///
/// Holding a `ValidatedNetworkSpec` guarantees:
/// - All egress allowlist specs and secret host patterns parsed cleanly (no bare `*` or `/0`).
/// - All Mode 1 TLS upgrade and Mode 2 MITM policies and guest CA path validated cleanly.
/// - All declared host secrets were loaded into zeroizing [`pumice_proxy::SecretValue`] buffers.
/// - No caller-supplied guest `env` collides with declared secret placeholder env keys.
#[derive(Debug)]
pub struct ValidatedNetworkSpec {
    pub(super) profile: SandboxProfile,
    pub(super) config: NetworkConfig,
    pub(super) allowed_hosts: Vec<String>,
    pub(super) deny_connect: bool,
    pub(super) secret_names: Vec<String>,
    pub(super) upstream_tls_mode: ProxyUpstreamTlsMode,
    pub(super) mitm_enabled: bool,
    pub(super) mitm_hosts: Vec<String>,
    pub(super) mitm_ca_guest_path: Option<String>,
}

impl ValidatedNetworkSpec {
    /// Validate a protobuf [`NetworkConfig`] and load any host-side secrets into a zeroizing
    /// [`SecretVault`].
    ///
    /// Returns `Ok(None)` when `cfg.enabled == false` (after verifying no orphaned allowlists,
    /// secrets, TLS upgrade settings, or MITM settings were supplied).
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] on malformed rules, invalid secret bindings,
    /// missing secret sources, invalid TLS/MITM settings, or collisions with `caller_env`.
    pub fn from_proto(
        cfg: &NetworkConfig,
        private_ip_policy: PrivateIpPolicy,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<Option<Self>, SandboxError> {
        Self::from_proto_with_placeholders(cfg, private_ip_policy, caller_env, None)
    }

    pub(super) fn from_proto_with_placeholders(
        cfg: &NetworkConfig,
        private_ip_policy: PrivateIpPolicy,
        caller_env: Option<&HashMap<String, String>>,
        existing_placeholders: Option<&HashMap<String, String>>,
    ) -> Result<Option<Self>, SandboxError> {
        if !cfg.enabled {
            if !cfg.allowed_hosts.is_empty()
                || !cfg.secrets.is_empty()
                || cfg.deny_connect
                || cfg.upstream_tls_mode != ProxyUpstreamTlsMode::Unspecified as i32
                || !cfg.upstream_tls_hosts.is_empty()
                || cfg.enable_mitm
                || !cfg.mitm_hosts.is_empty()
                || !cfg.mitm_ca_guest_path.is_empty()
            {
                return Err(SandboxError::InvalidArgument(
                    "network.enabled must be true when allowed_hosts, secrets, deny_connect, \
                     upstream_tls_mode, upstream_tls_hosts, enable_mitm, mitm_hosts, or \
                     mitm_ca_guest_path are set"
                        .to_string(),
                ));
            }
            return Ok(None);
        }

        let upstream_tls_mode =
            ProxyUpstreamTlsMode::try_from(cfg.upstream_tls_mode).map_err(|_| {
                SandboxError::InvalidArgument(format!(
                    "invalid network.upstream_tls_mode value: {}",
                    cfg.upstream_tls_mode
                ))
            })?;

        let upstream_tls = match upstream_tls_mode {
            ProxyUpstreamTlsMode::Unspecified => {
                if !cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts requires network.upstream_tls_mode == \
                         MATCHED_HOSTS"
                            .to_string(),
                    ));
                }
                UpstreamTlsPolicy::Disabled
            }
            ProxyUpstreamTlsMode::AllAllowlisted => {
                if !cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts must be empty when network.upstream_tls_mode \
                         == ALL_ALLOWLISTED"
                            .to_string(),
                    ));
                }
                UpstreamTlsPolicy::AllAllowlisted {
                    overrides: Vec::new(),
                }
            }
            ProxyUpstreamTlsMode::MatchedHosts => {
                if cfg.upstream_tls_hosts.is_empty() {
                    return Err(SandboxError::InvalidArgument(
                        "network.upstream_tls_hosts must not be empty when \
                         network.upstream_tls_mode == MATCHED_HOSTS"
                            .to_string(),
                    ));
                }
                let mut rules = Vec::with_capacity(cfg.upstream_tls_hosts.len());
                for raw in &cfg.upstream_tls_hosts {
                    let rule = UpstreamTlsRule::parse_spec(raw).map_err(|err| {
                        SandboxError::InvalidArgument(format!(
                            "invalid network.upstream_tls_hosts entry `{raw}`: {err}"
                        ))
                    })?;
                    rules.push(rule);
                }
                UpstreamTlsPolicy::MatchedHosts { rules }
            }
        };

        let (mitm_policy, mitm_hosts, mitm_ca_guest_path) = if cfg.enable_mitm {
            let mut rules = Vec::with_capacity(cfg.mitm_hosts.len());
            let mut normalized_mitm_hosts = Vec::with_capacity(cfg.mitm_hosts.len());
            for raw in &cfg.mitm_hosts {
                let rule = AllowRule::parse_spec(raw).map_err(|err| {
                    SandboxError::InvalidArgument(format!(
                        "invalid network.mitm_hosts entry `{raw}`: {err}"
                    ))
                })?;
                rules.push(rule);
                normalized_mitm_hosts.push(raw.trim().to_string());
            }
            let ca_guest_path = if cfg.mitm_ca_guest_path.is_empty() {
                DEFAULT_MITM_CA_GUEST_PATH.to_string()
            } else {
                validate_guest_file_path(&cfg.mitm_ca_guest_path)?
            };
            (
                MitmPolicy::AllowlistedHosts { rules },
                normalized_mitm_hosts,
                Some(ca_guest_path),
            )
        } else {
            if !cfg.mitm_hosts.is_empty() || !cfg.mitm_ca_guest_path.is_empty() {
                return Err(SandboxError::InvalidArgument(
                    "network.enable_mitm must be true when mitm_hosts or mitm_ca_guest_path are \
                     set"
                    .to_string(),
                ));
            }
            (MitmPolicy::Disabled, Vec::new(), None)
        };

        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .private_ip_policy(private_ip_policy)
            .connect_mode(if cfg.deny_connect {
                ConnectMode::Denied
            } else {
                ConnectMode::Allowed
            });

        let mut normalized_hosts = Vec::with_capacity(cfg.allowed_hosts.len());
        for raw_spec in &cfg.allowed_hosts {
            policy_builder.allow_spec(raw_spec).map_err(|err| {
                SandboxError::InvalidArgument(format!(
                    "invalid network.allowed_hosts entry `{raw_spec}`: {err}"
                ))
            })?;
            normalized_hosts.push(raw_spec.trim().to_string());
        }
        let policy = policy_builder.build();

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let mut secret_names = Vec::with_capacity(cfg.secrets.len());
        let mut seen_names = BTreeSet::new();

        for secret_cfg in &cfg.secrets {
            let binding = build_secret_binding(
                secret_cfg,
                caller_env,
                &mut seen_names,
                existing_placeholders,
            )?;
            secret_names.push(binding.name().to_string());
            vault_builder.add_binding(binding);
        }

        let vault = vault_builder.build().map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid secret placeholder vault: {err}"))
        })?;

        let tls_policy = SandboxTlsPolicy::new(upstream_tls, mitm_policy);

        Ok(Some(Self {
            profile: SandboxProfile::with_tls(policy, vault, tls_policy),
            config: cfg.clone(),
            allowed_hosts: normalized_hosts,
            deny_connect: cfg.deny_connect,
            secret_names,
            upstream_tls_mode,
            mitm_enabled: cfg.enable_mitm,
            mitm_hosts,
            mitm_ca_guest_path,
        }))
    }

    /// Return the guest-safe `{ secret_name -> placeholder }` map (never contains real secrets).
    #[must_use]
    pub fn secret_placeholders(&self) -> BTreeMap<String, String> {
        self.profile.guest_env()
    }
}

/// Validate a normalized absolute non-traversal guest file path (no `.`, `..`, `//`, or trailing
/// `/`).
fn validate_guest_file_path(raw: &str) -> Result<String, SandboxError> {
    validate_guest_path(raw).map_err(|e| {
        SandboxError::InvalidArgument(format!("invalid network.mitm_ca_guest_path `{raw}`: {e}"))
    })?;
    if raw.ends_with('/') {
        return Err(SandboxError::InvalidArgument(format!(
            "network.mitm_ca_guest_path must be a normalized file path (must not end with '/'): \
             {raw}"
        )));
    }
    if raw
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(SandboxError::InvalidArgument(format!(
            "network.mitm_ca_guest_path must be normalized (no '//', '.', or '..'): {raw}"
        )));
    }
    Ok(raw.to_string())
}

pub(super) fn build_secret_binding(
    cfg: &SecretPlaceholderConfig,
    caller_env: Option<&HashMap<String, String>>,
    seen_names: &mut BTreeSet<String>,
    existing_placeholders: Option<&HashMap<String, String>>,
) -> Result<SecretBinding, SandboxError> {
    if cfg.name.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "secret placeholder name must not be empty".to_string(),
        ));
    }
    if matches!(
        cfg.name.to_ascii_uppercase().as_str(),
        "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
    ) {
        return Err(SandboxError::InvalidArgument(format!(
            "secret placeholder name `{}` conflicts with reserved proxy routing environment \
             variable",
            cfg.name
        )));
    }
    if !seen_names.insert(cfg.name.clone()) {
        return Err(SandboxError::InvalidArgument(format!(
            "duplicate secret placeholder name `{}`",
            cfg.name
        )));
    }
    if caller_env.is_some_and(|env| env.contains_key(&cfg.name)) {
        return Err(SandboxError::InvalidArgument(format!(
            "env var `{}` conflicts with declared secret placeholder `{}`; remove it from sandbox \
             env so real credentials never enter the guest",
            cfg.name, cfg.name
        )));
    }
    if cfg.allowed_hosts.is_empty() {
        return Err(SandboxError::InvalidArgument(format!(
            "secret `{}` must declare at least one allowed_hosts entry",
            cfg.name
        )));
    }

    let mut host_patterns = Vec::with_capacity(cfg.allowed_hosts.len());
    for raw_host in &cfg.allowed_hosts {
        let pattern: HostPattern = raw_host.parse().map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid allowed_hosts entry `{raw_host}` for secret `{}`: {err}",
                cfg.name
            ))
        })?;
        host_patterns.push(pattern);
    }

    let source = match (cfg.host_env_var.is_empty(), cfg.host_file_path.is_empty()) {
        (false, true) => SecretSource::Env {
            var: cfg.host_env_var.clone(),
        },
        (true, false) => SecretSource::File {
            path: PathBuf::from(&cfg.host_file_path),
        },
        (false, false) => {
            return Err(SandboxError::InvalidArgument(format!(
                "secret `{}` must specify only one of host_env_var or host_file_path",
                cfg.name
            )));
        }
        (true, true) => {
            return Err(SandboxError::InvalidArgument(format!(
                "secret `{}` must specify either host_env_var or host_file_path",
                cfg.name
            )));
        }
    };

    let secret_value = source.load(&cfg.name).map_err(|err| {
        SandboxError::InvalidArgument(format!("failed to load host secret `{}`: {err}", cfg.name))
    })?;

    let placeholder = if !cfg.placeholder.is_empty() {
        PlaceholderToken::try_new(&cfg.placeholder).map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid placeholder token for secret `{}`: {err}",
                cfg.name
            ))
        })?
    } else if let Some(existing) = existing_placeholders.and_then(|map| map.get(&cfg.name)) {
        PlaceholderToken::try_new(existing).map_err(|err| {
            SandboxError::InvalidArgument(format!(
                "invalid placeholder token for secret `{}`: {err}",
                cfg.name
            ))
        })?
    } else {
        PlaceholderToken::generate()
    };

    let mut targets = InjectionTargets::headers_only();
    if cfg.inject_query {
        targets = targets.with_query();
    }
    if cfg.inject_body {
        targets = targets.with_body();
    }

    SecretBinding::try_new(&cfg.name, placeholder, secret_value, host_patterns, targets).map_err(
        |err| {
            SandboxError::InvalidArgument(format!("invalid secret binding `{}`: {err}", cfg.name))
        },
    )
}

/// Guest-safe registration details returned when a sandbox's host-side proxy is started.
#[derive(Debug, Clone)]
pub struct ProxyRegistration {
    /// Guest-safe environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, and secret
    /// placeholder tokens). Never contains real credentials.
    pub guest_env: HashMap<String, String>,
    /// Optional guest CA bundle environment variables (`SSL_CERT_FILE`, etc.) injected when Mode 2
    /// MITM is enabled, applied only when the caller did not override them.
    pub ca_env: HashMap<String, String>,
    /// Exact environment variable keys injected by this registration so checkpoints strip
    /// per-sandbox ephemeral proxy URLs and placeholders.
    pub env_keys: Vec<String>,
    /// Protobuf summary attached to `SandboxInfo.network`.
    pub info: SandboxNetworkInfo,
}

impl ProxyRegistration {
    /// Rewrite guest-facing proxy URLs (`HTTP_PROXY`/`HTTPS_PROXY` and `info.proxy_url`) to
    /// `url` (e.g. [`super::GUEST_LOOPBACK_PROXY_URL`]) while keeping the host listener on its
    /// ephemeral loopback address.
    #[must_use]
    pub fn with_guest_proxy_url(mut self, url: &str) -> Self {
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            self.guest_env.insert(key.to_string(), url.to_string());
        }
        self.info.proxy_url = url.to_string();
        self
    }
}

/// Result of hot-updating a sandbox's network configuration on [`super::ProxyManager`].
#[derive(Debug, Clone)]
pub struct ProxyUpdateOutcome {
    /// Updated guest-safe proxy registration, or `None` if networking was disabled.
    pub registration: Option<ProxyRegistration>,
    /// True when the sandbox's MITM CA certificate must be (re-)installed into the guest.
    pub needs_mitm_ca_install: bool,
}

/// Opaque snapshot of a sandbox's proxy state prior to a hot-update, used to roll back
/// [`super::ProxyManager`] if a subsequent guest installation step (such as MITM CA copy) fails.
#[derive(Debug, Clone)]
pub struct NetworkRollbackSnapshot {
    pub(super) profile: SandboxProfile,
    pub(super) config: NetworkConfig,
    pub(super) info: SandboxNetworkInfo,
    pub(super) listener_mitm_ca_pem: Option<String>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "assembles proxy registration proto directly from validated manager settings"
)]
pub(super) fn build_proxy_registration(
    proxy_url: String,
    allowed_hosts: Vec<String>,
    secret_names: Vec<String>,
    secret_placeholders: BTreeMap<String, String>,
    deny_connect: bool,
    upstream_tls_mode: ProxyUpstreamTlsMode,
    mitm_enabled: bool,
    mitm_ca_cert_pem: String,
    mitm_ca_guest_path: String,
    mitm_hosts: Vec<String>,
) -> ProxyRegistration {
    let mut guest_env = HashMap::with_capacity(secret_placeholders.len() + 6);
    let mut env_keys = Vec::with_capacity(secret_placeholders.len() + 6);
    for (key, val) in [
        ("HTTP_PROXY", proxy_url.as_str()),
        ("HTTPS_PROXY", proxy_url.as_str()),
        ("http_proxy", proxy_url.as_str()),
        ("https_proxy", proxy_url.as_str()),
        ("NO_PROXY", DEFAULT_NO_PROXY),
        ("no_proxy", DEFAULT_NO_PROXY),
    ] {
        guest_env.insert(key.to_string(), val.to_string());
        env_keys.push(key.to_string());
    }
    for (name, placeholder) in &secret_placeholders {
        guest_env.insert(name.clone(), placeholder.clone());
        env_keys.push(name.clone());
    }

    let mut ca_env = HashMap::new();
    if mitm_enabled {
        for key in MITM_CA_ENV_KEYS {
            ca_env.insert(key.to_string(), mitm_ca_guest_path.clone());
        }
    }

    let info = SandboxNetworkInfo {
        enabled: true,
        proxy_url,
        allowed_hosts,
        secret_names,
        secret_placeholders: secret_placeholders.into_iter().collect(),
        deny_connect,
        upstream_tls_mode: upstream_tls_mode as i32,
        mitm_enabled,
        mitm_ca_cert_pem,
        mitm_ca_guest_path,
        mitm_hosts,
    };

    ProxyRegistration {
        guest_env,
        ca_env,
        env_keys,
        info,
    }
}

pub(super) fn format_proxy_url(local_addr: SocketAddr, advertise_host: Option<&str>) -> String {
    match advertise_host {
        Some(host) if !host.trim().is_empty() => {
            let trimmed = host.trim();
            let port = local_addr.port();
            if trimmed.contains(':') && !trimmed.starts_with('[') {
                format!("http://[{trimmed}]:{port}")
            } else {
                format!("http://{trimmed}:{port}")
            }
        }
        _ => format!("http://{local_addr}"),
    }
}

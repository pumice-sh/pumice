//! CLI arguments, runtime configuration, and bind-security validation for `pumice-hub`.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Parser;

/// Minimum bearer token length required when binding `pumice-hub` beyond loopback.
pub const MIN_REMOTE_ADMIN_TOKEN_LEN: usize = 32;
/// Default GitHub Actions OIDC issuer URL.
pub const DEFAULT_GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
/// Default GitHub Actions OIDC JWKS endpoint.
pub const DEFAULT_GITHUB_OIDC_JWKS_URL: &str =
    "https://token.actions.githubusercontent.com/.well-known/jwks";
/// Default expected OIDC JWT audience for `pumice-hub`.
pub const DEFAULT_GITHUB_OIDC_AUDIENCE: &str = "pumice-hub";

/// Command-line flags for the `pumice-hub` fleet control plane.
#[derive(Clone, Parser)]
#[command(
    name = "pumice-hub",
    version,
    about = "Pumice multi-host microVM fleet control plane"
)]
pub struct HubArgs {
    /// Socket address to bind the HTTPS/HTTP control plane listener on.
    #[arg(long, env = "PUMICE_HUB_BIND", default_value = "127.0.0.1:8444")]
    pub bind: SocketAddr,

    /// Allow binding `--bind` beyond loopback (requires `--bootstrap-admin-token` >= 32 chars).
    #[arg(long, env = "PUMICE_HUB_ALLOW_REMOTE", default_value_t = false)]
    pub allow_remote: bool,

    /// Path to the embedded SQLite WAL database file.
    #[arg(long, env = "PUMICE_HUB_DB_PATH")]
    pub db_path: Option<PathBuf>,

    /// Static bootstrap fleet-admin bearer token (never logged).
    #[arg(long, env = "PUMICE_HUB_ADMIN_TOKEN")]
    pub bootstrap_admin_token: Option<String>,

    /// Interval (seconds) between host `/v1/node/status` polls.
    #[arg(
        long,
        env = "PUMICE_HUB_HEARTBEAT_INTERVAL_SECS",
        default_value_t = 10,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub heartbeat_interval_secs: u64,

    /// Seconds without a successful poll before marking a host offline.
    #[arg(
        long,
        env = "PUMICE_HUB_HEARTBEAT_TIMEOUT_SECS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(2..)
    )]
    pub heartbeat_timeout_secs: u64,

    /// Interval (seconds) for checking and cleaning up expired active leases.
    #[arg(
        long,
        env = "PUMICE_HUB_REAPER_INTERVAL_SECS",
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub reaper_interval_secs: u64,

    /// OIDC JWKS URL used to verify GitHub Actions workflow tokens.
    #[arg(long, env = "PUMICE_HUB_OIDC_JWKS_URL", default_value = DEFAULT_GITHUB_OIDC_JWKS_URL)]
    pub oidc_jwks_url: String,

    /// Expected OIDC JWT `iss` claim.
    #[arg(long, env = "PUMICE_HUB_OIDC_ISSUER", default_value = DEFAULT_GITHUB_OIDC_ISSUER)]
    pub oidc_issuer: String,

    /// Expected OIDC JWT `aud` claim.
    #[arg(long, env = "PUMICE_HUB_OIDC_AUDIENCE", default_value = DEFAULT_GITHUB_OIDC_AUDIENCE)]
    pub oidc_audience: String,

    /// Require `kvm_available && assets_valid` in `/v1/node/status` before marking hosts `READY`.
    #[arg(long, env = "PUMICE_HUB_REQUIRE_KVM_READY", default_value_t = true, action = clap::ArgAction::Set)]
    pub require_kvm_ready: bool,

    /// Optional PEM server certificate chain enabling native HTTPS + WSS listener.
    #[arg(long, env = "PUMICE_HUB_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// Optional PEM private key matching `--tls-cert`.
    #[arg(long, env = "PUMICE_HUB_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Optional PEM CA bundle enabling client certificate verification (mTLS) on `--bind`.
    #[arg(long, env = "PUMICE_HUB_TLS_CLIENT_CA")]
    pub tls_client_ca: Option<PathBuf>,

    /// Optional loopback bind address serving unauthenticated Prometheus `/metrics` (e.g. `127.0.0.1:9091`).
    #[arg(long, env = "PUMICE_HUB_METRICS_BIND")]
    pub metrics_bind: Option<SocketAddr>,
}

impl fmt::Debug for HubArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubArgs")
            .field("bind", &self.bind)
            .field("allow_remote", &self.allow_remote)
            .field("db_path", &self.db_path)
            .field(
                "bootstrap_admin_token",
                &self.bootstrap_admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("heartbeat_timeout_secs", &self.heartbeat_timeout_secs)
            .field("reaper_interval_secs", &self.reaper_interval_secs)
            .field("oidc_jwks_url", &self.oidc_jwks_url)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("oidc_audience", &self.oidc_audience)
            .field("require_kvm_ready", &self.require_kvm_ready)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_client_ca", &self.tls_client_ca)
            .field("metrics_bind", &self.metrics_bind)
            .finish()
    }
}

/// Resolved runtime configuration for [`crate::HubServer`].
#[derive(Clone)]
pub struct HubConfig {
    pub bind: SocketAddr,
    pub allow_remote: bool,
    pub db_path: PathBuf,
    pub bootstrap_admin_token: Option<String>,
    pub heartbeat_interval_secs: u64,
    pub heartbeat_timeout_secs: u64,
    pub reaper_interval_secs: u64,
    pub oidc_jwks_url: String,
    pub oidc_issuer: String,
    pub oidc_audience: String,
    pub require_kvm_ready: bool,
    pub jwks_refresh_cooldown_secs: u64,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub tls_client_ca: Option<PathBuf>,
    pub metrics_bind: Option<SocketAddr>,
}

impl fmt::Debug for HubConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubConfig")
            .field("bind", &self.bind)
            .field("allow_remote", &self.allow_remote)
            .field("db_path", &self.db_path)
            .field(
                "bootstrap_admin_token",
                &self.bootstrap_admin_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("heartbeat_interval_secs", &self.heartbeat_interval_secs)
            .field("heartbeat_timeout_secs", &self.heartbeat_timeout_secs)
            .field("reaper_interval_secs", &self.reaper_interval_secs)
            .field("oidc_jwks_url", &self.oidc_jwks_url)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("oidc_audience", &self.oidc_audience)
            .field("require_kvm_ready", &self.require_kvm_ready)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_client_ca", &self.tls_client_ca)
            .field("metrics_bind", &self.metrics_bind)
            .finish()
    }
}

impl HubConfig {
    /// Construct a validated [`HubConfig`] from parsed CLI arguments.
    #[must_use]
    pub fn from_cli(args: HubArgs) -> Self {
        let db_path = args.db_path.unwrap_or_else(default_hub_db_path);
        Self {
            bind: args.bind,
            allow_remote: args.allow_remote,
            db_path,
            bootstrap_admin_token: args.bootstrap_admin_token,
            heartbeat_interval_secs: args.heartbeat_interval_secs.max(1),
            heartbeat_timeout_secs: args
                .heartbeat_timeout_secs
                .max(args.heartbeat_interval_secs + 1),
            reaper_interval_secs: args.reaper_interval_secs.max(1),
            oidc_jwks_url: args.oidc_jwks_url,
            oidc_issuer: args.oidc_issuer,
            oidc_audience: args.oidc_audience,
            require_kvm_ready: args.require_kvm_ready,
            jwks_refresh_cooldown_secs: 30,
            tls_cert: args.tls_cert,
            tls_key: args.tls_key,
            tls_client_ca: args.tls_client_ca,
            metrics_bind: args.metrics_bind,
        }
    }
}

/// Default state DB location (`$XDG_STATE_HOME/pumice-hub/fleet.db` or `~/.local/state/...`).
#[must_use]
pub fn default_hub_db_path() -> PathBuf {
    if let Ok(state_home) = std::env::var("XDG_STATE_HOME")
        && !state_home.trim().is_empty()
    {
        return PathBuf::from(state_home)
            .join("pumice-hub")
            .join("fleet.db");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("pumice-hub")
            .join("fleet.db");
    }
    PathBuf::from("/tmp/pumice-hub-fleet.db")
}

/// Validate bind address and bootstrap admin token rules.
///
/// # Errors
/// Returns an error if binding beyond loopback lacks `--allow-remote` or a `>= 32`-char token, or
/// if an explicit token is empty.
pub fn validate_hub_bind(
    addr: SocketAddr,
    allow_remote: bool,
    bootstrap_token: Option<&str>,
) -> Result<()> {
    if let Some(tok) = bootstrap_token {
        if tok.trim().is_empty() {
            bail!("--bootstrap-admin-token must not be empty");
        }
        if tok.chars().any(char::is_whitespace) {
            bail!("--bootstrap-admin-token must not contain whitespace");
        }
    }
    if !addr.ip().is_loopback() {
        if !allow_remote {
            bail!("refusing non-loopback --bind `{addr}` without explicit `--allow-remote`");
        }
        let Some(tok) = bootstrap_token else {
            bail!(
                "non-loopback --bind `{addr}` requires `--bootstrap-admin-token` (>= {MIN_REMOTE_ADMIN_TOKEN_LEN} chars)"
            );
        };
        if tok.len() < MIN_REMOTE_ADMIN_TOKEN_LEN {
            bail!(
                "non-loopback --bind `{addr}` requires `--bootstrap-admin-token` >= {MIN_REMOTE_ADMIN_TOKEN_LEN} chars"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_hub_bind_enforces_remote_opt_in_and_token_redaction() {
        let loopback: SocketAddr = "127.0.0.1:8444".parse().unwrap();
        let remote: SocketAddr = "0.0.0.0:8444".parse().unwrap();
        let strong = "pumice-hub-admin-token-0123456789abcdef";

        validate_hub_bind(loopback, false, None).unwrap();
        validate_hub_bind(loopback, false, Some("short-local-tok")).unwrap();
        let _ = validate_hub_bind(loopback, false, Some("")).unwrap_err();
        let _ = validate_hub_bind(remote, false, Some(strong)).unwrap_err();
        let _ = validate_hub_bind(remote, true, None).unwrap_err();
        let _ = validate_hub_bind(remote, true, Some("too-short")).unwrap_err();
        validate_hub_bind(remote, true, Some(strong)).unwrap();

        let args = HubArgs::parse_from(["pumice-hub", "--bootstrap-admin-token", strong]);
        assert!(!format!("{args:?}").contains(strong));
        let cfg = HubConfig::from_cli(args);
        assert!(!format!("{cfg:?}").contains(strong));
    }
}

//! CLI configuration, runtime path resolution, and single-instance `flock` locking for `pumiced`.

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Parser;

use crate::doctor::RootfsFsMode;
use crate::proxy_manager::DEFAULT_PROXY_BIND_ADDR;

/// Default daemon Unix domain socket filename.
pub const DEFAULT_SOCKET_NAME: &str = "pumiced.sock";
/// Default daemon PID filename beside the socket.
pub const DEFAULT_PID_NAME: &str = "pumiced.pid";
/// Default single-instance lock filename beside the socket.
pub const DEFAULT_LOCK_NAME: &str = "pumiced.lock";
/// Default vCPU count for newly created sandboxes.
pub const DEFAULT_VCPU_COUNT: u32 = 2;
/// Default guest memory size (MiB) for newly created sandboxes.
pub const DEFAULT_MEM_SIZE_MIB: u32 = 512;
/// Default command timeout in milliseconds (60s).
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 60_000;
/// Default pre-spawned spare Firecracker VMM pool size.
pub const DEFAULT_SPARE_POOL_SIZE: usize = 2;
/// Default maximum concurrent sandboxes advertised in `/v1/node/status`.
pub const DEFAULT_MAX_SANDBOXES: u32 = 64;
/// Default host memory headroom (MiB) reserved from fleet placement.
pub const DEFAULT_MEM_RESERVE_MIB: u64 = 1024;

fn parse_node_label(raw: &str) -> std::result::Result<(String, String), String> {
    let Some((key, val)) = raw.split_once('=') else {
        return Err(format!("invalid node label `{raw}`: expected `key=value`"));
    };
    let key = key.trim();
    let val = val.trim();
    if key.is_empty() || val.is_empty() {
        return Err(format!(
            "invalid node label `{raw}`: both key and value must be non-empty"
        ));
    }
    if key.chars().any(char::is_whitespace) || key.contains('\0') || val.contains('\0') {
        return Err(format!(
            "invalid node label `{raw}`: key cannot contain whitespace and neither side may contain NUL"
        ));
    }
    Ok((key.to_owned(), val.to_owned()))
}

fn parse_non_empty_node_id(raw: &str) -> std::result::Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_whitespace) {
        return Err("node-id must be a non-empty identifier without whitespace".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Command-line flags for the `pumiced` binary.
#[derive(Clone, Parser)]
#[command(
    name = "pumiced",
    version,
    about = "Pumice local microVM sandbox daemon"
)]
pub struct CliArgs {
    /// Path to the daemon Unix domain socket.
    #[arg(long, env = "PUMICE_SOCKET")]
    pub socket: Option<PathBuf>,

    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Directory for checkpoints, runtime work directories, and cached warm baselines.
    #[arg(long, env = "PUMICE_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Explicit path to the `pumice-vmm` binary.
    #[arg(long, env = "PUMICE_VMM_BIN")]
    pub vmm_bin: Option<PathBuf>,

    /// Number of pre-spawned idle `pumice-vmm` processes kept warm for fast forks.
    #[arg(long, env = "PUMICE_SPARE_POOL_SIZE", default_value_t = DEFAULT_SPARE_POOL_SIZE)]
    pub spare_pool_size: usize,

    /// Default vCPU count for sandboxes when not specified in the RPC request.
    #[arg(long, env = "PUMICE_DEFAULT_VCPUS", default_value_t = DEFAULT_VCPU_COUNT)]
    pub default_vcpu_count: u32,

    /// Default guest RAM in MiB for sandboxes when not specified in the RPC request.
    #[arg(long, env = "PUMICE_DEFAULT_MEM_MIB", default_value_t = DEFAULT_MEM_SIZE_MIB)]
    pub default_mem_size_mib: u32,

    /// Default command execution timeout in milliseconds.
    #[arg(
        long,
        env = "PUMICE_DEFAULT_COMMAND_TIMEOUT_MS",
        default_value_t = DEFAULT_COMMAND_TIMEOUT_MS
    )]
    pub default_command_timeout_ms: u64,

    /// If enabled, `CreateSandbox` forks from the warm `C0` baseline by default unless cold is
    /// requested.
    #[arg(long, env = "PUMICE_WARM_CREATE", default_value_t = false)]
    pub warm_create: bool,

    /// Disable background pre-warming of the `C0` baseline and spare pool on startup.
    #[arg(long, env = "PUMICE_DISABLE_PREWARM", default_value_t = false)]
    pub disable_prewarm: bool,

    /// Path to KVM device node (override for testing).
    #[arg(long, env = "PUMICE_KVM_PATH", default_value = "/dev/kvm")]
    pub kvm_path: PathBuf,

    /// Bind address for per-sandbox host egress proxy listeners (default `127.0.0.1:0`).
    #[arg(long, env = "PUMICE_PROXY_BIND_ADDR", default_value_t = DEFAULT_PROXY_BIND_ADDR)]
    pub proxy_bind_addr: SocketAddr,

    /// Optional host IP/hostname advertised in guest `HTTP_PROXY`/`HTTPS_PROXY` URLs.
    #[arg(long, env = "PUMICE_PROXY_ADVERTISE_HOST")]
    pub proxy_advertise_host: Option<String>,

    /// Rootfs filesystem selection (`auto`, `ext4`, or `erofs`).
    #[arg(
        long,
        env = "PUMICE_ROOTFS_FS",
        value_enum,
        default_value_t = RootfsFsMode::Auto
    )]
    pub rootfs_fs: RootfsFsMode,

    /// Optional loopback bind address for read-only Prometheus `/metrics` HTTP endpoint
    /// (disabled by default; e.g. `127.0.0.1:9090`).
    #[arg(long, env = "PUMICE_METRICS_ADDR")]
    pub metrics_addr: Option<SocketAddr>,

    /// Optional loopback bind address for the HTTP/OpenAPI 3.1.0 gateway
    /// (disabled by default; e.g. `127.0.0.1:8080`).
    #[arg(long, env = "PUMICE_HTTP_ADDR")]
    pub http_addr: Option<SocketAddr>,

    /// Optional static bearer token required by the HTTP gateway (`Authorization: Bearer <token>`).
    /// Never logged.
    #[arg(long, env = "PUMICE_HTTP_AUTH_TOKEN")]
    pub http_auth_token: Option<String>,

    /// Allow binding `--http-addr` to non-loopback interfaces (requires `--http-auth-token` >= 32 chars).
    #[arg(long, env = "PUMICE_HTTP_ALLOW_REMOTE", default_value_t = false)]
    pub http_allow_remote: bool,

    /// Optional static agent-scoped bearer token for `POST /mcp` (`Authorization: Bearer <token>`).
    /// Never logged.
    #[arg(long, env = "PUMICE_HTTP_AGENT_TOKEN")]
    pub http_agent_token: Option<String>,

    /// Explicit fleet node identifier (defaults to a persistent UUID under `<state_dir>/node_id`).
    #[arg(long, env = "PUMICE_NODE_ID", value_parser = parse_non_empty_node_id)]
    pub node_id: Option<String>,

    /// Host scheduling label (`key=value`, repeatable or comma-separated via `PUMICE_NODE_LABELS`).
    #[arg(
        long = "node-label",
        env = "PUMICE_NODE_LABELS",
        value_delimiter = ',',
        value_parser = parse_node_label
    )]
    pub node_labels: Vec<(String, String)>,

    /// Maximum concurrent sandboxes advertised for fleet scheduling (`>= 1`).
    #[arg(
        long,
        env = "PUMICE_MAX_SANDBOXES",
        default_value_t = DEFAULT_MAX_SANDBOXES,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub max_sandboxes: u32,

    /// Host RAM headroom (MiB) reserved from fleet scheduling capacity.
    #[arg(long, env = "PUMICE_MEM_RESERVE_MIB", default_value_t = DEFAULT_MEM_RESERVE_MIB)]
    pub mem_reserve_mib: u64,

    /// Optional `pumice-hub` URL for outbound NAT reverse-tunnel registration (`http://` or `https://`).
    #[arg(long, env = "PUMICE_HUB_TUNNEL_URL")]
    pub hub_tunnel_url: Option<String>,

    /// Registered fleet `host_id` used when dialing `--hub-tunnel-url` (falls back to `--node-id`).
    #[arg(long, env = "PUMICE_HUB_HOST_ID", value_parser = parse_non_empty_node_id)]
    pub hub_host_id: Option<String>,

    /// Bearer token authenticating the reverse tunnel to `pumice-hub` (falls back to `--http-auth-token`).
    #[arg(long, env = "PUMICE_HUB_TUNNEL_TOKEN")]
    pub hub_tunnel_token: Option<String>,

    /// Optional PEM CA certificate path for verifying TLS when dialing `--hub-tunnel-url`.
    #[arg(long, env = "PUMICE_HUB_CA_CERT")]
    pub hub_ca_cert: Option<PathBuf>,

    /// Optional S3/R2 endpoint URL for lazy CAS/CacheKey hydration (`https://...` or loopback `http://`).
    #[arg(long, env = "PUMICE_ARTIFACT_S3_ENDPOINT")]
    pub artifact_s3_endpoint: Option<String>,

    /// S3/R2 bucket name storing `cas/v1/` and `caches/v1/` artifacts.
    #[arg(long, env = "PUMICE_ARTIFACT_S3_BUCKET")]
    pub artifact_s3_bucket: Option<String>,

    /// S3/R2 signing region (default `auto` for Cloudflare R2).
    #[arg(long, env = "PUMICE_ARTIFACT_S3_REGION", default_value = "auto")]
    pub artifact_s3_region: String,

    /// Optional key prefix under `--artifact-s3-bucket`.
    #[arg(long, env = "PUMICE_ARTIFACT_S3_PREFIX")]
    pub artifact_s3_prefix: Option<String>,

    /// S3/R2 SigV4 access key ID.
    #[arg(long, env = "PUMICE_ARTIFACT_S3_ACCESS_KEY")]
    pub artifact_s3_access_key: Option<String>,

    /// S3/R2 SigV4 secret access key (never logged).
    #[arg(long, env = "PUMICE_ARTIFACT_S3_SECRET_KEY")]
    pub artifact_s3_secret_key: Option<String>,

    /// Optional S3/R2 temporary STS session token (never logged).
    #[arg(long, env = "PUMICE_ARTIFACT_S3_SESSION_TOKEN")]
    pub artifact_s3_session_token: Option<String>,

    /// Optional PEM CA certificate path for verifying `--artifact-s3-endpoint`.
    #[arg(long, env = "PUMICE_ARTIFACT_S3_CA_CERT")]
    pub artifact_s3_ca_cert: Option<PathBuf>,

    /// Allow non-loopback plain HTTP endpoints for `--artifact-s3-endpoint`.
    #[arg(long, env = "PUMICE_ARTIFACT_S3_ALLOW_HTTP", default_value_t = false)]
    pub artifact_s3_allow_http: bool,
}

impl fmt::Debug for CliArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliArgs")
            .field("socket", &self.socket)
            .field("assets_dir", &self.assets_dir)
            .field("state_dir", &self.state_dir)
            .field("vmm_bin", &self.vmm_bin)
            .field("spare_pool_size", &self.spare_pool_size)
            .field("default_vcpu_count", &self.default_vcpu_count)
            .field("default_mem_size_mib", &self.default_mem_size_mib)
            .field(
                "default_command_timeout_ms",
                &self.default_command_timeout_ms,
            )
            .field("warm_create", &self.warm_create)
            .field("disable_prewarm", &self.disable_prewarm)
            .field("kvm_path", &self.kvm_path)
            .field("proxy_bind_addr", &self.proxy_bind_addr)
            .field("proxy_advertise_host", &self.proxy_advertise_host)
            .field("rootfs_fs", &self.rootfs_fs)
            .field("metrics_addr", &self.metrics_addr)
            .field("http_addr", &self.http_addr)
            .field(
                "http_auth_token",
                &self.http_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("http_allow_remote", &self.http_allow_remote)
            .field(
                "http_agent_token",
                &self.http_agent_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("node_id", &self.node_id)
            .field("node_labels", &self.node_labels)
            .field("max_sandboxes", &self.max_sandboxes)
            .field("mem_reserve_mib", &self.mem_reserve_mib)
            .field("hub_tunnel_url", &self.hub_tunnel_url)
            .field("hub_host_id", &self.hub_host_id)
            .field(
                "hub_tunnel_token",
                &self.hub_tunnel_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hub_ca_cert", &self.hub_ca_cert)
            .field("artifact_s3_endpoint", &self.artifact_s3_endpoint)
            .field("artifact_s3_bucket", &self.artifact_s3_bucket)
            .field("artifact_s3_region", &self.artifact_s3_region)
            .field("artifact_s3_prefix", &self.artifact_s3_prefix)
            .field("artifact_s3_access_key", &self.artifact_s3_access_key)
            .field(
                "artifact_s3_secret_key",
                &self.artifact_s3_secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "artifact_s3_session_token",
                &self
                    .artifact_s3_session_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("artifact_s3_ca_cert", &self.artifact_s3_ca_cert)
            .field("artifact_s3_allow_http", &self.artifact_s3_allow_http)
            .finish()
    }
}

/// Resolved runtime configuration for `pumiced`.
#[derive(Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub assets_dir: PathBuf,
    pub state_dir: PathBuf,
    pub vmm_bin: Option<PathBuf>,
    pub spare_pool_size: usize,
    pub default_vcpu_count: u32,
    pub default_mem_size_mib: u32,
    pub default_command_timeout_ms: u64,
    pub warm_create: bool,
    pub disable_prewarm: bool,
    pub kvm_path: PathBuf,
    pub proxy_bind_addr: SocketAddr,
    pub proxy_advertise_host: Option<String>,
    pub rootfs_fs: RootfsFsMode,
    pub metrics_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    pub http_auth_token: Option<String>,
    pub http_allow_remote: bool,
    pub http_agent_token: Option<String>,
    pub node_id: Option<String>,
    pub node_labels: BTreeMap<String, String>,
    pub max_sandboxes: u32,
    pub mem_reserve_mib: u64,
    pub hub_tunnel_url: Option<String>,
    pub hub_host_id: Option<String>,
    pub hub_tunnel_token: Option<String>,
    pub hub_ca_cert: Option<PathBuf>,
    pub artifact_s3_endpoint: Option<String>,
    pub artifact_s3_bucket: Option<String>,
    pub artifact_s3_region: String,
    pub artifact_s3_prefix: Option<String>,
    pub artifact_s3_access_key: Option<String>,
    pub artifact_s3_secret_key: Option<String>,
    pub artifact_s3_session_token: Option<String>,
    pub artifact_s3_ca_cert: Option<PathBuf>,
    pub artifact_s3_allow_http: bool,
}

impl fmt::Debug for DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonConfig")
            .field("socket_path", &self.socket_path)
            .field("assets_dir", &self.assets_dir)
            .field("state_dir", &self.state_dir)
            .field("vmm_bin", &self.vmm_bin)
            .field("spare_pool_size", &self.spare_pool_size)
            .field("default_vcpu_count", &self.default_vcpu_count)
            .field("default_mem_size_mib", &self.default_mem_size_mib)
            .field(
                "default_command_timeout_ms",
                &self.default_command_timeout_ms,
            )
            .field("warm_create", &self.warm_create)
            .field("disable_prewarm", &self.disable_prewarm)
            .field("kvm_path", &self.kvm_path)
            .field("proxy_bind_addr", &self.proxy_bind_addr)
            .field("proxy_advertise_host", &self.proxy_advertise_host)
            .field("rootfs_fs", &self.rootfs_fs)
            .field("metrics_addr", &self.metrics_addr)
            .field("http_addr", &self.http_addr)
            .field(
                "http_auth_token",
                &self.http_auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("http_allow_remote", &self.http_allow_remote)
            .field(
                "http_agent_token",
                &self.http_agent_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("node_id", &self.node_id)
            .field("node_labels", &self.node_labels)
            .field("max_sandboxes", &self.max_sandboxes)
            .field("mem_reserve_mib", &self.mem_reserve_mib)
            .field("hub_tunnel_url", &self.hub_tunnel_url)
            .field("hub_host_id", &self.hub_host_id)
            .field(
                "hub_tunnel_token",
                &self.hub_tunnel_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("hub_ca_cert", &self.hub_ca_cert)
            .field("artifact_s3_endpoint", &self.artifact_s3_endpoint)
            .field("artifact_s3_bucket", &self.artifact_s3_bucket)
            .field("artifact_s3_region", &self.artifact_s3_region)
            .field("artifact_s3_prefix", &self.artifact_s3_prefix)
            .field("artifact_s3_access_key", &self.artifact_s3_access_key)
            .field(
                "artifact_s3_secret_key",
                &self.artifact_s3_secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "artifact_s3_session_token",
                &self
                    .artifact_s3_session_token
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("artifact_s3_ca_cert", &self.artifact_s3_ca_cert)
            .field("artifact_s3_allow_http", &self.artifact_s3_allow_http)
            .finish()
    }
}

/// Validate that an HTTP gateway bind address is loopback-bound (`127.0.0.1` or `::1`).
///
/// # Errors
/// Returns an error if `addr` is not a loopback IP address.
pub fn validate_http_addr(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("--http-addr must be loopback-bound (127.0.0.1 or ::1), got {addr}");
    }
    Ok(())
}

/// Validate that an optional HTTP gateway bearer token is non-empty when provided.
///
/// # Errors
/// Returns an error if `token` is `Some("")`.
pub fn validate_http_auth_token(token: Option<&str>) -> Result<()> {
    if let Some(t) = token
        && t.is_empty()
    {
        bail!("--http-auth-token must not be empty");
    }
    Ok(())
}

/// Validate that an optional static HTTP agent bearer token is non-empty when provided.
///
/// # Errors
/// Returns an error if `token` is `Some("")`.
pub fn validate_http_agent_token(token: Option<&str>) -> Result<()> {
    if let Some(t) = token
        && t.is_empty()
    {
        bail!("--http-agent-token must not be empty");
    }
    Ok(())
}

/// Minimum required length (in bytes) for `--http-auth-token` when binding non-loopback addresses.
pub const MIN_REMOTE_OPERATOR_TOKEN_LEN: usize = 32;

/// Validate an HTTP gateway bind configuration, failing closed on non-loopback addresses unless
/// both `allow_remote` is `true` and `operator_token` is at least 32 characters long.
///
/// # Errors
/// Returns an error if `operator_token` is `Some("")`, or if `addr` is non-loopback without
/// explicit `allow_remote == true` and a >= 32-character `operator_token`.
pub fn validate_http_bind(
    addr: SocketAddr,
    allow_remote: bool,
    operator_token: Option<&str>,
) -> Result<()> {
    validate_http_auth_token(operator_token)?;
    if !addr.ip().is_loopback() {
        if !allow_remote {
            bail!("refusing non-loopback HTTP bind on {addr} without --http-allow-remote");
        }
        let valid_len = operator_token.is_some_and(|t| t.len() >= MIN_REMOTE_OPERATOR_TOKEN_LEN);
        if !valid_len {
            bail!(
                "non-loopback HTTP bind on {addr} requires an operator bearer token \
                 (--http-auth-token) of at least {MIN_REMOTE_OPERATOR_TOKEN_LEN} characters"
            );
        }
    }
    Ok(())
}

impl DaemonConfig {
    /// Build a resolved [`DaemonConfig`] from parsed [`CliArgs`].
    #[must_use]
    pub fn from_cli(args: CliArgs) -> Self {
        let socket_path = resolve_socket_path(args.socket.as_deref());
        let assets_dir = resolve_assets_dir(args.assets_dir.as_deref());
        let state_dir = resolve_state_dir(args.state_dir.as_deref());
        let vmm_bin = resolve_vmm_bin(args.vmm_bin.as_deref());
        Self {
            socket_path,
            assets_dir,
            state_dir,
            vmm_bin,
            spare_pool_size: args.spare_pool_size,
            default_vcpu_count: args.default_vcpu_count.max(1),
            default_mem_size_mib: args.default_mem_size_mib.max(64),
            default_command_timeout_ms: args.default_command_timeout_ms.max(1_000),
            warm_create: args.warm_create,
            disable_prewarm: args.disable_prewarm,
            kvm_path: args.kvm_path,
            proxy_bind_addr: args.proxy_bind_addr,
            proxy_advertise_host: args.proxy_advertise_host,
            rootfs_fs: args.rootfs_fs,
            metrics_addr: args.metrics_addr,
            http_addr: args.http_addr,
            http_auth_token: args.http_auth_token,
            http_allow_remote: args.http_allow_remote,
            http_agent_token: args.http_agent_token,
            node_id: args.node_id,
            node_labels: args.node_labels.into_iter().collect(),
            max_sandboxes: args.max_sandboxes.max(1),
            mem_reserve_mib: args.mem_reserve_mib,
            hub_tunnel_url: args.hub_tunnel_url,
            hub_host_id: args.hub_host_id,
            hub_tunnel_token: args.hub_tunnel_token,
            hub_ca_cert: args.hub_ca_cert,
            artifact_s3_endpoint: args.artifact_s3_endpoint,
            artifact_s3_bucket: args.artifact_s3_bucket,
            artifact_s3_region: args.artifact_s3_region,
            artifact_s3_prefix: args.artifact_s3_prefix,
            artifact_s3_access_key: args.artifact_s3_access_key,
            artifact_s3_secret_key: args.artifact_s3_secret_key,
            artifact_s3_session_token: args.artifact_s3_session_token,
            artifact_s3_ca_cert: args.artifact_s3_ca_cert,
            artifact_s3_allow_http: args.artifact_s3_allow_http,
        }
    }

    /// Directory under `state_dir` holding per-sandbox workdirs (`api.sock`, `ctrl.sock`, logs).
    #[must_use]
    pub fn sandboxes_dir(&self) -> PathBuf {
        self.state_dir.join("sandboxes")
    }

    /// Directory under `state_dir` holding checkpoint snapshot & memory files.
    #[must_use]
    pub fn checkpoints_dir(&self) -> PathBuf {
        self.state_dir.join("checkpoints")
    }

    /// Directory under `state_dir` holding the host-side content-addressed workspace store
    /// (`pumice-cas`).
    #[must_use]
    pub fn workspaces_dir(&self) -> PathBuf {
        self.state_dir.join("workspaces")
    }

    /// Directory under `state_dir` holding persistent CoW workspace disks (`pumice-disk`).
    #[must_use]
    pub fn disks_dir(&self) -> PathBuf {
        self.state_dir.join("disks")
    }
}

/// Resolve the default UDS socket path:
/// `$XDG_RUNTIME_DIR/pumice/pumiced.sock`, falling back to `/tmp/pumice-<euid>/pumiced.sock`.
#[must_use]
pub fn default_socket_path() -> PathBuf {
    if let Ok(xdg_runtime) = env::var("XDG_RUNTIME_DIR")
        && !xdg_runtime.is_empty()
    {
        return PathBuf::from(xdg_runtime)
            .join("pumice")
            .join(DEFAULT_SOCKET_NAME);
    }
    // SAFETY: `geteuid` is always safe and has no preconditions.
    let euid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/pumice-{euid}")).join(DEFAULT_SOCKET_NAME)
}

/// Resolve the UDS socket path from explicit arg, `PUMICE_SOCKET`, or default.
#[must_use]
pub fn resolve_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_SOCKET")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    default_socket_path()
}

/// Resolve offline assets directory:
/// explicit -> `$PUMICE_ASSETS_DIR` -> `$XDG_DATA_HOME/pumice/assets/default`
/// -> `$HOME/.local/share/pumice/assets/default`.
#[must_use]
pub fn resolve_assets_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_ASSETS_DIR")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        return PathBuf::from(xdg_data)
            .join("pumice")
            .join("assets")
            .join("default");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("pumice")
            .join("assets")
            .join("default");
    }
    PathBuf::from(".local/share/pumice/assets/default")
}

/// Resolve daemon state directory:
/// explicit -> `$PUMICE_STATE_DIR` -> `$XDG_STATE_HOME/pumice` -> `$HOME/.local/state/pumice`.
#[must_use]
pub fn resolve_state_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_STATE_DIR")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    if let Ok(xdg_state) = env::var("XDG_STATE_HOME")
        && !xdg_state.is_empty()
    {
        return PathBuf::from(xdg_state).join("pumice");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("state")
            .join("pumice");
    }
    // SAFETY: `geteuid` is always safe and has no preconditions.
    let euid = unsafe { libc::geteuid() };
    PathBuf::from(format!("/tmp/pumice-{euid}-state"))
}

/// Locate the `pumice-vmm` binary from explicit path, `PUMICE_VMM_BIN`,
/// sibling of `pumiced`, `PATH`, or workspace `target/{release,debug}/pumice-vmm`.
#[must_use]
pub fn resolve_vmm_bin(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return is_executable_file(path)
            .then(|| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    }
    if let Ok(from_env) = env::var("PUMICE_VMM_BIN")
        && !from_env.is_empty()
    {
        let p = PathBuf::from(from_env);
        if is_executable_file(&p) {
            return Some(fs::canonicalize(&p).unwrap_or(p));
        }
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("pumice-vmm");
        if is_executable_file(&sibling) {
            return Some(sibling);
        }
        // Check target/release and target/debug when running from cargo test/target.
        for ancestor in dir.ancestors().take(4) {
            for rel in [
                "release/pumice-vmm",
                "debug/pumice-vmm",
                "target/release/pumice-vmm",
                "target/debug/pumice-vmm",
            ] {
                let candidate = ancestor.join(rel);
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    if let Some(found) = find_in_path("pumice-vmm") {
        return Some(found);
    }
    let arch = std::env::consts::ARCH;
    for rel in [
        "target/release/pumice-vmm".to_string(),
        "target/debug/pumice-vmm".to_string(),
        format!("build/cargo_target/{arch}-unknown-linux-gnu/release/pumice-vmm"),
        format!("build/cargo_target/{arch}-unknown-linux-gnu/debug/pumice-vmm"),
        format!("build/cargo_target/{arch}-unknown-linux-musl/release/pumice-vmm"),
        format!("build/cargo_target/{arch}-unknown-linux-musl/debug/pumice-vmm"),
    ] {
        let candidate = PathBuf::from(rel);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Derive the daemon PID file path alongside the socket path.
#[must_use]
pub fn pid_file_for_socket(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join(DEFAULT_PID_NAME)
}

/// Derive the daemon lock file path alongside the socket path.
#[must_use]
pub fn lock_file_for_socket(socket_path: &Path) -> PathBuf {
    socket_path
        .parent()
        .unwrap_or_else(|| Path::new("/tmp"))
        .join(DEFAULT_LOCK_NAME)
}

/// Search `PATH` for an executable file named `binary`.
#[must_use]
pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Return `true` if `path` is a regular file with any executable bit set.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

/// Ensure a runtime directory exists with strict `0700` permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to chmod 0700 {}", dir.display()))?;
    Ok(())
}

/// Exclusive `flock` guard preventing concurrent `pumiced` instances on the same socket.
#[derive(Debug)]
pub struct InstanceLock {
    _file: File,
    lock_path: PathBuf,
    pid_path: PathBuf,
    socket_path: PathBuf,
}

impl InstanceLock {
    /// Acquire a non-blocking exclusive `flock` beside `socket_path` and write `pumiced.pid`.
    pub fn acquire(socket_path: &Path) -> Result<Self> {
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/tmp"));
        ensure_private_dir(parent)?;

        let lock_path = lock_file_for_socket(socket_path);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open lockfile {}", lock_path.display()))?;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));

        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor for the lifetime of `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                bail!(
                    "another pumiced instance is already running (lock held on {})",
                    lock_path.display()
                );
            }
            return Err(err)
                .with_context(|| format!("failed to acquire flock on {}", lock_path.display()));
        }

        let pid_path = pid_file_for_socket(socket_path);
        let mut pid_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&pid_path)
            .with_context(|| format!("failed to write PID file {}", pid_path.display()))?;
        writeln!(pid_file, "{}", std::process::id())
            .with_context(|| format!("failed to write PID to {}", pid_path.display()))?;
        let _ = fs::set_permissions(&pid_path, fs::Permissions::from_mode(0o600));

        Ok(Self {
            _file: file,
            lock_path,
            pid_path,
            socket_path: socket_path.to_path_buf(),
        })
    }

    /// Path to the lock file.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Path to the PID file.
    #[must_use]
    pub fn pid_path(&self) -> &Path {
        &self.pid_path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.socket_path);
        let _ = fs::remove_file(&self.pid_path);
        // Explicitly unlock the open file description so the lock is released immediately even
        // if another thread is momentarily mid-fork before exec closes the O_CLOEXEC fd.
        // SAFETY: `self._file.as_raw_fd()` is a valid open file descriptor until `self._file`
        // drops.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flock_prevents_double_start_and_cleans_up_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_dir = tmp.path().join("run");
        let sock = sock_dir.join("pumiced.sock");

        let lock1 = InstanceLock::acquire(&sock).unwrap();
        let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let pid_text = fs::read_to_string(lock1.pid_path()).unwrap();
        assert_eq!(pid_text.trim(), std::process::id().to_string());

        let err = InstanceLock::acquire(&sock).unwrap_err();
        assert!(
            err.to_string().contains("already running"),
            "unexpected error: {err}"
        );

        let pid_path = lock1.pid_path().to_path_buf();
        drop(lock1);
        assert!(!pid_path.exists());

        let lock2 = InstanceLock::acquire(&sock).unwrap();
        assert!(lock2.pid_path().exists());
    }

    #[test]
    fn pid_and_lock_paths_sit_beside_socket() {
        let sock = Path::new("/run/user/1000/pumice/pumiced.sock");
        assert_eq!(
            pid_file_for_socket(sock),
            PathBuf::from("/run/user/1000/pumice/pumiced.pid")
        );
        assert_eq!(
            lock_file_for_socket(sock),
            PathBuf::from("/run/user/1000/pumice/pumiced.lock")
        );
    }

    #[test]
    fn cli_args_parse_rootfs_fs_modes_with_auto_default() {
        use clap::Parser;

        let default_args = CliArgs::parse_from(["pumiced"]);
        assert_eq!(default_args.rootfs_fs, RootfsFsMode::Auto);

        let ext4_args = CliArgs::parse_from(["pumiced", "--rootfs-fs", "ext4"]);
        assert_eq!(ext4_args.rootfs_fs, RootfsFsMode::Ext4);

        let erofs_args = CliArgs::parse_from(["pumiced", "--rootfs-fs", "erofs"]);
        assert_eq!(erofs_args.rootfs_fs, RootfsFsMode::Erofs);
        assert!(default_args.metrics_addr.is_none());

        let metrics_args = CliArgs::parse_from(["pumiced", "--metrics-addr", "127.0.0.1:9090"]);
        assert_eq!(
            metrics_args.metrics_addr,
            Some("127.0.0.1:9090".parse().unwrap())
        );
        assert!(default_args.http_addr.is_none());
        assert!(default_args.http_auth_token.is_none());

        let http_args = CliArgs::parse_from([
            "pumiced",
            "--http-addr",
            "127.0.0.1:8080",
            "--http-auth-token",
            "super-secret-token",
        ]);
        assert_eq!(http_args.http_addr, Some("127.0.0.1:8080".parse().unwrap()));
        assert!(!format!("{http_args:?}").contains("super-secret-token"));
        let http_cfg = DaemonConfig::from_cli(http_args);
        assert!(!format!("{http_cfg:?}").contains("super-secret-token"));
    }

    #[test]
    fn validate_http_addr_accepts_loopback_and_rejects_non_loopback() {
        validate_http_addr("127.0.0.1:8080".parse().unwrap()).unwrap();
        validate_http_addr("[::1]:0".parse().unwrap()).unwrap();
        let err = validate_http_addr("0.0.0.0:8080".parse().unwrap()).unwrap_err();
        assert!(
            err.to_string().contains("loopback"),
            "unexpected err: {err}"
        );
        let err_v6 = validate_http_addr("[::]:8080".parse().unwrap()).unwrap_err();
        assert!(
            err_v6.to_string().contains("loopback"),
            "unexpected err: {err_v6}"
        );
    }

    #[test]
    fn validate_http_bind_enforces_remote_opt_in_and_operator_token_length() {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let remote: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let strong_token = "pumice-operator-token-0123456789ab";
        assert!(strong_token.len() >= 32);

        validate_http_bind(loopback, false, None).unwrap();
        validate_http_bind(loopback, false, Some("short")).unwrap();
        assert!(validate_http_bind(loopback, false, Some("")).is_err());

        assert!(validate_http_bind(remote, false, Some(strong_token)).is_err());
        assert!(validate_http_bind(remote, true, None).is_err());
        assert!(validate_http_bind(remote, true, Some("too-short-token")).is_err());
        validate_http_bind(remote, true, Some(strong_token)).unwrap();

        let args = CliArgs::parse_from([
            "pumiced",
            "--http-allow-remote",
            "--http-agent-token",
            "agent-secret-token",
        ]);
        assert!(args.http_allow_remote);
        assert!(!format!("{args:?}").contains("agent-secret-token"));
        let cfg = DaemonConfig::from_cli(args);
        assert!(cfg.http_allow_remote);
        assert!(!format!("{cfg:?}").contains("agent-secret-token"));
    }

    #[test]
    fn cli_args_parse_and_validate_node_fleet_flags() {
        use clap::Parser;

        let args = CliArgs::parse_from([
            "pumiced",
            "--node-id",
            "node-fsn1-01",
            "--node-label",
            "tier=untrusted-pr",
            "--node-label",
            "zone=eu",
            "--max-sandboxes",
            "32",
            "--mem-reserve-mib",
            "2048",
        ]);
        let cfg = DaemonConfig::from_cli(args);
        assert_eq!(cfg.node_id.as_deref(), Some("node-fsn1-01"));
        assert_eq!(
            cfg.node_labels,
            BTreeMap::from([
                ("tier".to_owned(), "untrusted-pr".to_owned()),
                ("zone".to_owned(), "eu".to_owned()),
            ])
        );
        assert_eq!(cfg.max_sandboxes, 32);
        assert_eq!(cfg.mem_reserve_mib, 2048);

        let _ = CliArgs::try_parse_from(["pumiced", "--node-label", "missing_equals"]).unwrap_err();
        let _ = CliArgs::try_parse_from(["pumiced", "--node-label", "empty="]).unwrap_err();
        let _ = CliArgs::try_parse_from(["pumiced", "--node-label", "=empty"]).unwrap_err();
        let _ = CliArgs::try_parse_from(["pumiced", "--node-id", "  "]).unwrap_err();
        let _ = CliArgs::try_parse_from(["pumiced", "--max-sandboxes", "0"]).unwrap_err();
    }
}

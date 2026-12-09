use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use pumice_proto::v1::{
    NetworkConfig, PersistentDiskConfig, ProxyUpstreamTlsMode, SecretPlaceholderConfig,
    WorkspaceConfig,
};

use super::specs::{
    parse_cache_spec, parse_disk_spec, parse_mount_spec, parse_secret_placeholder_spec,
};
use crate::archive::{DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES};
use crate::commands::checkpoint::CreateCheckpointArgs;
use crate::commands::{parse_key_val, resolve_host_path_string};

#[derive(Debug, Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    pub action: SandboxAction,
}

#[derive(Debug, Subcommand)]
pub enum SandboxAction {
    /// Boot a fresh sandbox from the offline base image.
    Create(CreateArgs),
    /// List sandboxes.
    Ls(LsArgs),
    /// Inspect a single sandbox.
    Get(GetArgs),
    /// Execute a command inside a sandbox with live output streaming.
    Run(RunArgs),
    /// Copy files or directories between host and sandbox.
    Cp(CpArgs),
    /// Stop and remove a sandbox.
    Rm(RmArgs),
    /// Fork a sandbox from a warm baseline checkpoint.
    Fork(ForkArgs),
    /// Roll back a forked sandbox in place to its parent checkpoint.
    Rollback(RollbackArgs),
    /// Capture a warm baseline checkpoint from a READY sandbox.
    Checkpoint(CreateCheckpointArgs),
    /// Attach to an existing named persistent PTY session inside a sandbox.
    Attach(AttachArgs),
    /// List named persistent PTY sessions inside a sandbox.
    Sessions(SessionsArgs),
    /// Close (terminate and remove) a named persistent PTY session inside a sandbox.
    CloseSession(CloseSessionArgs),
    /// Hot-update network egress policy, TLS/MITM settings, or disable networking on a sandbox.
    UpdateNetwork(UpdateNetworkArgs),
    /// Hot-reload host-side secret values (or replace secret bindings) for a networked sandbox.
    ReloadSecrets(ReloadSecretsArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpstreamTlsModeArg {
    /// Disable automatic HTTP-to-HTTPS upstream TLS upgrades.
    None,
    /// Upgrade all allowlisted plain HTTP requests to HTTPS.
    All,
    /// Upgrade plain HTTP requests only for hosts specified via `--upstream-tls-host`.
    Matched,
}

impl From<UpstreamTlsModeArg> for ProxyUpstreamTlsMode {
    fn from(mode: UpstreamTlsModeArg) -> Self {
        match mode {
            UpstreamTlsModeArg::None => Self::Unspecified,
            UpstreamTlsModeArg::All => Self::AllAllowlisted,
            UpstreamTlsModeArg::Matched => Self::MatchedHosts,
        }
    }
}

/// Shared Path B network egress proxy, TLS Mode 1/2, zero-trust secret placeholder, CAS workspace,
/// and persistent CoW disk flags for `pumice sandbox create` and `pumice sandbox fork`.
#[derive(Debug, Args, Default)]
pub struct SandboxExtensionArgs {
    /// Enable host-side default-deny egress proxy for this sandbox (ADR-0001).
    #[arg(long)]
    pub network: bool,

    /// Allowlisted outbound host/CIDR/port spec (repeatable; implies `--network`).
    #[arg(long = "allow-host")]
    pub allow_hosts: Vec<String>,

    /// Deny HTTP `CONNECT` tunneling even to allowlisted hosts (implies `--network`).
    #[arg(long)]
    pub deny_connect: bool,

    /// Zero-trust host-side secret placeholder binding (repeatable; implies `--network`).
    /// Format: `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
    /// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
    #[arg(long = "secret", value_parser = parse_secret_placeholder_spec)]
    pub secrets: Vec<SecretPlaceholderConfig>,

    /// Mode 1 upstream HTTP->HTTPS TLS upgrade policy (`none`, `all`, or `matched`;
    /// `all`/`matched` imply `--network`).
    #[arg(long, value_enum)]
    pub upstream_tls_mode: Option<UpstreamTlsModeArg>,

    /// Host spec for `--upstream-tls-mode matched` HTTP->HTTPS upgrade (repeatable).
    #[arg(long = "upstream-tls-host")]
    pub upstream_tls_hosts: Vec<String>,

    /// Mode 2 opt-in TLS `CONNECT` MITM inspection with an ephemeral host-only root CA (implies
    /// `--network`).
    #[arg(long)]
    pub enable_mitm: bool,

    /// Host/port spec opted into `CONNECT` MITM inspection (repeatable; requires `--enable-mitm`).
    #[arg(long = "mitm-host")]
    pub mitm_hosts: Vec<String>,

    /// Guest path where the ephemeral MITM root CA PEM certificate is exposed (requires
    /// `--enable-mitm`).
    #[arg(long)]
    pub mitm_ca_guest_path: Option<String>,

    /// Attach an existing host-side CAS workspace branch (synced on startup, zero guest FUSE).
    #[arg(long)]
    pub workspace_branch: Option<String>,

    /// Snapshot a host directory or Git repo into host-side CAS and sync on startup.
    #[arg(long)]
    pub workspace_dir: Option<PathBuf>,

    /// Guest destination directory for workspace sync (defaults to `/workspace`).
    #[arg(long)]
    pub workspace_mount: Option<String>,

    /// Record Git repository metadata (`HEAD`, branch, clean state) for `--workspace-dir`.
    #[arg(long)]
    pub workspace_git: bool,

    /// Mount a host directory into the sandbox via an isolated CAS workspace snapshot
    /// (`<HOST_DIR>[:<GUEST_DIR>[:rw]]`, defaults guest path to `/workspace`).
    /// Auto-enables Git metadata tracking when `<HOST_DIR>/.git` exists.
    #[arg(short = 'v', long = "mount", alias = "copy-mount")]
    pub mount: Option<String>,

    /// Attach a persistent CoW disk (`<ID>[:<MOUNT_PATH>[:ro]]`).
    #[arg(long, value_parser = parse_disk_spec)]
    pub disk: Option<PersistentDiskConfig>,

    /// Attach an ephemeral CoW clone of an immutable cache base (`<KEY>[:<MOUNT_PATH>[:ro]]`).
    #[arg(long, conflicts_with = "disk", value_parser = parse_cache_spec)]
    pub cache: Option<PersistentDiskConfig>,
}

impl SandboxExtensionArgs {
    pub(super) fn to_disk_config(&self) -> Option<PersistentDiskConfig> {
        self.disk.clone().or_else(|| self.cache.clone())
    }

    pub(super) fn to_network_config(&self) -> Result<Option<NetworkConfig>> {
        let has_active_tls_mode = matches!(
            self.upstream_tls_mode,
            Some(UpstreamTlsModeArg::All | UpstreamTlsModeArg::Matched)
        );
        let enabled = self.network
            || !self.allow_hosts.is_empty()
            || !self.secrets.is_empty()
            || self.deny_connect
            || has_active_tls_mode
            || self.enable_mitm;

        build_network_config_inner(
            enabled,
            &self.allow_hosts,
            self.deny_connect,
            &self.secrets,
            self.upstream_tls_mode,
            &self.upstream_tls_hosts,
            self.enable_mitm,
            &self.mitm_hosts,
            self.mitm_ca_guest_path.as_deref(),
        )
    }

    pub(super) fn to_workspace_config(&self) -> Result<Option<WorkspaceConfig>> {
        if let Some(ref mount_spec) = self.mount {
            if self.workspace_dir.is_some()
                || self.workspace_mount.is_some()
                || self.workspace_branch.is_some()
            {
                bail!(
                    "--mount / -v cannot be combined with --workspace-dir, --workspace-mount, or --workspace-branch"
                );
            }
            let (host_path, guest_path) = parse_mount_spec(mount_spec)?;
            let host_repo_path = resolve_host_path_string(&host_path)?;
            let git_repo = self.workspace_git || Path::new(&host_repo_path).join(".git").exists();
            return Ok(Some(WorkspaceConfig {
                host_repo_path,
                mount_path: guest_path.unwrap_or_default(),
                read_only_anchor: false,
                branch: String::new(),
                git_repo,
            }));
        }

        if self.workspace_branch.is_none() && self.workspace_dir.is_none() {
            if self.workspace_mount.is_some() || self.workspace_git {
                bail!(
                    "--workspace-mount and --workspace-git require --workspace-branch, \
                     --workspace-dir, or --mount"
                );
            }
            return Ok(None);
        }
        let host_repo_path = match self.workspace_dir.as_deref() {
            Some(path) => resolve_host_path_string(path)?,
            None => String::new(),
        };
        Ok(Some(WorkspaceConfig {
            host_repo_path,
            mount_path: self.workspace_mount.clone().unwrap_or_default(),
            read_only_anchor: false,
            branch: self.workspace_branch.clone().unwrap_or_default(),
            git_repo: self.workspace_git,
        }))
    }
}

#[derive(Debug, Args, Default)]
pub struct ProjectConfigFlagArgs {
    /// Path to a `pumice.toml` project config (defaults to upward discovery from CWD).
    #[arg(long = "config", env = "PUMICE_PROJECT_CONFIG")]
    pub config: Option<PathBuf>,

    /// Disable automatic upward discovery of `pumice.toml`.
    #[arg(long)]
    pub no_project_config: bool,
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Optional human-readable sandbox name.
    #[arg(long)]
    pub name: Option<String>,

    /// vCPU count (defaults to daemon setting).
    #[arg(long)]
    pub vcpus: Option<u32>,

    /// Guest RAM in MiB (defaults to daemon setting).
    #[arg(long)]
    pub mem_mib: Option<u32>,

    /// Explicitly request a cold boot from the base image (default in MVP 1).
    #[arg(long)]
    pub cold: bool,

    /// Imported image name (from `pumice image ls`, or `default`).
    #[arg(long, conflicts_with = "assets_dir")]
    pub image: Option<String>,

    /// Directory where imported images are stored (used with `--image`).
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,

    /// Override offline assets directory for this sandbox.
    #[arg(long)]
    pub assets_dir: Option<PathBuf>,

    /// Environment variable overrides (`KEY=VAL`).
    #[arg(long = "env", value_parser = parse_key_val)]
    pub env: Vec<(String, String)>,

    /// Sandbox labels (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,

    /// Boot timeout in milliseconds.
    #[arg(long)]
    pub boot_timeout_ms: Option<u64>,

    #[command(flatten)]
    pub extensions: SandboxExtensionArgs,

    #[command(flatten)]
    pub project_config: ProjectConfigFlagArgs,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// Filter by sandbox state (e.g. READY, RUNNING, FAILED).
    #[arg(long = "state")]
    pub states: Vec<String>,

    /// Filter by parent checkpoint ID.
    #[arg(long)]
    pub checkpoint: Option<String>,

    /// Filter by label (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,
}

#[derive(Debug, Args)]
pub struct GetArgs {
    /// Sandbox ID.
    pub id: String,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Sandbox ID.
    pub id: String,

    /// Working directory inside the guest.
    #[arg(long)]
    pub cwd: Option<String>,

    /// Environment variables (`KEY=VAL`).
    #[arg(long = "env", value_parser = parse_key_val)]
    pub env: Vec<(String, String)>,

    /// Command timeout in milliseconds.
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Keep stdin open and forward stdin/EOF to the guest command.
    #[arg(short = 'i', long)]
    pub interactive: bool,

    /// Allocate a guest PTY (and enable raw terminal mode when stdin is a TTY).
    #[arg(short = 't', long)]
    pub tty: bool,

    /// Guest `TERM` environment variable when `--tty` is set.
    #[arg(long)]
    pub term: Option<String>,

    /// Initial PTY column count (auto-detected from host terminal if omitted).
    #[arg(long)]
    pub cols: Option<u32>,

    /// Initial PTY row count (auto-detected from host terminal if omitted).
    #[arg(long)]
    pub rows: Option<u32>,

    /// Named persistent PTY session ID (requires `--tty`).
    #[arg(long = "session")]
    pub session: Option<String>,

    /// Keep the named PTY session alive in the guest if the client disconnects (requires `--tty`
    /// and `--session`).
    #[arg(long = "detach-on-disconnect")]
    pub detach_on_disconnect: bool,

    /// Command and arguments to execute (use `-- <cmd...>`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AttachArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Named persistent PTY session ID.
    pub session_id: String,

    /// Maximum scrollback bytes to replay on attach (0 = daemon default).
    #[arg(long)]
    pub replay_bytes: Option<u32>,

    /// Override PTY column count on attach.
    #[arg(long)]
    pub cols: Option<u32>,

    /// Override PTY row count on attach.
    #[arg(long)]
    pub rows: Option<u32>,

    /// Guest `TERM` override (optional).
    #[arg(long)]
    pub term: Option<String>,
}

#[derive(Debug, Args)]
pub struct SessionsArgs {
    /// Sandbox ID.
    pub sandbox_id: String,
}

#[derive(Debug, Args)]
pub struct CloseSessionArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Named persistent PTY session ID.
    pub session_id: String,

    /// Optional POSIX signal number (defaults to SIGKILL on daemon).
    #[arg(long)]
    pub signal: Option<i32>,
}

#[derive(Debug, Args)]
pub struct CpArgs {
    /// Source path (`<host_path>` or `<sandbox_id>:<guest_path>`).
    pub src: String,

    /// Destination path (`<sandbox_id>:<guest_path>` or `<host_path>`).
    pub dst: String,

    /// Maximum bytes allowed when copying from sandbox.
    #[arg(long, default_value_t = DEFAULT_MAX_COPY_BYTES)]
    pub max_bytes: u64,

    /// Maximum file count allowed when copying from sandbox.
    #[arg(long, default_value_t = DEFAULT_MAX_COPY_FILES)]
    pub max_files: u32,
}

#[derive(Debug, Args)]
pub struct RmArgs {
    /// Sandbox ID.
    pub id: String,

    /// Force removal even if running.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ForkArgs {
    /// Warm baseline checkpoint ID (falls back to `[runtime].checkpoint` in `pumice.toml`).
    pub checkpoint_id: Option<String>,

    /// Optional sandbox name.
    #[arg(long)]
    pub name: Option<String>,

    /// Sandbox labels (`KEY=VAL`).
    #[arg(long = "label", value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,

    /// Pre-warm hot checkpoint pages on fork.
    #[arg(long)]
    pub prewarm_hot_pages: bool,

    #[command(flatten)]
    pub extensions: SandboxExtensionArgs,

    #[command(flatten)]
    pub project_config: ProjectConfigFlagArgs,
}

#[derive(Debug, Args)]
pub struct RollbackArgs {
    /// Forked sandbox ID to roll back in place.
    pub sandbox_id: String,
}

#[derive(Debug, Args, Default)]
pub struct UpdateNetworkArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Disable networking on this sandbox (conflicts with any enabling/allow/secret/TLS/MITM flag).
    #[arg(long)]
    pub disable: bool,

    /// Enable host-side default-deny egress proxy for this sandbox.
    #[arg(long)]
    pub network: bool,

    /// Allowlisted outbound host/CIDR/port spec (repeatable).
    #[arg(long = "allow-host")]
    pub allow_hosts: Vec<String>,

    /// Deny HTTP `CONNECT` tunneling even to allowlisted hosts.
    #[arg(long)]
    pub deny_connect: bool,

    /// Zero-trust host-side secret placeholder binding (repeatable).
    /// Format: `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
    /// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
    #[arg(long = "secret", value_parser = parse_secret_placeholder_spec)]
    pub secrets: Vec<SecretPlaceholderConfig>,

    /// Mode 1 upstream HTTP->HTTPS TLS upgrade policy (`none`, `all`, or `matched`).
    #[arg(long = "upstream-tls-mode", alias = "upstream-tls", value_enum)]
    pub upstream_tls_mode: Option<UpstreamTlsModeArg>,

    /// Host spec for `--upstream-tls-mode matched` HTTP->HTTPS upgrade (repeatable).
    #[arg(long = "upstream-tls-host")]
    pub upstream_tls_hosts: Vec<String>,

    /// Mode 2 opt-in TLS `CONNECT` MITM inspection with an ephemeral host-only root CA.
    #[arg(long)]
    pub enable_mitm: bool,

    /// Host/port spec opted into `CONNECT` MITM inspection (repeatable; requires `--enable-mitm`).
    #[arg(long = "mitm-host")]
    pub mitm_hosts: Vec<String>,

    /// Guest path where the ephemeral MITM root CA PEM certificate is exposed (requires
    /// `--enable-mitm`).
    #[arg(long)]
    pub mitm_ca_guest_path: Option<String>,
}

impl UpdateNetworkArgs {
    pub(super) fn to_network_config(&self) -> Result<NetworkConfig> {
        if self.sandbox_id.trim().is_empty() {
            bail!("sandbox ID must not be empty");
        }
        let has_policy_flags = self.network
            || !self.allow_hosts.is_empty()
            || self.deny_connect
            || !self.secrets.is_empty()
            || self.upstream_tls_mode.is_some()
            || !self.upstream_tls_hosts.is_empty()
            || self.enable_mitm
            || !self.mitm_hosts.is_empty()
            || self.mitm_ca_guest_path.is_some();

        if self.disable && has_policy_flags {
            bail!(
                "--disable cannot be combined with --network, --allow-host, --deny-connect, \
                 --secret, TLS, or MITM flags"
            );
        }
        if self.disable {
            return Ok(NetworkConfig {
                enabled: false,
                ..Default::default()
            });
        }
        if !has_policy_flags {
            bail!(
                "specify --disable or at least one network policy flag (e.g. --network, \
                 --allow-host, --secret)"
            );
        }

        let cfg = build_network_config_inner(
            true,
            &self.allow_hosts,
            self.deny_connect,
            &self.secrets,
            self.upstream_tls_mode,
            &self.upstream_tls_hosts,
            self.enable_mitm,
            &self.mitm_hosts,
            self.mitm_ca_guest_path.as_deref(),
        )?
        .context("enabled network config unexpectedly produced None")?;
        Ok(cfg)
    }
}

#[derive(Debug, Args)]
pub struct ReloadSecretsArgs {
    /// Sandbox ID.
    pub sandbox_id: String,

    /// Optional replacement secret placeholder binding (repeatable). When omitted, `pumiced`
    /// re-reads existing host-side secret sources in place.
    /// Format: `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
    /// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
    #[arg(long = "secret", value_parser = parse_secret_placeholder_spec)]
    pub secrets: Vec<SecretPlaceholderConfig>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared network policy builder for create, fork, and update-network"
)]
fn build_network_config_inner(
    enabled: bool,
    allow_hosts: &[String],
    deny_connect: bool,
    raw_secrets: &[SecretPlaceholderConfig],
    upstream_tls_mode: Option<UpstreamTlsModeArg>,
    upstream_tls_hosts: &[String],
    enable_mitm: bool,
    mitm_hosts: &[String],
    mitm_ca_guest_path: Option<&str>,
) -> Result<Option<NetworkConfig>> {
    if allow_hosts.iter().any(|h| h.trim().is_empty()) {
        bail!("--allow-host must not be empty");
    }
    if upstream_tls_hosts.iter().any(|h| h.trim().is_empty()) {
        bail!("--upstream-tls-host must not be empty");
    }
    if !upstream_tls_hosts.is_empty() && upstream_tls_mode != Some(UpstreamTlsModeArg::Matched) {
        bail!("--upstream-tls-host requires --upstream-tls-mode matched");
    }
    if upstream_tls_mode == Some(UpstreamTlsModeArg::Matched) && upstream_tls_hosts.is_empty() {
        bail!("--upstream-tls-mode matched requires at least one --upstream-tls-host");
    }
    if mitm_hosts.iter().any(|h| h.trim().is_empty()) {
        bail!("--mitm-host must not be empty");
    }
    if !enable_mitm && !mitm_hosts.is_empty() {
        bail!("--mitm-host requires --enable-mitm");
    }
    if let Some(ca_path) = mitm_ca_guest_path {
        if ca_path.trim().is_empty() {
            bail!("--mitm-ca-guest-path must not be empty");
        }
        if !enable_mitm {
            bail!("--mitm-ca-guest-path requires --enable-mitm");
        }
    }
    if !enabled {
        return Ok(None);
    }

    let secrets = resolve_and_validate_secrets(raw_secrets)?;
    let upstream_tls_mode = upstream_tls_mode.map_or(
        ProxyUpstreamTlsMode::Unspecified,
        ProxyUpstreamTlsMode::from,
    );
    Ok(Some(NetworkConfig {
        enabled: true,
        allowed_hosts: allow_hosts.to_vec(),
        secrets,
        deny_connect,
        upstream_tls_mode: upstream_tls_mode as i32,
        upstream_tls_hosts: upstream_tls_hosts.to_vec(),
        enable_mitm,
        mitm_hosts: mitm_hosts.to_vec(),
        mitm_ca_guest_path: mitm_ca_guest_path.unwrap_or_default().to_string(),
    }))
}

pub(super) fn resolve_and_validate_secrets(
    raw_secrets: &[SecretPlaceholderConfig],
) -> Result<Vec<SecretPlaceholderConfig>> {
    let mut seen_names = HashSet::with_capacity(raw_secrets.len());
    let mut secrets = Vec::with_capacity(raw_secrets.len());
    for secret in raw_secrets {
        if matches!(
            secret.name.to_ascii_uppercase().as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
        ) {
            bail!(
                "secret placeholder '{}' conflicts with reserved proxy env var",
                secret.name
            );
        }
        if !seen_names.insert(secret.name.clone()) {
            bail!("duplicate secret placeholder '{}'", secret.name);
        }
        let mut resolved = secret.clone();
        if !resolved.host_file_path.is_empty() {
            resolved.host_file_path =
                resolve_host_path_string(Path::new(&resolved.host_file_path))?;
        }
        secrets.push(resolved);
    }
    Ok(secrets)
}

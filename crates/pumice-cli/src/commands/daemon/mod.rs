//! Local `pumiced` daemon lifecycle management (`pumice daemon start|stop|status|install|uninstall`).

mod lifecycle;
mod systemd;
#[cfg(test)]
mod tests;

use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::commands::CommandContext;
use crate::output::print_json;

pub use lifecycle::{ensure_daemon_running, find_in_path, is_executable_file, resolve_pumiced_bin};
pub use systemd::SYSTEMD_UNIT_NAME;

#[derive(Debug, Args)]
pub struct DaemonArgs {
    #[command(subcommand)]
    pub action: DaemonAction,
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Start the local `pumiced` daemon.
    Start(StartArgs),
    /// Stop the running `pumiced` daemon.
    Stop,
    /// Inspect `pumiced` status and capabilities.
    Status,
    /// Install a hardened `systemd --user` service unit (`pumiced.service`).
    Install(Box<InstallArgs>),
    /// Uninstall the `systemd --user` service unit (`pumiced.service`).
    Uninstall(UninstallArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootfsFsMode {
    /// Auto-detect rootfs from `manifest.json`.
    Auto,
    /// Require an `ext4` DAX rootfs.
    Ext4,
    /// Require an `erofs` DAX rootfs.
    Erofs,
}

impl RootfsFsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }
}

#[derive(Debug, Args)]
pub struct StartArgs {
    /// Run `pumiced` in the foreground instead of detaching.
    #[arg(long)]
    pub foreground: bool,

    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Explicit path to the `pumiced` binary.
    #[arg(long, env = "PUMICED_BIN")]
    pub pumiced_bin: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InstallArgs {
    /// Optional loopback bind address for read-only Prometheus `/metrics` endpoint
    /// (e.g. `127.0.0.1:9090` or `[::1]:9090`).
    #[arg(long, value_name = "ADDR")]
    pub metrics_addr: Option<SocketAddr>,

    /// Optional loopback bind address for the HTTP/OpenAPI 3.1 gateway
    /// (e.g. `127.0.0.1:8080` or `[::1]:8080`).
    #[arg(long, value_name = "ADDR")]
    pub http_addr: Option<SocketAddr>,

    /// Path to a `chmod 0600` systemd `EnvironmentFile` containing
    /// `PUMICE_HTTP_AUTH_TOKEN=<token>` for HTTP gateway bearer authentication.
    #[arg(long, value_name = "PATH")]
    pub http_auth_token_file: Option<PathBuf>,

    /// Rootfs filesystem selection (`auto`, `ext4`, or `erofs`).
    #[arg(long, value_enum)]
    pub rootfs_fs: Option<RootfsFsMode>,

    /// Directory containing offline base assets (`vmlinux`, `rootfs.ext4`, `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Directory for checkpoints, runtime work directories, and cached warm baselines.
    #[arg(long, env = "PUMICE_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Explicit path to the `pumice-vmm` binary.
    #[arg(long, env = "PUMICE_VMM_BIN")]
    pub vmm_bin: Option<PathBuf>,

    /// Explicit path to the `pumiced` binary.
    #[arg(long, env = "PUMICED_BIN")]
    pub pumiced_bin: Option<PathBuf>,

    /// Enable warm `C0` baseline forking on `CreateSandbox` by default.
    #[arg(long)]
    pub warm_create: bool,

    /// Enforce strict persistent-disk unmount before `CreateCheckpoint`
    /// (`Environment=PUMICE_STRICT_DISK_CHECKPOINT=1`).
    #[arg(long)]
    pub strict_disk_checkpoint: bool,

    /// Optional `pumice-hub` WebSocket reverse-tunnel base URL (`https://...` or `wss://...`).
    #[arg(long, env = "PUMICE_HUB_TUNNEL_URL")]
    pub hub_tunnel_url: Option<String>,

    /// Explicit enrolled host ID for `pumice-hub` NAT reverse tunnel (defaults to daemon node ID).
    #[arg(long, env = "PUMICE_HUB_HOST_ID")]
    pub hub_host_id: Option<String>,

    /// Custom PEM CA certificate file for verifying `pumice-hub` TLS certificates.
    #[arg(long, env = "PUMICE_HUB_CA_CERT")]
    pub hub_ca_cert: Option<PathBuf>,

    /// Private (`0600`) systemd `EnvironmentFile=` supplying `PUMICE_HUB_TUNNEL_TOKEN=` / `PUMICE_ARTIFACT_STORE_*`.
    #[arg(long)]
    pub hub_env_file: Option<PathBuf>,

    /// Target directory for `pumiced.service`
    /// (defaults to `$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`).
    #[arg(long)]
    pub unit_dir: Option<PathBuf>,

    /// Render the unit file without writing to disk or calling `systemctl`.
    #[arg(long)]
    pub dry_run: bool,

    /// Write the unit file without running `systemctl --user daemon-reload` or `enable --now`.
    #[arg(long)]
    pub no_enable: bool,

    /// Overwrite an existing `pumiced.service` unit file.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Directory containing `pumiced.service`
    /// (defaults to `$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`).
    #[arg(long)]
    pub unit_dir: Option<PathBuf>,

    /// Remove the unit file without running `systemctl --user disable --now` or `daemon-reload`.
    #[arg(long)]
    pub no_reload: bool,
}

#[derive(Debug, Serialize)]
struct DaemonInstallView {
    status: &'static str,
    unit_name: &'static str,
    unit_path: String,
    pumiced_bin: String,
    socket: String,
    dry_run: bool,
    installed: bool,
    enabled: bool,
    reloaded: bool,
    overwrote: bool,
    strict_disk_checkpoint: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_auth_token_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub_tunnel_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub_host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hub_env_file: Option<String>,
    unit_content: String,
}

#[derive(Debug, Serialize)]
struct DaemonUninstallView {
    status: &'static str,
    unit_name: &'static str,
    unit_path: String,
    removed: bool,
    disabled: bool,
    reloaded: bool,
    message: String,
}

pub async fn execute(ctx: &CommandContext, args: DaemonArgs) -> Result<ExitCode> {
    match args.action {
        DaemonAction::Start(start) => lifecycle::run_start(ctx, start).await,
        DaemonAction::Stop => lifecycle::run_stop(ctx).await,
        DaemonAction::Status => lifecycle::run_status(ctx).await,
        DaemonAction::Install(install) => run_install(ctx, *install).await,
        DaemonAction::Uninstall(uninstall) => run_uninstall(ctx, uninstall).await,
    }
}

async fn run_install(ctx: &CommandContext, args: InstallArgs) -> Result<ExitCode> {
    if let Some(addr) = args.metrics_addr {
        systemd::validate_loopback_addr(addr, "--metrics-addr")?;
    }
    if let Some(addr) = args.http_addr {
        systemd::validate_loopback_addr(addr, "--http-addr")?;
    }

    let resolved_bin = if args.dry_run {
        let bin = match args.pumiced_bin.as_deref() {
            Some(explicit) => explicit.to_path_buf(),
            None => resolve_pumiced_bin(None)?,
        };
        systemd::resolve_absolute_path(&bin, "--pumiced-bin")?
    } else {
        let bin = resolve_pumiced_bin(args.pumiced_bin.as_deref())?;
        let abs = systemd::resolve_absolute_path(&bin, "--pumiced-bin")?;
        if !is_executable_file(&abs) {
            bail!(
                "pumiced binary at {} is not executable (chmod +x required)",
                abs.display()
            );
        }
        abs
    };

    let socket_path = systemd::resolve_absolute_path(&ctx.socket_path, "--socket")?;
    let assets_dir = systemd::resolve_opt_path(args.assets_dir.as_deref(), "--assets-dir")?;
    let state_dir = systemd::resolve_opt_path(args.state_dir.as_deref(), "--state-dir")?;
    let vmm_bin = systemd::resolve_opt_path(args.vmm_bin.as_deref(), "--vmm-bin")?;
    let http_auth_token_file = systemd::resolve_opt_path(
        args.http_auth_token_file.as_deref(),
        "--http-auth-token-file",
    )?;
    if !args.dry_run
        && let Some(ref token_file) = http_auth_token_file
    {
        systemd::validate_http_auth_token_file(token_file)?;
    }
    let hub_ca_cert = systemd::resolve_opt_path(args.hub_ca_cert.as_deref(), "--hub-ca-cert")?;
    let hub_env_file = systemd::resolve_opt_path(args.hub_env_file.as_deref(), "--hub-env-file")?;
    if !args.dry_run
        && let Some(ref env_file) = hub_env_file
    {
        systemd::validate_http_auth_token_file(env_file)
            .context("invalid --hub-env-file (must be a private regular file)")?;
    }

    let unit_dir = systemd::resolve_unit_dir(args.unit_dir.as_deref())?;
    let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);
    let http_addr_view = args.http_addr.map(|addr| addr.to_string());
    let token_file_view = http_auth_token_file
        .as_ref()
        .map(|p| p.display().to_string());
    let hub_tunnel_url_view = args.hub_tunnel_url.clone();
    let hub_host_id_view = args.hub_host_id.clone();
    let hub_env_file_view = hub_env_file.as_ref().map(|p| p.display().to_string());

    let config = systemd::SystemdUnitConfig {
        pumiced_bin: resolved_bin.clone(),
        socket_path: socket_path.clone(),
        assets_dir,
        state_dir,
        vmm_bin,
        metrics_addr: args.metrics_addr,
        http_addr: args.http_addr,
        http_auth_token_file,
        rootfs_fs: args.rootfs_fs,
        warm_create: args.warm_create,
        strict_disk_checkpoint: args.strict_disk_checkpoint,
        hub_tunnel_url: args.hub_tunnel_url,
        hub_host_id: args.hub_host_id,
        hub_ca_cert,
        hub_env_file,
    };
    let unit_content = systemd::render_systemd_unit(&config)?;

    if args.dry_run {
        let view = DaemonInstallView {
            status: "dry_run",
            unit_name: SYSTEMD_UNIT_NAME,
            unit_path: unit_path.display().to_string(),
            pumiced_bin: resolved_bin.display().to_string(),
            socket: socket_path.display().to_string(),
            dry_run: true,
            installed: false,
            enabled: false,
            reloaded: false,
            overwrote: false,
            strict_disk_checkpoint: args.strict_disk_checkpoint,
            http_addr: http_addr_view,
            http_auth_token_file: token_file_view,
            hub_tunnel_url: hub_tunnel_url_view.clone(),
            hub_host_id: hub_host_id_view.clone(),
            hub_env_file: hub_env_file_view.clone(),
            unit_content: unit_content.clone(),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            print!("# Target: {}\n{unit_content}", unit_path.display());
        }
        return Ok(ExitCode::SUCCESS);
    }

    fs::create_dir_all(&unit_dir).with_context(|| {
        format!(
            "failed to create systemd user unit dir {}",
            unit_dir.display()
        )
    })?;

    let overwrote = write_unit_file(&unit_dir, &unit_path, &unit_content, args.force)?;
    let (reloaded, enabled) = if args.no_enable {
        (false, false)
    } else {
        systemd::run_systemctl_required(
            &["daemon-reload"],
            &format!("unit file was written to {}", unit_path.display()),
        )
        .await?;
        let note = format!(
            "unit file was written to {} (pass --no-enable when using a custom --unit-dir outside systemd's search path)",
            unit_path.display()
        );
        systemd::run_systemctl_required(&["enable", "--now", SYSTEMD_UNIT_NAME], &note).await?;
        (true, true)
    };

    let view = DaemonInstallView {
        status: if enabled { "enabled" } else { "installed" },
        unit_name: SYSTEMD_UNIT_NAME,
        unit_path: unit_path.display().to_string(),
        pumiced_bin: resolved_bin.display().to_string(),
        socket: socket_path.display().to_string(),
        dry_run: false,
        installed: true,
        enabled,
        reloaded,
        overwrote,
        strict_disk_checkpoint: args.strict_disk_checkpoint,
        http_addr: http_addr_view,
        http_auth_token_file: token_file_view,
        hub_tunnel_url: hub_tunnel_url_view,
        hub_host_id: hub_host_id_view,
        hub_env_file: hub_env_file_view,
        unit_content,
    };
    if ctx.json {
        print_json(&view)?;
    } else if enabled {
        println!(
            "Installed and enabled {SYSTEMD_UNIT_NAME} at {} (socket: {})",
            unit_path.display(),
            socket_path.display()
        );
    } else {
        println!("Installed {SYSTEMD_UNIT_NAME} at {}", unit_path.display());
        println!("Run the following to reload systemd and start the service:");
        println!("  systemctl --user daemon-reload");
        println!("  systemctl --user enable --now {SYSTEMD_UNIT_NAME}");
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_uninstall(ctx: &CommandContext, args: UninstallArgs) -> Result<ExitCode> {
    let unit_dir = systemd::resolve_unit_dir(args.unit_dir.as_deref())?;
    let unit_path = unit_dir.join(SYSTEMD_UNIT_NAME);

    let disabled = if args.no_reload {
        false
    } else {
        systemd::disable_unit_if_present(SYSTEMD_UNIT_NAME).await?
    };

    let removed = remove_unit_file_if_present(&unit_path)?;
    let reloaded = if args.no_reload {
        false
    } else {
        systemd::run_systemctl_required(
            &["daemon-reload"],
            "unit file removal completed, but systemd reload failed (pass --no-reload to skip)",
        )
        .await?;
        true
    };

    let status = if removed || disabled {
        "uninstalled"
    } else {
        "not_installed"
    };
    let message = if removed {
        format!(
            "uninstalled {SYSTEMD_UNIT_NAME} from {}",
            unit_path.display()
        )
    } else {
        format!("unit file not present at {}", unit_path.display())
    };
    let view = DaemonUninstallView {
        status,
        unit_name: SYSTEMD_UNIT_NAME,
        unit_path: unit_path.display().to_string(),
        removed,
        disabled,
        reloaded,
        message: message.clone(),
    };
    if ctx.json {
        print_json(&view)?;
    } else {
        println!("{message}");
    }
    Ok(ExitCode::SUCCESS)
}

fn write_and_sync_file(file: &mut fs::File, content: &str, path: &Path) -> Result<()> {
    file.write_all(content.as_bytes())
        .with_context(|| format!("failed to write unit file {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to flush unit file {}", path.display()))?;
    Ok(())
}

fn write_unit_file(unit_dir: &Path, unit_path: &Path, content: &str, force: bool) -> Result<bool> {
    if !force {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(unit_path)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::AlreadyExists {
                    anyhow::anyhow!(
                        "systemd unit file already exists at {} (pass --force to overwrite)",
                        unit_path.display()
                    )
                } else {
                    anyhow::anyhow!(
                        "failed to create systemd unit file {}: {err}",
                        unit_path.display()
                    )
                }
            })?;
        write_and_sync_file(&mut file, content, unit_path)?;
        return Ok(false);
    }

    let existed = unit_path.symlink_metadata().is_ok();
    let tmp_path = unit_dir.join(format!(".{SYSTEMD_UNIT_NAME}.tmp.{}", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp unit file {}", tmp_path.display()))?;
        write_and_sync_file(&mut file, content, &tmp_path)?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("failed to set permissions on {}", tmp_path.display()))?;
        fs::rename(&tmp_path, unit_path).with_context(|| {
            format!(
                "failed to replace systemd unit file {}",
                unit_path.display()
            )
        })?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;
    Ok(existed)
}

fn remove_unit_file_if_present(unit_path: &Path) -> Result<bool> {
    match fs::remove_file(unit_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err)
            .with_context(|| format!("failed to remove systemd unit file {}", unit_path.display())),
    }
}

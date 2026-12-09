use std::env;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::GetCapabilitiesRequest;
use serde::Serialize;
use tokio::process::Command;

use crate::client::{connect_uds, log_file_for_socket, pid_file_for_socket, resolve_assets_dir};
use crate::commands::CommandContext;
use crate::exit_code_from_i32;
use crate::output::{CapabilitiesView, print_json};

use super::StartArgs;

const DAEMON_START_TIMEOUT: Duration = Duration::from_secs(5);
const DAEMON_STOP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize)]
struct DaemonStartView {
    status: &'static str,
    pid: Option<u32>,
    socket: String,
    log_file: Option<String>,
    already_running: bool,
}

#[derive(Debug, Serialize)]
struct DaemonStopView {
    stopped: bool,
    pid: Option<u32>,
    socket: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct DaemonStatusView {
    running: bool,
    pid: Option<u32>,
    socket: String,
    pid_file: String,
    capabilities: Option<CapabilitiesView>,
}

/// Ensure a background `pumiced` daemon is reachable on `socket_path`.
/// Never writes to `stdout` (safe for `pumice mcp --auto-start-daemon`).
pub async fn ensure_daemon_running(
    socket_path: &Path,
    assets_dir: Option<&Path>,
    pumiced_bin: Option<&Path>,
) -> Result<(Option<u32>, bool)> {
    if probe_capabilities(socket_path).await.is_ok() {
        let pid = read_pid_file(&pid_file_for_socket(socket_path));
        return Ok((pid, true));
    }

    let pid = spawn_background_daemon(socket_path, assets_dir, pumiced_bin).await?;
    Ok((Some(pid), false))
}

pub(super) async fn run_start(ctx: &CommandContext, args: StartArgs) -> Result<ExitCode> {
    let assets_dir = resolve_assets_dir(args.assets_dir.as_deref());

    if !args.foreground && probe_capabilities(&ctx.socket_path).await.is_ok() {
        let pid = read_pid_file(&pid_file_for_socket(&ctx.socket_path));
        let view = DaemonStartView {
            status: "running",
            pid,
            socket: ctx.socket_path.display().to_string(),
            log_file: None,
            already_running: true,
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!(
                "pumiced is already running (socket: {}, pid: {})",
                view.socket,
                pid.map_or_else(|| "unknown".to_string(), |p| p.to_string())
            );
        }
        return Ok(ExitCode::SUCCESS);
    }

    if args.foreground {
        let bin = resolve_pumiced_bin(args.pumiced_bin.as_deref())?;
        ensure_runtime_dir(&ctx.socket_path)?;
        let pid_file = pid_file_for_socket(&ctx.socket_path);

        let mut child = Command::new(&bin)
            .arg("--socket")
            .arg(&ctx.socket_path)
            .arg("--assets-dir")
            .arg(&assets_dir)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("failed to spawn {}", bin.display()))?;

        if let Some(pid) = child.id() {
            let _ = fs::write(&pid_file, format!("{pid}\n"));
        }

        let status = child.wait().await.context("failed waiting on pumiced")?;
        let _ = fs::remove_file(&pid_file);
        return Ok(exit_code_from_i32(status.code().unwrap_or(1)));
    }

    let pid = spawn_background_daemon(
        &ctx.socket_path,
        Some(&assets_dir),
        args.pumiced_bin.as_deref(),
    )
    .await?;
    let log_file = log_file_for_socket(&ctx.socket_path);
    let view = DaemonStartView {
        status: "started",
        pid: Some(pid),
        socket: ctx.socket_path.display().to_string(),
        log_file: Some(log_file.display().to_string()),
        already_running: false,
    };

    if ctx.json {
        print_json(&view)?;
    } else {
        println!(
            "Started pumiced (pid {}, socket {}, log {})",
            pid,
            view.socket,
            log_file.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn spawn_background_daemon(
    socket_path: &Path,
    assets_dir: Option<&Path>,
    pumiced_bin: Option<&Path>,
) -> Result<u32> {
    let bin = resolve_pumiced_bin(pumiced_bin)?;
    ensure_runtime_dir(socket_path)?;

    let pid_file = pid_file_for_socket(socket_path);
    let log_file = log_file_for_socket(socket_path);
    let log_out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_file)
        .with_context(|| format!("failed to open daemon log {}", log_file.display()))?;
    let log_err = log_out.try_clone()?;

    let resolved_assets = resolve_assets_dir(assets_dir);
    let mut cmd = Command::new(&bin);
    cmd.arg("--socket")
        .arg(socket_path)
        .arg("--assets-dir")
        .arg(&resolved_assets)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn {}", bin.display()))?;

    let pid = child.id().context("spawned pumiced has no PID")?;
    fs::write(&pid_file, format!("{pid}\n"))
        .with_context(|| format!("failed to write PID file {}", pid_file.display()))?;

    let deadline = Instant::now() + DAEMON_START_TIMEOUT;
    loop {
        if let Some(status) = child
            .try_wait()
            .context("failed polling spawned pumiced status")?
        {
            let _ = fs::remove_file(&pid_file);
            bail!(
                "pumiced exited prematurely with status {status}; check {}",
                log_file.display()
            );
        }

        if probe_capabilities(socket_path).await.is_ok() {
            return Ok(pid);
        }

        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for pumiced socket {} to become ready (pid {}, log {})",
                socket_path.display(),
                pid,
                log_file.display()
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub(super) async fn run_stop(ctx: &CommandContext) -> Result<ExitCode> {
    let pid_file = pid_file_for_socket(&ctx.socket_path);
    let Some(pid) = read_pid_file(&pid_file) else {
        let view = DaemonStopView {
            stopped: false,
            pid: None,
            socket: ctx.socket_path.display().to_string(),
            message: format!(
                "pumiced is not running (no PID file at {})",
                pid_file.display()
            ),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!("{}", view.message);
        }
        return Ok(ExitCode::SUCCESS);
    };

    if !is_pid_alive(pid) {
        let _ = fs::remove_file(&pid_file);
        let view = DaemonStopView {
            stopped: true,
            pid: Some(pid),
            socket: ctx.socket_path.display().to_string(),
            message: format!("removed stale PID file for dead pid {pid}"),
        };
        if ctx.json {
            print_json(&view)?;
        } else {
            println!("{}", view.message);
        }
        return Ok(ExitCode::SUCCESS);
    }

    send_signal(pid, libc::SIGTERM)?;

    let deadline = Instant::now() + DAEMON_STOP_TIMEOUT;
    while is_pid_alive(pid) {
        if Instant::now() >= deadline {
            bail!("timed out waiting for pumiced (pid {pid}) to exit after SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = fs::remove_file(&pid_file);
    let view = DaemonStopView {
        stopped: true,
        pid: Some(pid),
        socket: ctx.socket_path.display().to_string(),
        message: format!("stopped pumiced (pid {pid})"),
    };
    if ctx.json {
        print_json(&view)?;
    } else {
        println!("{}", view.message);
    }
    Ok(ExitCode::SUCCESS)
}

pub(super) async fn run_status(ctx: &CommandContext) -> Result<ExitCode> {
    let pid_file = pid_file_for_socket(&ctx.socket_path);
    let pid = read_pid_file(&pid_file).filter(|p| is_pid_alive(*p));
    let caps = probe_capabilities(&ctx.socket_path)
        .await
        .ok()
        .map(|r| CapabilitiesView::from(&r));
    let running = caps.is_some() || pid.is_some();

    let view = DaemonStatusView {
        running,
        pid,
        socket: ctx.socket_path.display().to_string(),
        pid_file: pid_file.display().to_string(),
        capabilities: caps,
    };

    if ctx.json {
        print_json(&view)?;
    } else if view.running {
        println!("Status:   running");
        println!("Socket:   {}", view.socket);
        if let Some(p) = view.pid {
            println!("PID:      {p}");
        }
        if let Some(ref c) = view.capabilities {
            println!("Version:  {} (api {})", c.daemon_version, c.api_version);
            println!("KVM:      {}", c.kvm_available);
            println!("Assets:   {} ({})", c.assets_ready, c.asset_version);
        }
    } else {
        println!("Status:   stopped");
        println!("Socket:   {}", view.socket);
    }

    if running {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

async fn probe_capabilities(
    socket_path: &Path,
) -> Result<pumice_proto::v1::GetCapabilitiesResponse> {
    let mut client = connect_uds(socket_path).await?;
    let resp = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await
        .context("GetCapabilities RPC failed")?
        .into_inner();
    Ok(resp)
}

fn ensure_runtime_dir(socket_path: &Path) -> Result<()> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create runtime dir {}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Locate the `pumiced` binary from explicit path, sibling of `pumice`, or `PATH`.
pub fn resolve_pumiced_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        bail!("pumiced binary not found at {}", path.display());
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("pumiced");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(found) = find_in_path("pumiced") {
        return Ok(found);
    }
    bail!(
        "could not locate `pumiced` binary (set --pumiced-bin / PUMICED_BIN or place `pumiced` on PATH)"
    )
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

/// Return true if `path` is a regular file with any executable bit set.
#[must_use]
pub fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn read_pid_file(pid_file: &Path) -> Option<u32> {
    let raw = fs::read_to_string(pid_file).ok()?;
    raw.trim().parse::<u32>().ok()
}

fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks process existence without delivering a signal.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn send_signal(pid: u32, sig: i32) -> Result<()> {
    let raw_pid = i32::try_from(pid).context("invalid PID out of range")?;
    if raw_pid <= 0 {
        bail!("refusing to signal non-positive PID {pid}");
    }
    // SAFETY: `raw_pid` is strictly positive and `sig` is a valid POSIX signal (`SIGTERM`).
    let rc = unsafe { libc::kill(raw_pid, sig) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to send signal {sig} to pid {pid}"));
    }
    Ok(())
}

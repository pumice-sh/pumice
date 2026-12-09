//! Firecracker VMM child process lifecycle, `PR_SET_PDEATHSIG(SIGKILL)` isolation,
//! serial log ring buffer capture, and VMM control API calls.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::cgroup::{
    CgroupApplyReport, CgroupDelegationState, CgroupGovernor, SandboxCgroupGuard,
    SandboxCgroupLimits,
};
use crate::config::ensure_private_dir;
use crate::doctor::{RootfsFs, detect_rootfs_superblock_fs, ensure_kernel_cmdline_for_fs};
pub use crate::vmm_http::{VmmApiClient, http_request_uds};

/// Relative API socket filename inside each VMM's working directory.
pub const API_SOCK_NAME: &str = "api.sock";
/// Relative `VirtioConsole` socket filename inside each VMM's working directory.
///
/// Using a relative path inside the per-VMM working directory guarantees that every
/// forked VMM restoring from a shared checkpoint binds its own isolated `ctrl.sock`
/// and stays well under Linux's 108-byte `sun_path` limit.
pub const CTRL_SOCK_NAME: &str = "ctrl.sock";
/// Default VirtioConsole host spin window in microseconds.
pub const DEFAULT_SPIN_WINDOW_US: u64 = 200;
const SERIAL_TAIL_CAP: usize = 64 * 1024;
const API_SOCK_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Optional virtio-blk data drive attached during cold boot (`/drives/data`).
#[derive(Debug, Clone)]
pub struct DataDriveConfig {
    pub path_on_host: PathBuf,
    pub is_read_only: bool,
}

/// Drive backing file override passed to Firecracker `PUT /snapshot/load`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveOverride {
    pub drive_id: String,
    pub path_on_host: PathBuf,
}

/// Configuration parameters for a cold Firecracker boot.
#[derive(Debug, Clone)]
pub struct ColdBootConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub kernel_path: PathBuf,
    pub kernel_cmdline: String,
    pub rootfs_path: PathBuf,
    pub spin_window_us: u64,
    pub data_drive: Option<DataDriveConfig>,
}

/// Response JSON returned by Firecracker's `PUT /vm/rollback`.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
pub struct VmmRollbackResponse {
    pub epoch_id: u64,
    pub dirty_pages_discarded: u64,
    pub rollback_us: u64,
}

/// Notification delivered when a Firecracker child process terminates.
#[derive(Debug, Clone)]
pub struct VmmExitEvent {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub intentional: bool,
    pub reason: String,
    pub serial_log_tail: String,
}

/// Bounded in-memory ring buffer storing the most recent bytes of VMM serial/stderr output.
#[derive(Debug, Clone)]
pub struct SerialTailBuffer {
    inner: Arc<Mutex<VecDeque<u8>>>,
}

impl Default for SerialTailBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialTailBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(4096))),
        }
    }

    pub fn push_bytes(&self, data: &[u8]) {
        if let Ok(mut guard) = self.inner.lock() {
            for &b in data {
                if guard.len() >= SERIAL_TAIL_CAP {
                    guard.pop_front();
                }
                guard.push_back(b);
            }
        }
    }

    /// Return the buffered tail as lossy UTF-8.
    #[must_use]
    pub fn snapshot_string(&self) -> String {
        match self.inner.lock() {
            Ok(guard) => {
                let (head, tail) = guard.as_slices();
                let mut bytes = Vec::with_capacity(head.len() + tail.len());
                bytes.extend_from_slice(head);
                bytes.extend_from_slice(tail);
                String::from_utf8_lossy(&bytes).into_owned()
            }
            Err(_) => String::new(),
        }
    }
}

/// Managed Firecracker child process with `PR_SET_PDEATHSIG(SIGKILL)` and exit supervision.
#[derive(Debug)]
pub struct VmmProcess {
    pid: u32,
    workdir: PathBuf,
    api_sock: PathBuf,
    api_client: VmmApiClient,
    ctrl_sock: PathBuf,
    serial_tail: SerialTailBuffer,
    intentional_stop: Arc<AtomicBool>,
    exit_rx: watch::Receiver<Option<VmmExitEvent>>,
    supervisor_task: Mutex<Option<JoinHandle<()>>>,
    cgroup: Mutex<Option<SandboxCgroupGuard>>,
}

impl VmmProcess {
    /// Spawn an idle `firecracker --api-sock api.sock` child inside `workdir` and wait until
    /// its API socket is ready to accept connections.
    pub async fn spawn_idle(vmm_bin: &Path, workdir: PathBuf) -> Result<Self> {
        Self::spawn_raw(vmm_bin, &["--api-sock", API_SOCK_NAME], workdir, true).await
    }

    /// Spawn an arbitrary supervised child process with `PR_SET_PDEATHSIG(SIGKILL)` and
    /// serial log tail capture without waiting for a Firecracker API socket (used by tests).
    pub async fn spawn_supervised(program: &Path, args: &[&str], workdir: PathBuf) -> Result<Self> {
        Self::spawn_raw(program, args, workdir, false).await
    }

    async fn spawn_raw(
        program: &Path,
        args: &[&str],
        workdir: PathBuf,
        wait_for_api_sock: bool,
    ) -> Result<Self> {
        ensure_private_dir(&workdir)?;
        let api_sock = workdir.join(API_SOCK_NAME);
        let ctrl_sock = workdir.join(CTRL_SOCK_NAME);
        let _ = fs::remove_file(&api_sock);
        let _ = fs::remove_file(&ctrl_sock);

        let log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(workdir.join("vmm.log"))
            .ok()
            .map(|f| Arc::new(Mutex::new(f)));

        // Capture parent PID before `fork` so the child detects parent death between
        // `fork()` and `prctl(PR_SET_PDEATHSIG, SIGKILL)`.
        let parent_pid = std::process::id();
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(&workdir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let perf_cpu_mask = compute_non_lpe_cpu_mask();

        // SAFETY: `pre_exec` runs between `fork` and `exec` and invokes only async-signal-safe
        // syscalls (`prctl`, `getppid`, `sched_setaffinity`, `_exit`) to enforce Invariant I3
        // (zero orphan VMMs) and avoid low-power island core latency spikes on hybrid hosts.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let current_ppid = u32::try_from(libc::getppid()).unwrap_or(0);
                if current_ppid != parent_pid {
                    libc::_exit(1);
                }
                if let Some(ref set) = perf_cpu_mask {
                    let _ = libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), set);
                }
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn VMM process {}", program.display()))?;
        let pid = child.id().context("spawned VMM process has no PID")?;

        let serial_tail = SerialTailBuffer::new();
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(pump_serial_stream(
                stdout,
                serial_tail.clone(),
                log_file.clone(),
            ));
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(pump_serial_stream(
                stderr,
                serial_tail.clone(),
                log_file.clone(),
            ));
        }

        let intentional_stop = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = watch::channel(None);
        let sup_tail = serial_tail.clone();
        let sup_intentional = Arc::clone(&intentional_stop);

        let supervisor_task = tokio::spawn(async move {
            let status = child.wait().await;
            tokio::time::sleep(Duration::from_millis(10)).await;
            let intentional = sup_intentional.load(Ordering::Acquire);
            let tail = sup_tail.snapshot_string();
            let event = match status {
                Ok(st) => {
                    let exit_code = st.code();
                    let signal = st.signal();
                    let reason = if intentional {
                        "stopped".to_string()
                    } else if let Some(sig) = signal {
                        format!("VMM process terminated unexpectedly by signal {sig}")
                    } else if let Some(code) = exit_code {
                        format!("VMM process exited unexpectedly with status {code}")
                    } else {
                        "VMM process exited unexpectedly".to_string()
                    };
                    VmmExitEvent {
                        exit_code,
                        signal,
                        intentional,
                        reason,
                        serial_log_tail: tail,
                    }
                }
                Err(err) => VmmExitEvent {
                    exit_code: None,
                    signal: None,
                    intentional,
                    reason: format!("failed waiting on VMM process: {err}"),
                    serial_log_tail: tail,
                },
            };
            let _ = exit_tx.send(Some(event));
        });

        let api_client = VmmApiClient::new(api_sock.clone());
        let proc = Self {
            pid,
            workdir,
            api_sock,
            api_client,
            ctrl_sock,
            serial_tail,
            intentional_stop,
            exit_rx,
            supervisor_task: Mutex::new(Some(supervisor_task)),
            cgroup: Mutex::new(None),
        };

        if wait_for_api_sock
            && let Err(err) = proc.wait_for_api_socket(API_SOCK_READY_TIMEOUT).await
        {
            proc.kill_and_reap().await;
            return Err(err);
        }

        Ok(proc)
    }

    async fn wait_for_api_socket(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(ev) = self.exit_rx.borrow().clone() {
                bail!(
                    "pumice-vmm (pid {}) exited before API socket became ready: {} (log: {})",
                    self.pid,
                    ev.reason,
                    ev.serial_log_tail.trim()
                );
            }
            if let Ok(stream) = UnixStream::connect(&self.api_sock).await {
                self.api_client.seed_stream(stream).await;
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "timed out waiting for Firecracker API socket {} (pid {})",
                    self.api_sock.display(),
                    self.pid
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Child process PID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Working directory of this VMM instance.
    #[must_use]
    pub fn workdir(&self) -> &Path {
        &self.workdir
    }

    /// Path to this VMM's `VirtioConsole` control socket (`<workdir>/ctrl.sock`).
    #[must_use]
    pub fn ctrl_sock(&self) -> &Path {
        &self.ctrl_sock
    }

    /// Current captured serial/stderr log tail.
    #[must_use]
    pub fn serial_log_tail(&self) -> String {
        self.serial_tail.snapshot_string()
    }

    /// Subscribe to child process exit notifications.
    #[must_use]
    pub fn subscribe_exit(&self) -> watch::Receiver<Option<VmmExitEvent>> {
        self.exit_rx.clone()
    }

    /// Returns `true` if the child process is still alive (not yet exited).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.exit_rx.borrow().is_none()
    }

    /// Configure a fresh Firecracker VMM for cold boot and issue `InstanceStart`.
    pub async fn configure_and_start_cold(&self, cfg: &ColdBootConfig) -> Result<()> {
        let boot_args = resolve_cold_boot_args(&cfg.rootfs_path, &cfg.kernel_cmdline);

        self.api_request(
            "PUT",
            "/machine-config",
            &json!({
                "vcpu_count": cfg.vcpu_count,
                "mem_size_mib": cfg.mem_size_mib,
                "track_dirty_pages": true,
            }),
        )
        .await
        .context("PUT /machine-config failed")?;

        self.api_request(
            "PUT",
            "/boot-source",
            &json!({
                "kernel_image_path": cfg.kernel_path,
                "boot_args": boot_args,
            }),
        )
        .await
        .context("PUT /boot-source failed")?;

        self.api_request(
            "PUT",
            "/pmem/rootfs",
            &json!({
                "id": "rootfs",
                "path_on_host": cfg.rootfs_path,
                "root_device": true,
                "read_only": true,
            }),
        )
        .await
        .context("PUT /pmem/rootfs failed")?;

        if let Some(ref drive) = cfg.data_drive {
            self.api_request(
                "PUT",
                "/drives/data",
                &json!({
                    "drive_id": "data",
                    "path_on_host": drive.path_on_host,
                    "is_root_device": false,
                    "is_read_only": drive.is_read_only,
                }),
            )
            .await
            .context("PUT /drives/data failed")?;
        }

        self.api_request("PUT", "/entropy", &json!({}))
            .await
            .context("PUT /entropy failed")?;

        self.api_request(
            "PUT",
            "/console",
            &json!({
                "uds_path": CTRL_SOCK_NAME,
                "spin_window_us": cfg.spin_window_us,
            }),
        )
        .await
        .context("PUT /console failed")?;

        self.api_request(
            "PUT",
            "/actions",
            &json!({ "action_type": "InstanceStart" }),
        )
        .await
        .context("PUT /actions InstanceStart failed")?;

        Ok(())
    }

    /// Pause all vCPUs (`PATCH /vm {"state":"Paused"}`).
    pub async fn pause(&self) -> Result<()> {
        self.api_request_bytes("PATCH", "/vm", br#"{"state":"Paused"}"#)
            .await
            .context("PATCH /vm Paused failed")
    }

    /// Resume all vCPUs (`PATCH /vm {"state":"Resumed"}`).
    pub async fn resume(&self) -> Result<()> {
        self.api_request_bytes("PATCH", "/vm", br#"{"state":"Resumed"}"#)
            .await
            .context("PATCH /vm Resumed failed")
    }

    /// Persist a full snapshot (`PUT /snapshot/create`) while paused.
    pub async fn create_snapshot(&self, snapshot_path: &Path, mem_file_path: &Path) -> Result<()> {
        self.api_request(
            "PUT",
            "/snapshot/create",
            &json!({
                "snapshot_type": "Full",
                "snapshot_path": snapshot_path,
                "mem_file_path": mem_file_path,
                "sync_snapshot_files": true,
            }),
        )
        .await
        .context("PUT /snapshot/create failed")?;
        Ok(())
    }

    /// Load a snapshot into an idle VMM (`PUT /snapshot/load`) with dirty-page tracking enabled.
    pub async fn load_snapshot(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
        resume_vm: bool,
    ) -> Result<()> {
        self.load_snapshot_with_options(snapshot_path, mem_file_path, resume_vm, false)
            .await
    }

    /// Load a snapshot into an idle VMM (`PUT /snapshot/load`) with explicit EPT pre-fault control.
    pub async fn load_snapshot_with_options(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
        resume_vm: bool,
        prefault_memory: bool,
    ) -> Result<()> {
        self.load_snapshot_with_overrides(
            snapshot_path,
            mem_file_path,
            resume_vm,
            prefault_memory,
            &[],
        )
        .await
    }

    /// Load a snapshot into an idle VMM (`PUT /snapshot/load`) with explicit EPT pre-fault control
    /// and block-device `drive_overrides`.
    pub async fn load_snapshot_with_overrides(
        &self,
        snapshot_path: &Path,
        mem_file_path: &Path,
        resume_vm: bool,
        prefault_memory: bool,
        drive_overrides: &[DriveOverride],
    ) -> Result<()> {
        let mut body = json!({
            "snapshot_path": snapshot_path,
            "mem_backend": {
                "backend_path": mem_file_path,
                "backend_type": "File",
            },
            "track_dirty_pages": true,
            "resume_vm": resume_vm,
            "clock_realtime": false,
            "prefault_memory": prefault_memory,
        });
        if !drive_overrides.is_empty() {
            let overrides: Vec<serde_json::Value> = drive_overrides
                .iter()
                .map(|o| {
                    json!({
                        "drive_id": o.drive_id,
                        "path_on_host": o.path_on_host,
                    })
                })
                .collect();
            body["drive_overrides"] = serde_json::Value::Array(overrides);
        }
        self.api_request("PUT", "/snapshot/load", &body)
            .await
            .context("PUT /snapshot/load failed")?;
        Ok(())
    }

    /// Roll back this VMM in place to its loaded snapshot baseline (`PUT /vm/rollback`).
    ///
    /// Hot path: uses a stack-allocated JSON payload and the persistent HTTP/1.1 keep-alive
    /// `VmmApiClient` connection with zero per-call heap allocations.
    pub async fn rollback(&self, epoch_id: u64) -> Result<VmmRollbackResponse> {
        let mut payload = [0u8; 48];
        let mut cursor = std::io::Cursor::new(&mut payload[..]);
        write!(&mut cursor, "{{\"epoch_id\":{epoch_id}}}")?;
        let len = usize::try_from(cursor.position()).expect("small stack buffer fits in usize");

        self.api_client
            .request_with("PUT", "/vm/rollback", &payload[..len], |status, body| {
                if !(200..300).contains(&status) {
                    bail!(
                        "Firecracker PUT /vm/rollback returned HTTP {status}: {}",
                        String::from_utf8_lossy(body).trim()
                    );
                }
                serde_json::from_slice(body).with_context(|| {
                    format!(
                        "invalid JSON response from PUT /vm/rollback: {}",
                        String::from_utf8_lossy(body)
                    )
                })
            })
            .await
            .context("PUT /vm/rollback failed")
    }

    /// Apply per-sandbox cgroup v2 resource limits (`cpu.max`, `memory.max`, optional `io.max`)
    /// to this VMM child process using the host [`CgroupGovernor`]. Degrades gracefully on
    /// restricted or unprivileged hosts without failing sandbox creation.
    pub fn attach_cgroup(
        &self,
        sandbox_id: &str,
        limits: &SandboxCgroupLimits,
    ) -> CgroupApplyReport {
        let governor = CgroupGovernor::open_default();
        self.attach_cgroup_with_governor(&governor, sandbox_id, limits)
    }

    /// Apply per-sandbox cgroup v2 resource limits using an explicit [`CgroupGovernor`].
    pub fn attach_cgroup_with_governor(
        &self,
        governor: &CgroupGovernor,
        sandbox_id: &str,
        limits: &SandboxCgroupLimits,
    ) -> CgroupApplyReport {
        let (guard_opt, report) = governor.apply_for_pid(self.pid, sandbox_id, limits);
        if let Some(guard) = guard_opt
            && let Ok(mut slot) = self.cgroup.lock()
        {
            *slot = Some(guard);
        }
        match report.state {
            CgroupDelegationState::Writable => {
                debug!(
                    sandbox_id,
                    pid = self.pid,
                    cgroup_dir = ?report.cgroup_dir,
                    cpu_max = ?report.cpu_max_written,
                    memory_max = ?report.memory_max_written,
                    io_max = ?report.io_max_written,
                    warnings = ?report.warnings,
                    "enrolled VMM process into per-sandbox cgroup v2"
                );
            }
            CgroupDelegationState::DegradedReadOnlyOrRestricted
            | CgroupDelegationState::Unavailable => {
                warn!(
                    sandbox_id,
                    pid = self.pid,
                    state = ?report.state,
                    reason = ?report.degraded_reason,
                    "cgroup v2 per-sandbox governance degraded; continuing without cgroup limits"
                );
            }
        }
        report
    }

    /// Path to the attached per-sandbox cgroup v2 directory, if enforced.
    #[must_use]
    pub fn cgroup_path(&self) -> Option<PathBuf> {
        self.cgroup
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|cg| cg.dir().map(Path::to_path_buf)))
    }

    /// Terminate this VMM process cleanly and reap it.
    pub async fn kill_and_reap(&self) {
        self.intentional_stop.store(true, Ordering::Release);
        self.api_client.close().await;
        if self.is_alive()
            && let Ok(raw_pid) = i32::try_from(self.pid)
            && raw_pid > 0
        {
            // SAFETY: `raw_pid` is the positive PID of our direct child process.
            let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        }
        let handle = self.supervisor_task.lock().ok().and_then(|mut g| g.take());
        if let Some(task) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        let _ = fs::remove_dir_all(&self.workdir);
        let cgroup_guard = self.cgroup.lock().ok().and_then(|mut g| g.take());
        if let Some(mut guard) = cgroup_guard
            && let Err(err) = guard.cleanup_async().await
        {
            warn!(pid = self.pid, error = %err, "failed to remove per-sandbox cgroup directory");
        }
    }

    async fn api_request_bytes(&self, method: &str, path: &str, payload: &[u8]) -> Result<()> {
        self.api_client
            .request_with(method, path, payload, |status, resp_body| {
                if !(200..300).contains(&status) {
                    bail!(
                        "Firecracker {method} {path} returned HTTP {status}: {}",
                        String::from_utf8_lossy(resp_body).trim()
                    );
                }
                Ok(())
            })
            .await
    }

    async fn api_request(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(body)?;
        let (status, resp_body) = self.api_client.request(method, path, &payload).await?;
        if !(200..300).contains(&status) {
            bail!(
                "Firecracker {method} {path} returned HTTP {status}: {}",
                String::from_utf8_lossy(&resp_body).trim()
            );
        }
        Ok(resp_body)
    }
}

impl Drop for VmmProcess {
    fn drop(&mut self) {
        self.intentional_stop.store(true, Ordering::Release);
        if self.is_alive()
            && let Ok(raw_pid) = i32::try_from(self.pid)
            && raw_pid > 0
        {
            // SAFETY: `raw_pid` is the positive PID of our direct child process.
            let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        }
        if let Ok(mut guard) = self.supervisor_task.lock()
            && let Some(task) = guard.take()
        {
            task.abort();
        }
        if let Ok(mut slot) = self.cgroup.lock()
            && let Some(mut guard) = slot.take()
        {
            let _ = guard.cleanup_now();
        }
    }
}

/// Resolve effective kernel boot arguments for `rootfs_path`, ensuring `rootfstype=erofs` when
/// booting an EROFS superblock even if the caller omitted it from `kernel_cmdline`.
#[must_use]
pub fn resolve_cold_boot_args(rootfs_path: &Path, kernel_cmdline: &str) -> String {
    match detect_rootfs_superblock_fs(rootfs_path) {
        Ok(Some(RootfsFs::Erofs)) => ensure_kernel_cmdline_for_fs(kernel_cmdline, RootfsFs::Erofs),
        Ok(Some(RootfsFs::Ext4)) => ensure_kernel_cmdline_for_fs(kernel_cmdline, RootfsFs::Ext4),
        _ if rootfs_path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("erofs")) =>
        {
            ensure_kernel_cmdline_for_fs(kernel_cmdline, RootfsFs::Erofs)
        }
        _ => kernel_cmdline.to_string(),
    }
}

/// Pure helper selecting non-LP-E P-core (or non-LP-E fallback) CPU IDs from `(cpu_id, max_khz)`
/// pairs. Returns `None` on homogeneous CPUs (`min_khz >= 95% * max_khz`) or when fewer than 4
/// performance cores remain.
#[must_use]
pub fn select_non_lpe_cpus(freqs: &[(usize, u64)]) -> Option<Vec<usize>> {
    let max_khz = freqs.iter().map(|&(_, f)| f).max()?;
    let min_khz = freqs.iter().map(|&(_, f)| f).min()?;
    if max_khz == 0 || min_khz.saturating_mul(100) >= max_khz.saturating_mul(95) {
        return None;
    }

    let p_threshold = max_khz.saturating_mul(95) / 100;
    let p_cpus: Vec<usize> = freqs
        .iter()
        .filter_map(|&(cpu, f)| (f >= p_threshold).then_some(cpu))
        .collect();
    if p_cpus.len() >= 4 {
        return Some(p_cpus);
    }

    let lpe_threshold = max_khz.saturating_mul(60) / 100;
    let non_lpe: Vec<usize> = freqs
        .iter()
        .filter_map(|&(cpu, f)| (f >= lpe_threshold).then_some(cpu))
        .collect();
    if non_lpe.len() < 4 || non_lpe.len() == freqs.len() {
        return None;
    }
    Some(non_lpe)
}

/// On hybrid x86 CPUs (e.g. Intel P-cores + E-cores + no-L3-cache LP-E island cores), returns a
/// `cpu_set_t` that excludes low-power island cores (`cpuinfo_max_freq < 60%` of host peak) while
/// strictly intersecting with the daemon's current affinity mask. Returns `None` on homogeneous
/// hosts, when cpufreq sysfs is absent, or when fewer than 4 high-performance cores are available.
#[must_use]
pub fn compute_non_lpe_cpu_mask() -> Option<libc::cpu_set_t> {
    static CACHED: std::sync::OnceLock<Option<libc::cpu_set_t>> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        // SAFETY: zero-initializing POD `libc::cpu_set_t`.
        let mut current: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `current` is a valid, properly sized `libc::cpu_set_t` pointer for pid 0.
        let rc = unsafe {
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut current)
        };
        if rc != 0 {
            return None;
        }

        let mut freqs: Vec<(usize, u64)> = Vec::new();
        for cpu in 0..libc::CPU_SETSIZE as usize {
            // SAFETY: `cpu` is strictly `< CPU_SETSIZE`.
            if !unsafe { libc::CPU_ISSET(cpu, &current) } {
                continue;
            }
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            if let Ok(khz) = raw.trim().parse::<u64>() {
                freqs.push((cpu, khz));
            }
        }
        let fast_cpus = select_non_lpe_cpus(&freqs)?;

        // SAFETY: zero-initializing POD `libc::cpu_set_t`.
        let mut mask: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        for cpu in fast_cpus {
            // SAFETY: `cpu` was collected from `< CPU_SETSIZE` indices above.
            unsafe { libc::CPU_SET(cpu, &mut mask) };
        }
        Some(mask)
    })
}

/// Pin the current thread (and, when invoked in `main()` before spawning the Tokio runtime, all
/// future daemon worker threads) to the hybrid non-LP-E P-core affinity mask. Returns the pinned
/// CPU indices on hybrid hosts, or `None` on homogeneous/restricted hosts.
#[must_use]
pub fn pin_process_to_perf_cores() -> Option<Vec<usize>> {
    let mask = compute_non_lpe_cpu_mask()?;
    // SAFETY: `mask` is a valid `libc::cpu_set_t` computed from the current affinity mask.
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mask) };
    if rc != 0 {
        warn!(
            error = %std::io::Error::last_os_error(),
            "failed to pin pumiced process to performance CPU cores; leaving scheduler affinity unchanged"
        );
        return None;
    }
    let mut pinned = Vec::new();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        // SAFETY: `cpu` is strictly `< CPU_SETSIZE`.
        if unsafe { libc::CPU_ISSET(cpu, &mask) } {
            pinned.push(cpu);
        }
    }
    Some(pinned)
}

async fn pump_serial_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    tail: SerialTailBuffer,
    log_file: Option<Arc<Mutex<fs::File>>>,
) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                tail.push_bytes(&buf[..n]);
                if let Some(ref f) = log_file
                    && let Ok(mut guard) = f.lock()
                {
                    let _ = guard.write_all(&buf[..n]);
                }
            }
            Err(err) => {
                debug!(error = %err, "VMM serial log reader stopped");
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_child_captures_serial_tail_and_reports_unexpected_sigkill() {
        let tmp = tempfile::tempdir().unwrap();
        let workdir = tmp.path().join("vm-crash");
        let proc = VmmProcess::spawn_supervised(
            Path::new("/bin/sh"),
            &[
                "-c",
                "echo 'guest-boot-line-1'; echo 'panic-detail' >&2; sleep 30",
            ],
            workdir,
        )
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(proc.is_alive());

        let mut exit_rx = proc.subscribe_exit();
        let raw_pid = i32::try_from(proc.pid()).unwrap();
        // SAFETY: `raw_pid` is our own test child process PID.
        let rc = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        assert_eq!(rc, 0);

        tokio::time::timeout(Duration::from_secs(2), exit_rx.changed())
            .await
            .unwrap()
            .unwrap();
        let ev = exit_rx.borrow().clone().unwrap();
        assert!(!ev.intentional);
        assert_eq!(ev.signal, Some(libc::SIGKILL));
        assert!(ev.serial_log_tail.contains("guest-boot-line-1"));
        assert!(ev.serial_log_tail.contains("panic-detail"));
    }

    #[test]
    fn select_non_lpe_cpus_handles_homogeneous_and_hybrid_topologies() {
        let homogeneous = vec![
            (0, 4_500_000),
            (1, 4_500_000),
            (2, 4_400_000),
            (3, 4_500_000),
        ];
        assert_eq!(select_non_lpe_cpus(&homogeneous), None);

        let hybrid_p_e_lpe = vec![
            (0, 5_100_000),
            (1, 5_100_000),
            (2, 5_100_000),
            (3, 5_100_000),
            (4, 3_800_000),
            (5, 3_800_000),
            (6, 2_100_000),
            (7, 2_100_000),
        ];
        assert_eq!(select_non_lpe_cpus(&hybrid_p_e_lpe), Some(vec![0, 1, 2, 3]));

        let fewer_p = vec![
            (0, 5_100_000),
            (1, 5_100_000),
            (2, 3_800_000),
            (3, 3_800_000),
            (4, 2_100_000),
            (5, 2_100_000),
        ];
        assert_eq!(select_non_lpe_cpus(&fewer_p), Some(vec![0, 1, 2, 3]));
    }

    #[test]
    fn resolve_cold_boot_args_adds_rootfstype_for_erofs_superblock() {
        let tmp = tempfile::tempdir().unwrap();
        let erofs = tmp.path().join("rootfs.erofs");
        let mut buf = vec![0u8; 4096];
        buf[1024..1028].copy_from_slice(&[0xe2, 0xe1, 0xf5, 0xe0]);
        fs::write(&erofs, buf).unwrap();

        assert_eq!(
            resolve_cold_boot_args(&erofs, "console=ttyS0 root=/dev/pmem0 ro rootflags=dax"),
            "console=ttyS0 root=/dev/pmem0 ro rootflags=dax rootfstype=erofs"
        );
        assert_eq!(
            resolve_cold_boot_args(
                Path::new("/nonexistent/rootfs.ext4"),
                "console=ttyS0 root=/dev/pmem0 ro"
            ),
            "console=ttyS0 root=/dev/pmem0 ro"
        );
    }

    #[tokio::test]
    async fn attach_cgroup_with_governor_enrolls_pid_and_cleans_up_on_kill_and_reap() {
        let tmp = tempfile::tempdir().unwrap();
        let mount = tmp.path().join("cgroup_mount");
        let deleg = mount.join("pumice.slice");
        let sb_dir = deleg.join("pumice-sb-vmm-cg");
        fs::create_dir_all(&sb_dir).unwrap();
        fs::write(mount.join("cgroup.controllers"), "cpu memory\n").unwrap();
        fs::write(deleg.join("cgroup.controllers"), "cpu memory\n").unwrap();
        fs::write(deleg.join("cgroup.subtree_control"), "cpu memory\n").unwrap();
        fs::write(deleg.join("cgroup.procs"), "").unwrap();
        for f in ["cpu.max", "memory.max", "cgroup.procs"] {
            fs::write(sb_dir.join(f), "").unwrap();
        }
        let proc_cgroup = tmp.path().join("proc_cgroup");
        fs::write(&proc_cgroup, "0::/pumice.slice\n").unwrap();

        let proc = VmmProcess::spawn_supervised(
            Path::new("/bin/sleep"),
            &["30"],
            tmp.path().join("vm-cg"),
        )
        .await
        .unwrap();

        let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
        let limits = SandboxCgroupLimits::from_sandbox_config(
            2,
            256,
            &std::collections::HashMap::new(),
            None,
            None,
        );
        let report = proc.attach_cgroup_with_governor(&gov, "sb-vmm-cg", &limits);
        assert_eq!(report.state, CgroupDelegationState::Writable);
        assert!(report.enrolled_pid);
        assert_eq!(proc.cgroup_path().as_deref(), Some(sb_dir.as_path()));
        assert_eq!(
            fs::read_to_string(sb_dir.join("cgroup.procs")).unwrap(),
            format!("{}\n", proc.pid())
        );

        for f in ["cpu.max", "memory.max", "cgroup.procs"] {
            fs::remove_file(sb_dir.join(f)).unwrap();
        }
        proc.kill_and_reap().await;
        assert!(!sb_dir.exists());
        assert_eq!(proc.cgroup_path(), None);
    }
}

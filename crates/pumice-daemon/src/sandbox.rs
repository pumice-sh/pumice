//! Central sandbox registry, rollback coordination, and VMM crash supervision (`SandboxManager`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use pumice_proto::v1::{SandboxDiskInfo, SandboxInfo, SandboxNetworkInfo, SandboxWorkspaceInfo};
use pumice_proto::wire::CancelReason;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tracing::{debug, warn};

use crate::artifact_hydration::{ArtifactHydrator, build_hydrator_from_config};
use crate::baseline::{CheckpointStore, now_unix_ms};
use crate::config::DaemonConfig;
use crate::console_client::ConsoleClient;
use crate::disk_manager::{DiskLeaseGuard, DiskManager};
use crate::doctor::{HostStatus, VerifiedAssets, probe_host_status_with_fs};
use crate::proxy_manager::{MITM_CA_ENV_KEYS, ProxyManager};
use crate::pty_session::PtySession;
use crate::sandbox_io::unmount_guest_disk;
pub use crate::sandbox_state::{
    CopyFromOutcome, CreateSandboxParams, ForkSandboxParams, RollbackOutcome, RunCommandParams,
    SandboxError, SandboxPhase,
};
use crate::spare_pool::SpareVmmPool;
use crate::vmm_proc::VmmProcess;
use crate::workspace_cas::WorkspaceCasManager;

pub(crate) const DEFAULT_BOOT_TIMEOUT_MS: u64 = 15_000;
pub(crate) const AGENT_PING_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(crate) struct ActiveRunHandle {
    pub(crate) req_id: u64,
    pub(crate) run_token: u64,
    pub(crate) session_id: Option<String>,
    pub(crate) abort_tx: oneshot::Sender<String>,
}

#[derive(Debug)]
pub(crate) struct SandboxEntry {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) phase: SandboxPhase,
    pub(crate) parent_checkpoint_id: String,
    pub(crate) epoch_id: u64,
    pub(crate) vcpu_count: u32,
    pub(crate) mem_size_mib: u32,
    pub(crate) created_at_unix_ms: u64,
    pub(crate) default_env: HashMap<String, String>,
    pub(crate) default_cwd: String,
    pub(crate) labels: HashMap<String, String>,
    pub(crate) asset_version: String,
    pub(crate) manifest_digest: String,
    pub(crate) vmm_pid: u32,
    pub(crate) exit_reason: String,
    pub(crate) serial_log_tail: String,
    pub(crate) rollback_count: u64,
    pub(crate) last_rollback_us: u64,
    pub(crate) vmm: Option<Arc<VmmProcess>>,
    pub(crate) console: Option<Arc<ConsoleClient>>,
    pub(crate) active_run: Option<ActiveRunHandle>,
    pub(crate) pty_sessions: HashMap<String, Arc<PtySession>>,
    pub(crate) network_info: Option<SandboxNetworkInfo>,
    pub(crate) proxy_env_keys: Vec<String>,
    pub(crate) workspace_info: Option<SandboxWorkspaceInfo>,
    pub(crate) disk_info: Option<SandboxDiskInfo>,
    pub(crate) disk_lease: Option<DiskLeaseGuard>,
}

impl SandboxEntry {
    pub(crate) fn to_proto(&self) -> SandboxInfo {
        let serial_tail = if !self.serial_log_tail.is_empty() {
            self.serial_log_tail.clone()
        } else if let Some(ref vmm) = self.vmm {
            vmm.serial_log_tail()
        } else {
            String::new()
        };
        self.to_proto_with_serial_tail(serial_tail)
    }

    pub(crate) fn to_proto_light(&self) -> SandboxInfo {
        self.to_proto_with_serial_tail(self.serial_log_tail.clone())
    }

    fn to_proto_with_serial_tail(&self, serial_log_tail: String) -> SandboxInfo {
        SandboxInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            state: self.phase.to_proto() as i32,
            parent_checkpoint_id: self.parent_checkpoint_id.clone(),
            epoch_id: self.epoch_id,
            vcpu_count: self.vcpu_count,
            mem_size_mib: self.mem_size_mib,
            created_at_unix_ms: self.created_at_unix_ms,
            labels: self.labels.clone(),
            vmm_pid: self.vmm_pid,
            exit_reason: self.exit_reason.clone(),
            serial_log_tail,
            rollback_count: self.rollback_count,
            last_rollback_us: self.last_rollback_us,
            network: self.network_info.clone(),
            workspace: self.workspace_info.clone(),
            disk: self.disk_info.clone(),
        }
    }

    pub(crate) fn checkpoint_safe_env(&self) -> HashMap<String, String> {
        let mut env = self.default_env.clone();
        for key in &self.proxy_env_keys {
            env.remove(key);
        }
        if self.network_info.as_ref().is_some_and(|n| n.mitm_enabled) {
            for key in MITM_CA_ENV_KEYS {
                env.remove(key);
            }
        }
        env
    }
}

/// Central coordinator for sandboxes, checkpoints, warm baselines, and the spare VMM pool.
#[derive(Debug)]
pub struct SandboxManager {
    pub(crate) config: DaemonConfig,
    pub(crate) sandboxes: RwLock<HashMap<String, SandboxEntry>>,
    pub(crate) checkpoints: Arc<CheckpointStore>,
    pub(crate) spare_pool: Arc<SpareVmmPool>,
    pub(crate) proxies: Arc<ProxyManager>,
    pub(crate) workspaces: Arc<WorkspaceCasManager>,
    pub(crate) disks: Arc<DiskManager>,
    pub(crate) artifact_hydrator: Option<Arc<ArtifactHydrator>>,
    pub(crate) baseline_build_lock: AsyncMutex<()>,
    pub(crate) kvm_create_vm_verified: AtomicBool,
    pub(crate) next_run_token: AtomicU64,
}

impl SandboxManager {
    /// Construct a new [`SandboxManager`] opening the checkpoint store under `config.state_dir`.
    pub fn new(config: DaemonConfig) -> anyhow::Result<Arc<Self>> {
        let proxies = Arc::new(ProxyManager::new(
            config.proxy_bind_addr,
            config.proxy_advertise_host.clone(),
        ));
        Self::with_proxy_manager(config, proxies)
    }

    /// Construct a [`SandboxManager`] with a custom [`ProxyManager`] (useful for integration tests
    /// that need loopback mock upstream servers).
    pub fn with_proxy_manager(
        config: DaemonConfig,
        proxies: Arc<ProxyManager>,
    ) -> anyhow::Result<Arc<Self>> {
        let checkpoints = Arc::new(CheckpointStore::open(config.checkpoints_dir())?);
        let workspaces = Arc::new(WorkspaceCasManager::open(config.workspaces_dir())?);
        let disks = Arc::new(DiskManager::open(config.disks_dir())?);
        let artifact_hydrator = build_hydrator_from_config(&config)?;
        let spare_pool = Arc::new(SpareVmmPool::new(
            config.vmm_bin.clone(),
            config.sandboxes_dir(),
            config.spare_pool_size,
        ));
        Ok(Arc::new(Self {
            config,
            sandboxes: RwLock::new(HashMap::new()),
            checkpoints,
            spare_pool,
            proxies,
            workspaces,
            disks,
            artifact_hydrator,
            baseline_build_lock: AsyncMutex::new(()),
            kvm_create_vm_verified: AtomicBool::new(false),
            next_run_token: AtomicU64::new(1),
        }))
    }

    /// Access the resolved [`DaemonConfig`].
    #[must_use]
    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    /// Access the underlying [`CheckpointStore`].
    #[must_use]
    pub fn checkpoints(&self) -> &Arc<CheckpointStore> {
        &self.checkpoints
    }

    /// Access the [`SpareVmmPool`].
    #[must_use]
    pub fn spare_pool(&self) -> &Arc<SpareVmmPool> {
        &self.spare_pool
    }

    /// Access the host-side [`ProxyManager`].
    #[must_use]
    pub fn proxies(&self) -> &Arc<ProxyManager> {
        &self.proxies
    }

    /// Access the host-side [`WorkspaceCasManager`].
    #[must_use]
    pub fn workspaces(&self) -> &Arc<WorkspaceCasManager> {
        &self.workspaces
    }

    /// Access the host-side [`DiskManager`].
    #[must_use]
    pub fn disks(&self) -> &Arc<DiskManager> {
        &self.disks
    }

    /// Access the optional S3/R2 [`ArtifactHydrator`].
    #[must_use]
    pub fn artifact_hydrator(&self) -> Option<&Arc<ArtifactHydrator>> {
        self.artifact_hydrator.as_ref()
    }

    /// Probe current host KVM & asset readiness.
    #[must_use]
    pub fn host_status(&self) -> HostStatus {
        probe_host_status_with_fs(
            &self.config.kvm_path,
            &self.config.assets_dir,
            self.config.vmm_bin.clone(),
            self.config.rootfs_fs,
        )
    }

    /// Kick off background pre-warming of the spare VMM pool (and optional `C0` baseline when
    /// `warm_create` is enabled).
    pub fn start_background_prewarm(self: &Arc<Self>) {
        if self.config.disable_prewarm {
            return;
        }
        let status = self.host_status();
        if !status.kvm_available || !status.assets_ready || status.vmm_bin.is_none() {
            debug!(
                kvm = status.kvm_available,
                assets = status.assets_ready,
                has_fc = status.vmm_bin.is_some(),
                "skipping background prewarm due to missing host prerequisites"
            );
            return;
        }
        self.spare_pool.trigger_replenish();
        if self.config.warm_create {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                if let Err(err) = mgr
                    .ensure_default_baseline(
                        mgr.config.default_vcpu_count,
                        mgr.config.default_mem_size_mib,
                    )
                    .await
                {
                    warn!(error = %err, "background C0 baseline prewarm failed");
                }
            });
        }
    }

    /// Inspect a single sandbox by ID.
    pub fn get_sandbox(&self, sandbox_id: &str) -> Result<SandboxInfo, SandboxError> {
        let guard = self
            .sandboxes
            .read()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        guard
            .get(sandbox_id)
            .map(SandboxEntry::to_proto)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))
    }

    /// List sandboxes matching optional state, label, and parent checkpoint filters.
    pub fn list_sandboxes(
        &self,
        states: &[i32],
        label_selector: &HashMap<String, String>,
        parent_checkpoint_id: &str,
    ) -> Vec<SandboxInfo> {
        let Ok(guard) = self.sandboxes.read() else {
            return Vec::new();
        };
        let mut out: Vec<SandboxInfo> = guard
            .values()
            .filter(|sb| {
                let state_ok = states.is_empty() || states.contains(&(sb.phase.to_proto() as i32));
                let cp_ok = parent_checkpoint_id.is_empty()
                    || sb.parent_checkpoint_id == parent_checkpoint_id;
                let labels_ok = label_selector
                    .iter()
                    .all(|(k, v)| sb.labels.get(k).is_some_and(|sv| sv == v));
                state_ok && cp_ok && labels_ok
            })
            .map(SandboxEntry::to_proto)
            .collect();
        out.sort_by_key(|s| s.created_at_unix_ms);
        out
    }

    pub(crate) fn alloc_run_token(&self) -> u64 {
        self.next_run_token.fetch_add(1, Ordering::Relaxed)
    }

    /// Stop and remove a sandbox, reaping its VMM and decrementing its checkpoint refcount.
    pub async fn remove_sandbox(
        &self,
        sandbox_id: &str,
        force: bool,
    ) -> Result<String, SandboxError> {
        let (vmm, console, active_run, pty_sessions, parent_cp, disk_info, disk_lease) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;

            if !force
                && matches!(
                    entry.phase,
                    SandboxPhase::Running | SandboxPhase::Checkpointing | SandboxPhase::RollingBack
                )
            {
                return Err(SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' is busy in state {:?} (pass force=true to remove)",
                    entry.phase
                )));
            }

            if entry.phase != SandboxPhase::Stopped {
                entry.phase = entry
                    .phase
                    .transition_to(SandboxPhase::Stopping, sandbox_id)?;
            }
            let active = entry.active_run.take();
            let pty_sessions: Vec<Arc<PtySession>> =
                entry.pty_sessions.drain().map(|(_, s)| s).collect();
            let vmm = entry.vmm.take();
            let console = entry.console.take();
            let parent_cp = entry.parent_checkpoint_id.clone();
            let disk_info = entry.disk_info.take();
            let disk_lease = entry.disk_lease.take();
            guard.remove(sandbox_id);
            (
                vmm,
                console,
                active,
                pty_sessions,
                parent_cp,
                disk_info,
                disk_lease,
            )
        };

        if let Some(active) = active_run {
            let _ = active
                .abort_tx
                .send("command aborted because sandbox was removed".to_string());
            if let Some(ref c) = console {
                let _ = c
                    .cancel_exec(active.req_id, libc::SIGKILL, CancelReason::UserCancelled)
                    .await;
            }
        }
        for session in pty_sessions {
            session
                .close_and_cancel(
                    console.as_deref(),
                    libc::SIGKILL,
                    "sandbox was removed".to_string(),
                )
                .await;
        }
        if let (Some(disk), Some(c)) = (disk_info.as_ref(), console.as_ref())
            && vmm.as_ref().is_some_and(|v| v.is_alive())
        {
            unmount_guest_disk(c, &disk.mount_path).await;
        }
        drop(console);
        self.proxies.unregister(sandbox_id).await;
        self.workspaces.remove_sandbox(sandbox_id);
        if let Some(vmm) = vmm {
            vmm.kill_and_reap().await;
        }
        drop(disk_lease);
        if !parent_cp.is_empty() {
            self.checkpoints.release_ref(&parent_cp);
        }
        Ok(sandbox_id.to_string())
    }

    /// Roll back a forked sandbox in place to its `parent_checkpoint_id`.
    ///
    /// - Cold sandboxes (no `parent_checkpoint_id`) are rejected with `FailedPrecondition`.
    /// - Sandboxes with an attached persistent disk are rejected with `FailedPrecondition` to
    ///   prevent ext4 journal corruption across VMM memory rollback.
    /// - A sandbox in `Running` cleanly aborts its active command stream before rolling back.
    pub async fn rollback_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<RollbackOutcome, SandboxError> {
        let started = Instant::now();
        let (vmm, console, active_run, pty_sessions, next_epoch) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;

            if entry.parent_checkpoint_id.is_empty() {
                return Err(SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' is a cold sandbox with no parent checkpoint; rollback \
                     is only supported for forked sandboxes"
                )));
            }
            if entry.disk_info.is_some() {
                return Err(SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' has an attached persistent disk; rollback is disabled \
                     to prevent ext4 journal corruption"
                )));
            }

            entry.phase = entry
                .phase
                .transition_to(SandboxPhase::RollingBack, sandbox_id)?;
            let active = entry.active_run.take();
            let pty_sessions: Vec<Arc<PtySession>> =
                entry.pty_sessions.drain().map(|(_, s)| s).collect();
            let next_epoch = entry.epoch_id.saturating_add(1);
            (
                entry.vmm.clone(),
                entry.console.clone(),
                active,
                pty_sessions,
                next_epoch,
            )
        };

        if let Some(active) = active_run {
            let _ = active
                .abort_tx
                .send("command aborted by in-place sandbox rollback".to_string());
            if let Some(ref c) = console {
                let _ = c
                    .cancel_exec(active.req_id, libc::SIGKILL, CancelReason::UserCancelled)
                    .await;
            }
        }
        for session in pty_sessions {
            session
                .close_and_cancel(
                    console.as_deref(),
                    libc::SIGKILL,
                    "PTY session terminated by in-place sandbox rollback".to_string(),
                )
                .await;
        }

        let rb_res = async {
            let (epoch_id, dirty_pages_discarded, vmm_rollback_us) = if let Some(ref vmm) = vmm {
                let resp = vmm
                    .rollback(next_epoch)
                    .await
                    .map_err(|e| SandboxError::Internal(e.to_string()))?;
                (resp.epoch_id, resp.dirty_pages_discarded, resp.rollback_us)
            } else {
                (next_epoch, 0, 0)
            };

            if let Some(ref c) = console {
                c.advance_epoch(epoch_id).await;
            }

            let elapsed_us = if vmm_rollback_us > 0 {
                vmm_rollback_us
            } else {
                u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
            };
            Ok::<(u64, u64, u64), SandboxError>((epoch_id, dirty_pages_discarded, elapsed_us))
        }
        .await;

        match rb_res {
            Ok((epoch_id, dirty_pages, rollback_us)) => {
                crate::metrics::DaemonMetrics::global().observe_rollback_micros(rollback_us);
                self.workspaces.remove_sandbox(sandbox_id);
                let mut guard = self
                    .sandboxes
                    .write()
                    .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
                let entry = guard
                    .get_mut(sandbox_id)
                    .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
                entry.phase = entry.phase.transition_to(SandboxPhase::Ready, sandbox_id)?;
                entry.epoch_id = epoch_id;
                entry.rollback_count = entry.rollback_count.saturating_add(1);
                entry.last_rollback_us = rollback_us;
                entry.workspace_info = None;
                Ok(RollbackOutcome {
                    sandbox: entry.to_proto_light(),
                    epoch_id,
                    dirty_pages_discarded: dirty_pages,
                    rollback_us,
                })
            }
            Err(err) => {
                self.proxies.unregister(sandbox_id).await;
                self.workspaces.remove_sandbox(sandbox_id);
                self.mark_failed_with_reason(sandbox_id, format!("rollback failed: {err}"));
                Err(err)
            }
        }
    }

    /// Gracefully terminate all managed sandboxes and the spare VMM pool.
    pub async fn shutdown_all(&self) {
        let ids: Vec<String> = self
            .sandboxes
            .read()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default();
        for id in ids {
            let _ = self.remove_sandbox(&id, true).await;
        }
        self.proxies.shutdown_all().await;
        self.spare_pool.shutdown().await;
    }

    /// Register a synthetic sandbox attached to a custom `ConsoleClient` and/or `VmmProcess`
    /// (used by integration tests to exercise gRPC & state-machine flows without KVM).
    pub fn register_managed_sandbox(
        self: &Arc<Self>,
        sandbox_id: String,
        parent_checkpoint_id: String,
        vmm: Option<Arc<VmmProcess>>,
        console: Option<Arc<ConsoleClient>>,
    ) -> Result<SandboxInfo, SandboxError> {
        if !parent_checkpoint_id.is_empty() {
            let _ = self.checkpoints.acquire_ref(&parent_checkpoint_id)?;
        }
        let vmm_pid = vmm.as_ref().map_or(0, |v| v.pid());
        let entry = SandboxEntry {
            id: sandbox_id.clone(),
            name: sandbox_id.clone(),
            phase: SandboxPhase::Ready,
            parent_checkpoint_id,
            epoch_id: 1,
            vcpu_count: self.config.default_vcpu_count,
            mem_size_mib: self.config.default_mem_size_mib,
            created_at_unix_ms: now_unix_ms(),
            default_env: HashMap::new(),
            default_cwd: String::new(),
            labels: HashMap::new(),
            asset_version: "test".to_string(),
            manifest_digest: String::new(),
            vmm_pid,
            exit_reason: String::new(),
            serial_log_tail: String::new(),
            rollback_count: 0,
            last_rollback_us: 0,
            vmm: vmm.clone(),
            console,
            active_run: None,
            pty_sessions: HashMap::new(),
            network_info: None,
            proxy_env_keys: Vec::new(),
            workspace_info: None,
            disk_info: None,
            disk_lease: None,
        };
        let proto = entry.to_proto();
        self.sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?
            .insert(sandbox_id.clone(), entry);
        if let Some(vmm_ref) = vmm {
            self.spawn_vmm_crash_watcher(sandbox_id, vmm_ref);
        }
        Ok(proto)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "inserts initial starting sandbox metadata atomically under the manager map lock"
    )]
    pub(crate) fn insert_starting_entry(
        &self,
        sandbox_id: &str,
        name: String,
        parent_checkpoint_id: String,
        epoch_id: u64,
        vcpu_count: u32,
        mem_size_mib: u32,
        default_env: HashMap<String, String>,
        labels: HashMap<String, String>,
        verified: &VerifiedAssets,
    ) -> Result<(), SandboxError> {
        self.sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?
            .insert(
                sandbox_id.to_string(),
                SandboxEntry {
                    id: sandbox_id.to_string(),
                    name: if name.is_empty() {
                        sandbox_id.to_string()
                    } else {
                        name
                    },
                    phase: SandboxPhase::Starting,
                    parent_checkpoint_id,
                    epoch_id,
                    vcpu_count,
                    mem_size_mib,
                    created_at_unix_ms: now_unix_ms(),
                    default_env,
                    default_cwd: verified.default_cwd.clone().unwrap_or_default(),
                    labels,
                    asset_version: verified.asset_version.clone(),
                    manifest_digest: verified.manifest_digest.clone(),
                    vmm_pid: 0,
                    exit_reason: String::new(),
                    serial_log_tail: String::new(),
                    rollback_count: 0,
                    last_rollback_us: 0,
                    vmm: None,
                    console: None,
                    active_run: None,
                    pty_sessions: HashMap::new(),
                    network_info: None,
                    proxy_env_keys: Vec::new(),
                    workspace_info: None,
                    disk_info: None,
                    disk_lease: None,
                },
            );
        Ok(())
    }

    pub(crate) fn attach_vmm(
        self: &Arc<Self>,
        sandbox_id: &str,
        vmm: Arc<VmmProcess>,
    ) -> Result<(), SandboxError> {
        {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
            entry.vmm_pid = vmm.pid();
            entry.vmm = Some(Arc::clone(&vmm));
        }
        self.spawn_vmm_crash_watcher(sandbox_id.to_string(), vmm);
        Ok(())
    }

    fn spawn_vmm_crash_watcher(self: &Arc<Self>, sandbox_id: String, vmm: Arc<VmmProcess>) {
        let mgr = Arc::clone(self);
        let mut exit_rx = vmm.subscribe_exit();
        tokio::spawn(async move {
            loop {
                let maybe_ev = exit_rx.borrow().clone();
                if let Some(ev) = maybe_ev {
                    if !ev.intentional {
                        mgr.handle_unexpected_vmm_exit(&sandbox_id, ev.reason, ev.serial_log_tail);
                        mgr.proxies.unregister(&sandbox_id).await;
                    }
                    break;
                }
                if exit_rx.changed().await.is_err() {
                    break;
                }
            }
        });
    }

    fn handle_unexpected_vmm_exit(&self, sandbox_id: &str, reason: String, serial_tail: String) {
        let (active, pty_sessions) = {
            let Ok(mut guard) = self.sandboxes.write() else {
                return;
            };
            let Some(entry) = guard.get_mut(sandbox_id) else {
                return;
            };
            if matches!(entry.phase, SandboxPhase::Stopping | SandboxPhase::Stopped) {
                return;
            }
            warn!(sandbox_id, %reason, "VMM crashed unexpectedly; transitioning sandbox to FAILED");
            entry.phase = SandboxPhase::Failed;
            entry.exit_reason = reason.clone();
            entry.serial_log_tail = serial_tail;
            entry.disk_lease = None;
            let active = entry.active_run.take();
            let sessions: Vec<Arc<PtySession>> =
                entry.pty_sessions.drain().map(|(_, s)| s).collect();
            (active, sessions)
        };
        self.proxies.revoke_profile_sync(sandbox_id);
        if let Some(run) = active {
            let _ = run.abort_tx.send(reason.clone());
        }
        for session in pty_sessions {
            session.terminate_sync(reason.clone());
        }
    }

    /// Attach a registered [`crate::proxy_manager::ProxyRegistration`] to a managed sandbox entry
    /// (injecting guest-safe proxy URLs, placeholder tokens, and non-overridden MITM CA bundle env
    /// vars into `default_env`, never real secrets).
    pub fn attach_proxy_registration(
        &self,
        sandbox_id: &str,
        reg: crate::proxy_manager::ProxyRegistration,
    ) -> Result<SandboxInfo, SandboxError> {
        let mut guard = self
            .sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        entry.default_env.extend(reg.guest_env);
        entry.proxy_env_keys = reg.env_keys;
        for (key, val) in reg.ca_env {
            if !entry.default_env.contains_key(&key) {
                entry.default_env.insert(key.clone(), val);
                entry.proxy_env_keys.push(key);
            }
        }
        entry.network_info = Some(reg.info);
        Ok(entry.to_proto())
    }

    pub(crate) fn attach_disk(
        &self,
        sandbox_id: &str,
        info: SandboxDiskInfo,
        lease: DiskLeaseGuard,
    ) -> Result<SandboxInfo, SandboxError> {
        let mut guard = self
            .sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        entry.disk_info = Some(info);
        entry.disk_lease = Some(lease);
        Ok(entry.to_proto())
    }

    pub(crate) fn set_workspace_info(
        &self,
        sandbox_id: &str,
        info: SandboxWorkspaceInfo,
    ) -> Result<SandboxInfo, SandboxError> {
        let mut guard = self
            .sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        entry.workspace_info = Some(info);
        Ok(entry.to_proto())
    }

    pub(crate) fn mark_ready(
        &self,
        sandbox_id: &str,
        console: Arc<ConsoleClient>,
    ) -> Result<SandboxInfo, SandboxError> {
        let mut guard = self
            .sandboxes
            .write()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get_mut(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        entry.phase = entry.phase.transition_to(SandboxPhase::Ready, sandbox_id)?;
        entry.console = Some(console);
        Ok(entry.to_proto())
    }

    pub(crate) fn mark_failed_with_reason(&self, sandbox_id: &str, reason: String) {
        self.proxies.revoke_profile_sync(sandbox_id);
        let pty_sessions = if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
        {
            if let Some(ref vmm) = entry.vmm {
                entry.serial_log_tail = vmm.serial_log_tail();
            }
            entry.phase = SandboxPhase::Failed;
            entry.exit_reason = reason.clone();
            entry.disk_lease = None;
            entry.pty_sessions.drain().map(|(_, s)| s).collect()
        } else {
            Vec::new()
        };
        for session in pty_sessions {
            session.terminate_sync(reason.clone());
        }
    }

    pub(crate) async fn fail_sandbox_and_stop_vmm(&self, sandbox_id: &str, reason: String) {
        self.proxies.unregister(sandbox_id).await;
        self.workspaces.remove_sandbox(sandbox_id);
        let (vmm, console, disk_lease, pty_sessions) = {
            if let Ok(mut guard) = self.sandboxes.write()
                && let Some(entry) = guard.get_mut(sandbox_id)
            {
                if let Some(ref vmm) = entry.vmm {
                    entry.serial_log_tail = vmm.serial_log_tail();
                }
                entry.phase = SandboxPhase::Failed;
                entry.exit_reason = reason.clone();
                (
                    entry.vmm.take(),
                    entry.console.take(),
                    entry.disk_lease.take(),
                    entry.pty_sessions.drain().map(|(_, s)| s).collect(),
                )
            } else {
                (None, None, None, Vec::new())
            }
        };
        for session in pty_sessions {
            session.terminate_sync(reason.clone());
        }
        drop(console);
        if let Some(vmm) = vmm {
            vmm.kill_and_reap().await;
        }
        drop(disk_lease);
    }

    pub(crate) fn abort_unregistered_run(&self, sandbox_id: &str) {
        if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
            && entry.phase == SandboxPhase::Running
            && entry.active_run.is_none()
        {
            entry.phase = SandboxPhase::Ready;
        }
    }

    pub(crate) fn finish_run_to_ready(&self, sandbox_id: &str, run_token: u64) {
        if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
            && entry
                .active_run
                .as_ref()
                .is_some_and(|r| r.run_token == run_token)
        {
            entry.active_run = None;
            if entry.phase == SandboxPhase::Running {
                entry.phase = SandboxPhase::Ready;
            }
        }
    }

    pub(crate) fn require_ready_console(
        &self,
        sandbox_id: &str,
    ) -> Result<Arc<ConsoleClient>, SandboxError> {
        let guard = self
            .sandboxes
            .read()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        if entry.phase != SandboxPhase::Ready {
            return Err(SandboxError::FailedPrecondition(format!(
                "sandbox '{sandbox_id}' must be READY (current state: {:?})",
                entry.phase
            )));
        }
        entry.console.clone().ok_or_else(|| {
            SandboxError::FailedPrecondition(format!(
                "sandbox '{sandbox_id}' has no active VirtioConsole connection"
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use clap::Parser;
    use pumice_proto::v1::{SandboxState, run_command_event};
    use pumice_proto::wire::{FLAG_NONE, Frame, MsgType};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    use super::*;
    use crate::baseline::{CheckpointError, CheckpointRecord};
    use crate::config::CliArgs;

    fn test_manager(tmp: &tempfile::TempDir) -> Arc<SandboxManager> {
        let cli = CliArgs::parse_from([
            "pumiced",
            "--socket",
            tmp.path().join("pumiced.sock").to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state").to_str().unwrap(),
            "--assets-dir",
            tmp.path().join("assets").to_str().unwrap(),
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ]);
        SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap()
    }

    #[tokio::test]
    async fn cold_sandbox_rollback_returns_failed_precondition() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = test_manager(&tmp);
        mgr.register_managed_sandbox("sb-cold".into(), String::new(), None, None)
            .unwrap();

        let err = mgr.rollback_sandbox("sb-cold").await.unwrap_err();
        assert!(
            matches!(err, SandboxError::FailedPrecondition(_)),
            "expected FailedPrecondition, got {err:?}"
        );
        assert_eq!(
            mgr.get_sandbox("sb-cold").unwrap().state,
            SandboxState::Ready as i32
        );
    }

    #[tokio::test]
    async fn running_to_rolling_back_aborts_active_stream_and_returns_to_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = test_manager(&tmp);

        let (snap, mem) = mgr
            .checkpoints()
            .prepare_checkpoint_paths("cp-base")
            .unwrap();
        fs::write(&snap, b"s").unwrap();
        fs::write(&mem, b"m").unwrap();
        mgr.checkpoints()
            .insert(CheckpointRecord {
                id: "cp-base".into(),
                name: "base".into(),
                source_sandbox_id: "sb-0".into(),
                parent_checkpoint_id: String::new(),
                depth: 0,
                vcpu_count: 2,
                mem_size_mib: 512,
                memory_file_bytes: 1,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::new(),
                asset_version: "v1".into(),
                manifest_digest: "d".into(),
                epoch_id: 0,
                default_env: HashMap::new(),
                default_cwd: String::new(),
                is_default_baseline: false,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: snap,
                mem_file_path: mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            })
            .unwrap();

        let sock = tmp.path().join("ctrl.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp_buf = [0u8; 4096];
            let start_frame = loop {
                if let Some((f, n)) = Frame::decode_stream(&buf).unwrap() {
                    buf.drain(..n);
                    break f;
                }
                let n = conn.read(&mut tmp_buf).await.unwrap();
                buf.extend_from_slice(&tmp_buf[..n]);
            };
            assert_eq!(start_frame.header.msg_type, MsgType::ExecStart);
            let out = Frame::new(
                MsgType::ExecStdout,
                FLAG_NONE,
                start_frame.header.epoch_id,
                start_frame.header.req_id,
                b"streaming...".to_vec(),
            )
            .unwrap()
            .encode()
            .unwrap();
            conn.write_all(&out).await.unwrap();

            let cancel_frame = loop {
                if let Some((f, n)) = Frame::decode_stream(&buf).unwrap() {
                    buf.drain(..n);
                    break f;
                }
                let n = conn.read(&mut tmp_buf).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp_buf[..n]);
            };
            assert_eq!(cancel_frame.header.msg_type, MsgType::ExecCancel);
            while conn.read(&mut tmp_buf).await.unwrap_or(0) > 0 {}
        });

        let console = Arc::new(
            ConsoleClient::connect_with_retry(&sock, Duration::from_secs(2))
                .await
                .unwrap(),
        );
        console.advance_epoch(1).await;

        mgr.register_managed_sandbox("sb-fork".into(), "cp-base".into(), None, Some(console))
            .unwrap();

        assert!(matches!(
            mgr.checkpoints().remove("cp-base", false),
            Err(CheckpointError::InUse { ref_count: 1, .. })
        ));

        let mut stream = mgr
            .run_command(RunCommandParams {
                sandbox_id: "sb-fork".into(),
                argv: vec!["sleep".into(), "60".into()],
                env: HashMap::new(),
                cwd: "/".into(),
                timeout_ms: 10_000,
                pty: None,
            })
            .await
            .unwrap();

        let first = stream.recv().await.unwrap().unwrap();
        assert!(matches!(
            first.event,
            Some(run_command_event::Event::Stdout(_))
        ));
        assert_eq!(
            mgr.get_sandbox("sb-fork").unwrap().state,
            SandboxState::Running as i32
        );

        let outcome = mgr.rollback_sandbox("sb-fork").await.unwrap();
        assert_eq!(outcome.epoch_id, 2);
        assert_eq!(outcome.sandbox.state, SandboxState::Ready as i32);
        assert_eq!(outcome.sandbox.rollback_count, 1);

        let aborted = stream.recv().await.unwrap().unwrap_err();
        assert_eq!(aborted.code(), tonic::Code::Aborted);

        let stream2 = mgr
            .run_command(RunCommandParams {
                sandbox_id: "sb-fork".into(),
                argv: vec!["sleep".into(), "60".into()],
                env: HashMap::new(),
                cwd: "/".into(),
                timeout_ms: 10_000,
                pty: None,
            })
            .await
            .unwrap();
        assert_eq!(
            mgr.get_sandbox("sb-fork").unwrap().state,
            SandboxState::Running as i32
        );
        mgr.finish_run_to_ready("sb-fork", 1);
        assert_eq!(
            mgr.get_sandbox("sb-fork").unwrap().state,
            SandboxState::Running as i32
        );
        drop(stream2);

        mgr.remove_sandbox("sb-fork", true).await.unwrap();
        mgr.checkpoints().remove("cp-base", false).unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn checkpoint_env_strips_proxy_placeholders_and_crash_revokes_proxy() {
        use std::io::Write as _;

        use pumice_proto::v1::{NetworkConfig, SecretPlaceholderConfig};

        let tmp = tempfile::tempdir().unwrap();
        let mgr = test_manager(&tmp);

        let mut secret_file = tempfile::NamedTempFile::new().unwrap();
        writeln!(secret_file, "sk-host-only-secret-xyz").unwrap();

        mgr.register_managed_sandbox("sb-sec".into(), String::new(), None, None)
            .unwrap();
        {
            let mut guard = mgr.sandboxes.write().unwrap();
            guard
                .get_mut("sb-sec")
                .unwrap()
                .default_env
                .insert("USER_VAR".to_string(), "keep-me".to_string());
        }

        let net_cfg = NetworkConfig {
            enabled: true,
            allowed_hosts: vec!["api.openai.com:443".to_string()],
            secrets: vec![SecretPlaceholderConfig {
                name: "OPENAI_API_KEY".to_string(),
                allowed_hosts: vec!["api.openai.com".to_string()],
                host_file_path: secret_file.path().to_string_lossy().into_owned(),
                ..Default::default()
            }],
            deny_connect: false,
            ..Default::default()
        };
        let spec = mgr
            .proxies()
            .validate_config(&net_cfg, None)
            .unwrap()
            .unwrap();
        let reg = mgr.proxies().register("sb-sec", spec).await.unwrap();
        mgr.attach_proxy_registration("sb-sec", reg).unwrap();
        assert!(mgr.proxies().is_registered("sb-sec"));

        let cp_env = {
            let guard = mgr.sandboxes.read().unwrap();
            guard.get("sb-sec").unwrap().checkpoint_safe_env()
        };
        assert_eq!(cp_env.get("USER_VAR").map(String::as_str), Some("keep-me"));
        assert!(!cp_env.contains_key("HTTP_PROXY"));
        assert!(!cp_env.contains_key("HTTPS_PROXY"));
        assert!(!cp_env.contains_key("OPENAI_API_KEY"));

        mgr.register_managed_sandbox("sb-mitm-cp".into(), String::new(), None, None)
            .unwrap();
        let mitm_spec = mgr
            .proxies()
            .validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["github.com:443".to_string()],
                    enable_mitm: true,
                    mitm_hosts: vec!["github.com:443".to_string()],
                    ..Default::default()
                },
                None,
            )
            .unwrap()
            .unwrap();
        let mitm_reg = mgr
            .proxies()
            .register("sb-mitm-cp", mitm_spec)
            .await
            .unwrap();
        mgr.attach_proxy_registration("sb-mitm-cp", mitm_reg)
            .unwrap();
        {
            let guard = mgr.sandboxes.read().unwrap();
            let entry = guard.get("sb-mitm-cp").unwrap();
            assert_eq!(
                entry.default_env.get("GIT_SSL_CAINFO").map(String::as_str),
                Some("/etc/pumice/mitm-ca.pem")
            );
            let mitm_cp_env = entry.checkpoint_safe_env();
            for key in MITM_CA_ENV_KEYS {
                assert!(
                    !mitm_cp_env.contains_key(key),
                    "checkpoint_safe_env leaked {key}"
                );
            }
        }
        mgr.proxies().unregister("sb-mitm-cp").await;

        mgr.handle_unexpected_vmm_exit("sb-sec", "vmm exited unexpectedly".into(), String::new());
        assert!(!mgr.proxies().is_registered("sb-sec"));
        mgr.proxies().unregister("sb-sec").await;
        assert_eq!(mgr.proxies().active_count(), 0);
    }

    #[tokio::test]
    async fn create_checkpoint_without_vmm_preserves_ready_state() {
        let tmp = tempfile::tempdir().unwrap();
        let mgr = test_manager(&tmp);
        mgr.register_managed_sandbox("sb-no-vmm".into(), String::new(), None, None)
            .unwrap();

        let err = mgr
            .create_checkpoint("sb-no-vmm", "cp-fail".into(), HashMap::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::FailedPrecondition(_)));
        assert_eq!(
            mgr.get_sandbox("sb-no-vmm").unwrap().state,
            SandboxState::Ready as i32,
            "failed precondition must not leave sandbox stuck in Checkpointing"
        );
    }
}

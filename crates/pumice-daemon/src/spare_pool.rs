//! Pool of pre-spawned idle Firecracker VMM processes for sub-5ms `ForkSandbox`.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use pumice_proto::wire::ExecStart;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::console_client::{ConsoleClient, ExecWireEvent};
use crate::vmm_proc::VmmProcess;

/// A checkpoint-preloaded, paused standby Firecracker VMM with EPTs pre-faulted and `ctrl.sock`
/// already connected, ready to be resumed in sub-millisecond time on `ForkSandbox`.
#[derive(Debug)]
pub struct StandbyVmm {
    pub checkpoint_id: String,
    pub vmm: VmmProcess,
    pub console: Arc<ConsoleClient>,
    pub epoch_id: u64,
}

#[derive(Debug, Clone)]
struct StandbySpec {
    checkpoint_id: String,
    snapshot_path: PathBuf,
    mem_file_path: PathBuf,
    epoch_id: u64,
}

/// Maintains up to `target_size` pre-spawned idle `firecracker` processes, each already bound
/// to its own isolated working directory and ready to receive `PUT /snapshot/load`, plus up to
/// `target_size` paused, EPT-prefaulted standby VMMs for the active warm checkpoint.
#[derive(Debug)]
pub struct SpareVmmPool {
    vmm_bin: Option<PathBuf>,
    sandboxes_dir: PathBuf,
    target_size: usize,
    idle: Arc<Mutex<VecDeque<VmmProcess>>>,
    standby_spec: Arc<Mutex<Option<StandbySpec>>>,
    standby: Arc<Mutex<VecDeque<StandbyVmm>>>,
    standby_replenishing: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
}

impl SpareVmmPool {
    /// Create a new spare VMM pool (does not spawn processes until [`Self::trigger_replenish`],
    /// [`Self::replenish_to_target`], or [`Self::acquire`] is called).
    #[must_use]
    pub fn new(vmm_bin: Option<PathBuf>, sandboxes_dir: PathBuf, target_size: usize) -> Self {
        Self {
            vmm_bin,
            sandboxes_dir,
            target_size,
            idle: Arc::new(Mutex::new(VecDeque::with_capacity(target_size))),
            standby_spec: Arc::new(Mutex::new(None)),
            standby: Arc::new(Mutex::new(VecDeque::with_capacity(target_size))),
            standby_replenishing: Arc::new(AtomicBool::new(false)),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Configured target pool size.
    #[must_use]
    pub const fn target_size(&self) -> usize {
        self.target_size
    }

    /// Current number of live idle VMM processes queued in the pool.
    pub async fn warm_count(&self) -> usize {
        let mut guard = self.idle.lock().await;
        guard.retain(VmmProcess::is_alive);
        guard.len()
    }

    /// Spawn background replenishment tasks up to `target_size` (no-op if no firecracker binary
    /// is configured or `target_size == 0`).
    pub fn trigger_replenish(self: &Arc<Self>) {
        if self.target_size == 0 || self.vmm_bin.is_none() || self.shutdown.load(Ordering::Acquire)
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            pool.replenish_to_target().await;
        });
    }

    /// Synchronously fill the pool up to `target_size`.
    pub async fn replenish_to_target(&self) {
        let Some(ref bin) = self.vmm_bin else {
            return;
        };
        while !self.shutdown.load(Ordering::Acquire) {
            let current = self.warm_count().await;
            if current >= self.target_size {
                break;
            }
            let workdir = self.alloc_workdir();
            match VmmProcess::spawn_idle(bin, workdir).await {
                Ok(proc) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        proc.kill_and_reap().await;
                        break;
                    }
                    let mut guard = self.idle.lock().await;
                    if guard.len() < self.target_size {
                        debug!(
                            pid = proc.pid(),
                            pool_len = guard.len() + 1,
                            "added spare VMM"
                        );
                        guard.push_back(proc);
                    } else {
                        drop(guard);
                        proc.kill_and_reap().await;
                        break;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "failed to pre-spawn spare Firecracker VMM");
                    break;
                }
            }
        }
    }

    /// Pop a live pre-spawned VMM from the pool (triggering async replenishment), or spawn a
    /// fresh idle VMM on demand if the pool is empty.
    pub async fn acquire(self: &Arc<Self>) -> Result<VmmProcess> {
        if self.shutdown.load(Ordering::Acquire) {
            bail!("daemon is shutting down");
        }
        loop {
            let popped = self.idle.lock().await.pop_front();
            match popped {
                Some(proc) if proc.is_alive() => {
                    crate::metrics::DaemonMetrics::global().record_spare_pool_hit();
                    self.trigger_replenish();
                    return Ok(proc);
                }
                Some(dead) => {
                    dead.kill_and_reap().await;
                }
                None => break,
            }
        }

        crate::metrics::DaemonMetrics::global().record_spare_pool_miss();
        let Some(ref bin) = self.vmm_bin else {
            bail!("pumice-vmm binary not found (configure --vmm-bin or PUMICE_VMM_BIN)");
        };
        let workdir = self.alloc_workdir();
        let proc = VmmProcess::spawn_idle(bin, workdir).await?;
        self.trigger_replenish();
        Ok(proc)
    }

    /// Spawn a brand-new VMM in an explicit working directory (used for cold boots).
    pub async fn spawn_fresh(&self, sandbox_id: &str) -> Result<VmmProcess> {
        if self.shutdown.load(Ordering::Acquire) {
            bail!("daemon is shutting down");
        }
        let Some(ref bin) = self.vmm_bin else {
            bail!("pumice-vmm binary not found (configure --vmm-bin or PUMICE_VMM_BIN)");
        };
        let workdir = self.sandboxes_dir.join(sandbox_id);
        VmmProcess::spawn_idle(bin, workdir).await
    }

    /// Begin background prewarming of paused, EPT-prefaulted standby VMMs for a checkpoint so
    /// subsequent `ForkSandbox` calls resume in sub-millisecond time.
    pub fn prewarm_checkpoint(
        self: &Arc<Self>,
        checkpoint_id: String,
        snapshot_path: PathBuf,
        mem_file_path: PathBuf,
        epoch_id: u64,
    ) {
        if self.target_size == 0 || self.vmm_bin.is_none() || self.shutdown.load(Ordering::Acquire)
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let switched = {
                let mut spec_guard = pool.standby_spec.lock().await;
                let same = spec_guard
                    .as_ref()
                    .is_some_and(|s| s.checkpoint_id == checkpoint_id);
                if !same {
                    *spec_guard = Some(StandbySpec {
                        checkpoint_id,
                        snapshot_path,
                        mem_file_path,
                        epoch_id,
                    });
                }
                !same
            };
            if switched {
                let old: Vec<StandbyVmm> = pool.standby.lock().await.drain(..).collect();
                for sb in old {
                    drop(sb.console);
                    sb.vmm.kill_and_reap().await;
                }
            }
            pool.trigger_standby_replenish();
        });
    }

    /// Pop a live paused standby VMM preloaded for `checkpoint_id` (triggering async
    /// replenishment), or return `None` when none is ready.
    pub async fn acquire_standby(self: &Arc<Self>, checkpoint_id: &str) -> Option<StandbyVmm> {
        if self.shutdown.load(Ordering::Acquire) {
            crate::metrics::DaemonMetrics::global().record_standby_pool_miss();
            return None;
        }
        loop {
            let popped = {
                let mut guard = self.standby.lock().await;
                if guard
                    .front()
                    .is_some_and(|s| s.checkpoint_id == checkpoint_id)
                {
                    guard.pop_front()
                } else {
                    None
                }
            };
            match popped {
                Some(sb) if sb.vmm.is_alive() => {
                    crate::metrics::DaemonMetrics::global().record_standby_pool_hit();
                    // Defer background replenishment briefly so spawning/prefaulting the next
                    // standby VMM never contends with the newly forked sandbox's first exec.
                    let pool = Arc::clone(self);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        pool.trigger_standby_replenish();
                    });
                    return Some(sb);
                }
                Some(dead) => {
                    drop(dead.console);
                    dead.vmm.kill_and_reap().await;
                }
                None => {
                    crate::metrics::DaemonMetrics::global().record_standby_pool_miss();
                    return None;
                }
            }
        }
    }

    /// Evict and terminate any paused standby VMMs holding files for `checkpoint_id`.
    pub async fn evict_checkpoint(&self, checkpoint_id: &str) {
        {
            let mut spec_guard = self.standby_spec.lock().await;
            if spec_guard
                .as_ref()
                .is_some_and(|s| s.checkpoint_id == checkpoint_id)
            {
                *spec_guard = None;
            }
        }
        let evicted: Vec<StandbyVmm> = {
            let mut guard = self.standby.lock().await;
            let mut removed = Vec::new();
            let mut keep = VecDeque::with_capacity(guard.len());
            while let Some(sb) = guard.pop_front() {
                if sb.checkpoint_id == checkpoint_id {
                    removed.push(sb);
                } else {
                    keep.push_back(sb);
                }
            }
            *guard = keep;
            removed
        };
        for sb in evicted {
            drop(sb.console);
            sb.vmm.kill_and_reap().await;
        }
    }

    fn trigger_standby_replenish(self: &Arc<Self>) {
        if self.target_size == 0 || self.vmm_bin.is_none() || self.shutdown.load(Ordering::Acquire)
        {
            return;
        }
        if self
            .standby_replenishing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let completed_cleanly = pool.replenish_standby_loop().await;
            pool.standby_replenishing.store(false, Ordering::Release);
            let need_more = completed_cleanly
                && !pool.shutdown.load(Ordering::Acquire)
                && pool.standby_spec.lock().await.is_some()
                && pool.standby.lock().await.len() < pool.target_size;
            if need_more {
                pool.trigger_standby_replenish();
            }
        });
    }

    /// Returns `true` if the loop exited cleanly (target met, no spec, or shutdown) and `false`
    /// if it aborted due to a VMM acquire or snapshot preload failure.
    async fn replenish_standby_loop(self: &Arc<Self>) -> bool {
        while !self.shutdown.load(Ordering::Acquire) {
            let Some(spec) = self.standby_spec.lock().await.clone() else {
                return true;
            };
            if !spec.snapshot_path.is_file() || !spec.mem_file_path.is_file() {
                let mut spec_guard = self.standby_spec.lock().await;
                if spec_guard
                    .as_ref()
                    .is_some_and(|s| s.checkpoint_id == spec.checkpoint_id)
                {
                    *spec_guard = None;
                }
                return false;
            }
            let current = {
                let mut guard = self.standby.lock().await;
                guard.retain(|s| s.checkpoint_id == spec.checkpoint_id && s.vmm.is_alive());
                guard.len()
            };
            if current >= self.target_size {
                return true;
            }

            let vmm = match self.acquire().await {
                Ok(v) => v,
                Err(err) => {
                    warn!(error = %err, "failed to acquire idle VMM for checkpoint standby");
                    return false;
                }
            };

            let load_res = async {
                vmm.load_snapshot_with_options(
                    &spec.snapshot_path,
                    &spec.mem_file_path,
                    true,
                    true,
                )
                .await?;
                let console = Arc::new(
                    ConsoleClient::connect_with_retry(vmm.ctrl_sock(), Duration::from_secs(5))
                        .await?,
                );
                console.advance_epoch(spec.epoch_id).await;
                console.ping(Duration::from_secs(5)).await?;
                prewarm_exec_ept(&vmm, &console, spec.epoch_id).await?;
                vmm.pause().await?;
                Ok::<Arc<ConsoleClient>, anyhow::Error>(console)
            }
            .await;

            match load_res {
                Ok(console) => {
                    let still_active = !self.shutdown.load(Ordering::Acquire)
                        && self
                            .standby_spec
                            .lock()
                            .await
                            .as_ref()
                            .is_some_and(|s| s.checkpoint_id == spec.checkpoint_id);
                    if !still_active {
                        drop(console);
                        vmm.kill_and_reap().await;
                        continue;
                    }
                    let mut guard = self.standby.lock().await;
                    if guard.len() < self.target_size {
                        debug!(
                            pid = vmm.pid(),
                            checkpoint_id = %spec.checkpoint_id,
                            standby_len = guard.len() + 1,
                            "added pre-warmed checkpoint standby VMM"
                        );
                        guard.push_back(StandbyVmm {
                            checkpoint_id: spec.checkpoint_id,
                            vmm,
                            console,
                            epoch_id: spec.epoch_id,
                        });
                    } else {
                        drop(guard);
                        drop(console);
                        vmm.kill_and_reap().await;
                        break;
                    }
                }
                Err(err) => {
                    warn!(
                        checkpoint_id = %spec.checkpoint_id,
                        error = %err,
                        "failed to preload standby VMM for checkpoint"
                    );
                    if !spec.snapshot_path.is_file() || !spec.mem_file_path.is_file() {
                        let mut spec_guard = self.standby_spec.lock().await;
                        if spec_guard
                            .as_ref()
                            .is_some_and(|s| s.checkpoint_id == spec.checkpoint_id)
                        {
                            *spec_guard = None;
                        }
                    }
                    vmm.kill_and_reap().await;
                    return false;
                }
            }
        }
        true
    }

    /// Stop replenishment and terminate all idle and standby VMM processes in the pool.
    pub async fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        *self.standby_spec.lock().await = None;
        let drained_standby: Vec<StandbyVmm> = {
            let mut guard = self.standby.lock().await;
            guard.drain(..).collect()
        };
        for sb in drained_standby {
            drop(sb.console);
            sb.vmm.kill_and_reap().await;
        }
        let drained: Vec<VmmProcess> = {
            let mut guard = self.idle.lock().await;
            guard.drain(..).collect()
        };
        for proc in drained {
            proc.kill_and_reap().await;
        }
    }

    fn alloc_workdir(&self) -> PathBuf {
        self.sandboxes_dir
            .join(format!("vmm-{}", Uuid::new_v4().simple()))
    }
}

/// Best-effort guest `vfork` + `execve` warmup followed by an in-place rollback to `epoch_id`.
///
/// Faults read-only guest DRAM EPT entries (kernel, `pumice-agent`, libc, `/bin/sh`, `/bin/echo`)
/// into KVM without triggering `FOLL_WRITE` CoW copies across sibling sandboxes, then reverts all
/// dirty writes back to the exact checkpoint baseline before pausing the standby VMM.
async fn prewarm_exec_ept(vmm: &VmmProcess, console: &ConsoleClient, epoch_id: u64) -> Result<()> {
    if let Ok(mut exec) = console
        .start_exec(ExecStart {
            timeout_ms: 2_000,
            cwd: "/".to_string(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "/bin/echo >/dev/null 2>&1 || true".to_string(),
            ],
            env: Vec::new(),
            initial_data_credit: 0,
            ..Default::default()
        })
        .await
    {
        let req_id = exec.req_id;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_secs(2), exec.events.recv()).await
        {
            if matches!(ev, ExecWireEvent::Exit(_) | ExecWireEvent::Error(_, _)) {
                break;
            }
        }
        console.unregister_exec(req_id).await;
    }
    vmm.rollback(epoch_id).await?;
    console.advance_epoch(epoch_id).await;
    console.ping(Duration::from_secs(5)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_pool_without_binary_returns_clear_error_and_shuts_down_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let pool = Arc::new(SpareVmmPool::new(None, tmp.path().join("sandboxes"), 2));
        assert_eq!(pool.warm_count().await, 0);
        let err = pool.acquire().await.unwrap_err();
        assert!(
            err.to_string().contains("pumice-vmm binary not found"),
            "err={err}"
        );
        pool.shutdown().await;
    }

    #[tokio::test]
    async fn prewarm_with_missing_snapshot_files_clears_spec_without_spin_loop() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_bin = tmp.path().join("fake-fc");
        std::fs::write(&fake_bin, b"").unwrap();
        let pool = Arc::new(SpareVmmPool::new(
            Some(fake_bin),
            tmp.path().join("sandboxes"),
            1,
        ));

        pool.prewarm_checkpoint(
            "cp-deleted".to_string(),
            tmp.path().join("missing/state.snap"),
            tmp.path().join("missing/mem.bin"),
            0,
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            pool.standby_spec.lock().await.is_none(),
            "missing snapshot files must clear standby_spec instead of looping"
        );
        assert!(
            !pool.standby_replenishing.load(Ordering::Acquire),
            "replenisher must stop cleanly after clearing missing standby_spec"
        );
        pool.shutdown().await;
    }
}

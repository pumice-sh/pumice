//! Concurrent soak/stress benchmark mode for `pumiced`.
//!
//! Runs `concurrency` parallel worker loops executing:
//! `fork -> exec -> rollback -> PTY attach/detach -> workspace sync -> destroy`
//! while monitoring `pumiced` and `pumice-bench` file descriptors, RSS/PSS memory drift,
//! zombie child processes, and per-phase P50/P95/P99 latency distributions.

mod proc_stats;
mod report;
#[cfg(test)]
mod tests;
mod worker;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::{
    ForkWorkspaceBranchRequest, ListSandboxesRequest, SnapshotWorkspaceRequest,
};
use tokio::task::JoinSet;

pub(crate) use proc_stats::{find_zombie_descendants, signed_delta_usize, snapshot_fd_targets};
pub(crate) use report::{SoakLatencies, SoakReport, print_soak_report};

use proc_stats::{
    FD_SETTLE_TIMEOUT, diff_fd_targets, sample_proc_resources, signed_delta_u64,
    wait_for_proc_settle,
};
use worker::run_single_soak_iteration;

use crate::assets::{ResolvedAssets, collect_host_env, is_host_contended, read_host_loadavg};
use crate::connect_uds;
use crate::gates::LatencyStats;

#[derive(Debug, Clone, Copy)]
pub(crate) struct SoakConfig {
    pub concurrency: usize,
    pub duration: Option<Duration>,
    pub iterations_per_worker: Option<usize>,
    pub max_rss_drift_kib: Option<i64>,
    pub max_pss_drift_kib: Option<i64>,
}

#[derive(Debug, Default)]
struct WorkerSamples {
    iterations: usize,
    fork_ms: Vec<f64>,
    exec_ms: Vec<f64>,
    rollback_ms: Vec<f64>,
    vmm_rollback_us: Vec<f64>,
    pty_attach_detach_ms: Vec<f64>,
    workspace_sync_ms: Vec<f64>,
    destroy_ms: Vec<f64>,
    iteration_ms: Vec<f64>,
}

impl WorkerSamples {
    fn merge_from(&mut self, mut other: Self) {
        self.iterations = self.iterations.saturating_add(other.iterations);
        self.fork_ms.append(&mut other.fork_ms);
        self.exec_ms.append(&mut other.exec_ms);
        self.rollback_ms.append(&mut other.rollback_ms);
        self.vmm_rollback_us.append(&mut other.vmm_rollback_us);
        self.pty_attach_detach_ms
            .append(&mut other.pty_attach_detach_ms);
        self.workspace_sync_ms.append(&mut other.workspace_sync_ms);
        self.destroy_ms.append(&mut other.destroy_ms);
        self.iteration_ms.append(&mut other.iteration_ms);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "soak runner accepts CLI benchmark matrix parameters"
)]
pub(crate) async fn run_soak_suite(
    vmm_bin: &Path,
    pumiced_bin: &Path,
    assets_dir: &Path,
    resolved: &ResolvedAssets,
    guest_rootfs_verified: String,
    host_loadavg_start: String,
    sock_path: &Path,
    work_root: &Path,
    pumiced_pid: u32,
    checkpoint_id: &str,
    config: SoakConfig,
) -> Result<SoakReport> {
    let bench_pid = std::process::id();
    let root_pids = [pumiced_pid, bench_pid];

    let host_ws = work_root.join("soak-host-ws");
    std::fs::create_dir_all(host_ws.join("nested"))
        .context("failed to create soak host workspace")?;
    std::fs::write(host_ws.join("app.txt"), "soak-seed\n")?;
    std::fs::write(host_ws.join("nested").join("info.txt"), "nested-seed\n")?;

    let mut ctrl = connect_uds(sock_path).await?;
    ctrl.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: host_ws.to_string_lossy().into_owned(),
        branch: "soak/base".into(),
        message: "soak baseline workspace".into(),
        author: "pumice-bench".into(),
        git_repo: false,
    })
    .await
    .context("failed to snapshot soak/base workspace")?;

    for w in 0..config.concurrency {
        let branch = format!("soak/worker-{w}");
        ctrl.fork_workspace_branch(ForkWorkspaceBranchRequest {
            source_branch: "soak/base".into(),
            new_branch: branch,
        })
        .await
        .with_context(|| format!("failed to fork workspace branch for worker {w}"))?;
    }

    let mut warmup_set = JoinSet::new();
    for w in 0..config.concurrency {
        let sock = sock_path.to_path_buf();
        let cp = checkpoint_id.to_string();
        let branch = format!("soak/worker-{w}");
        warmup_set.spawn(async move {
            let mut client = connect_uds(&sock).await?;
            run_single_soak_iteration(&mut client, &cp, &branch, w, 0, true).await?;
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = warmup_set.join_next().await {
        res??;
    }

    let warmup_remaining = ctrl
        .list_sandboxes(ListSandboxesRequest::default())
        .await?
        .into_inner()
        .sandboxes;
    if !warmup_remaining.is_empty() {
        bail!("warmup left {} active sandboxes", warmup_remaining.len());
    }

    let _ = wait_for_proc_settle(pumiced_pid, FD_SETTLE_TIMEOUT).await?;
    let baseline_fd_targets = snapshot_fd_targets(pumiced_pid)?;
    let baseline_pumiced = sample_proc_resources(pumiced_pid, &root_pids)?;
    let baseline_bench_fd_targets = snapshot_fd_targets(bench_pid)?;
    let baseline_bench_fds = baseline_bench_fd_targets.len();

    let stop_monitor = Arc::new(AtomicBool::new(false));
    let monitor_stop = Arc::clone(&stop_monitor);
    let monitor_task = tokio::spawn(async move {
        let mut peak_fds = baseline_pumiced.open_fds;
        let mut peak_rss = baseline_pumiced.rss_kib;
        let mut peak_pss = baseline_pumiced.pss_kib;
        let mut peak_zombies = baseline_pumiced.zombie_processes;

        while !monitor_stop.load(Ordering::Relaxed) {
            if let Ok(snap) = sample_proc_resources(pumiced_pid, &[pumiced_pid, bench_pid]) {
                peak_fds = peak_fds.max(snap.open_fds);
                peak_rss = peak_rss.max(snap.rss_kib);
                peak_pss = peak_pss.max(snap.pss_kib);
                peak_zombies = peak_zombies.max(snap.zombie_processes);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        (peak_fds, peak_rss, peak_pss, peak_zombies)
    });

    let soak_start = Instant::now();
    let deadline = config.duration.map(|d| soak_start + d);
    let abort_workers = Arc::new(AtomicBool::new(false));
    let mut workers = JoinSet::new();
    for w in 0..config.concurrency {
        let sock = sock_path.to_path_buf();
        let cp = checkpoint_id.to_string();
        let branch = format!("soak/worker-{w}");
        let max_iters = config.iterations_per_worker;
        let abort_flag = Arc::clone(&abort_workers);
        workers.spawn(async move {
            let mut client = match connect_uds(&sock).await {
                Ok(c) => c,
                Err(err) => {
                    abort_flag.store(true, Ordering::Relaxed);
                    return Err(err);
                }
            };
            let mut stats = WorkerSamples::default();
            let mut iter = 1usize;
            loop {
                if abort_flag.load(Ordering::Relaxed) {
                    break;
                }
                if let Some(limit) = max_iters
                    && stats.iterations >= limit
                {
                    break;
                }
                if let Some(dl) = deadline
                    && Instant::now() >= dl
                {
                    break;
                }
                let sample = match run_single_soak_iteration(
                    &mut client,
                    &cp,
                    &branch,
                    w,
                    iter,
                    false,
                )
                .await
                {
                    Ok(s) => s,
                    Err(err) => {
                        abort_flag.store(true, Ordering::Relaxed);
                        return Err(err);
                    }
                };
                stats.iterations += 1;
                stats.fork_ms.push(sample.fork_ms);
                stats.exec_ms.push(sample.exec_ms);
                stats.rollback_ms.push(sample.rollback_ms);
                stats.vmm_rollback_us.push(sample.vmm_rollback_us);
                stats.pty_attach_detach_ms.push(sample.pty_attach_detach_ms);
                stats.workspace_sync_ms.push(sample.workspace_sync_ms);
                stats.destroy_ms.push(sample.destroy_ms);
                stats.iteration_ms.push(sample.iteration_ms);
                iter += 1;
            }
            Ok::<WorkerSamples, anyhow::Error>(stats)
        });
    }

    let mut merged = WorkerSamples::default();
    let mut worker_err: Option<anyhow::Error> = None;
    while let Some(res) = workers.join_next().await {
        match res {
            Ok(Ok(samples)) => merged.merge_from(samples),
            Ok(Err(err)) => {
                abort_workers.store(true, Ordering::Relaxed);
                if worker_err.is_none() {
                    worker_err = Some(err);
                }
            }
            Err(join_err) => {
                abort_workers.store(true, Ordering::Relaxed);
                if worker_err.is_none() {
                    worker_err = Some(anyhow::anyhow!("soak worker panicked: {join_err}"));
                }
            }
        }
    }

    stop_monitor.store(true, Ordering::Relaxed);
    let (mut peak_pumiced_fds, mut peak_rss_kib, mut peak_pss_kib, mut peak_zombies) =
        monitor_task.await.unwrap_or((
            baseline_pumiced.open_fds,
            baseline_pumiced.rss_kib,
            baseline_pumiced.pss_kib,
            0,
        ));

    if let Some(err) = worker_err {
        return Err(err);
    }

    let elapsed_secs = soak_start.elapsed().as_secs_f64().max(1e-6);

    let remaining_sandboxes = ctrl
        .list_sandboxes(ListSandboxesRequest::default())
        .await?
        .into_inner()
        .sandboxes;
    let leaked_sandboxes = remaining_sandboxes.len();

    let _ = wait_for_proc_settle(pumiced_pid, FD_SETTLE_TIMEOUT).await?;
    let final_fd_targets = snapshot_fd_targets(pumiced_pid)?;
    let final_pumiced = sample_proc_resources(pumiced_pid, &root_pids)?;
    let final_bench_fd_targets = snapshot_fd_targets(bench_pid)?;
    let final_bench_fds = final_bench_fd_targets.len();

    peak_pumiced_fds = peak_pumiced_fds.max(final_pumiced.open_fds);
    peak_rss_kib = peak_rss_kib.max(final_pumiced.rss_kib);
    peak_pss_kib = peak_pss_kib.max(final_pumiced.pss_kib);
    peak_zombies = peak_zombies.max(final_pumiced.zombie_processes);

    let pumiced_fd_delta = signed_delta_usize(final_pumiced.open_fds, baseline_pumiced.open_fds);
    let bench_fd_delta = signed_delta_usize(final_bench_fds, baseline_bench_fds);
    let rss_drift_kib = signed_delta_u64(final_pumiced.rss_kib, baseline_pumiced.rss_kib);
    let pss_drift_kib = signed_delta_u64(final_pumiced.pss_kib, baseline_pumiced.pss_kib);

    let leaked_fd_details = if pumiced_fd_delta > 0 {
        diff_fd_targets(&baseline_fd_targets, &final_fd_targets)
    } else {
        Vec::new()
    };
    let bench_leaked_fd_details = if bench_fd_delta > 0 {
        diff_fd_targets(&baseline_bench_fd_targets, &final_bench_fd_targets)
    } else {
        Vec::new()
    };

    let fd_leak_free = pumiced_fd_delta <= 0 && bench_fd_delta <= 0;
    let zombie_free = final_pumiced.zombie_processes == 0;
    let sandbox_cleanup_verified =
        leaked_sandboxes == 0 && final_pumiced.child_processes <= baseline_pumiced.child_processes;
    let rss_drift_ok = config
        .max_rss_drift_kib
        .is_none_or(|max| rss_drift_kib <= max);
    let pss_drift_ok = config
        .max_pss_drift_kib
        .is_none_or(|max| pss_drift_kib <= max);

    let latencies = SoakLatencies {
        fork_ms: LatencyStats::from_samples(merged.fork_ms)?,
        exec_ms: LatencyStats::from_samples(merged.exec_ms)?,
        rollback_ms: LatencyStats::from_samples(merged.rollback_ms)?,
        vmm_rollback_us: LatencyStats::from_samples(merged.vmm_rollback_us)?,
        pty_attach_detach_ms: LatencyStats::from_samples(merged.pty_attach_detach_ms)?,
        workspace_sync_ms: LatencyStats::from_samples(merged.workspace_sync_ms)?,
        destroy_ms: LatencyStats::from_samples(merged.destroy_ms)?,
        iteration_ms: LatencyStats::from_samples(merged.iteration_ms)?,
    };

    let iterations_total = merged.iterations;
    let iterations_per_sec = iterations_total as f64 / elapsed_secs;
    let passed = iterations_total > 0
        && fd_leak_free
        && zombie_free
        && sandbox_cleanup_verified
        && rss_drift_ok
        && pss_drift_ok;

    let host_env = collect_host_env();
    let host_loadavg_end = read_host_loadavg();
    let host_contended = is_host_contended(
        &host_loadavg_start,
        &host_loadavg_end,
        host_env.logical_cpus,
    );

    Ok(SoakReport {
        vmm_bin: vmm_bin.display().to_string(),
        pumiced_bin: pumiced_bin.display().to_string(),
        assets_dir: assets_dir.display().to_string(),
        rootfs_fs: resolved.rootfs_fs.to_string(),
        rootfs_path: resolved.rootfs_path.display().to_string(),
        rootfs_size_bytes: resolved.rootfs_size_bytes,
        guest_rootfs_verified,
        host_env,
        host_loadavg_start,
        host_loadavg_end,
        host_contended,
        concurrency: config.concurrency,
        iterations_total,
        elapsed_secs,
        iterations_per_sec,
        baseline_pumiced,
        final_pumiced,
        peak_pumiced_fds,
        peak_rss_kib,
        peak_pss_kib,
        peak_zombies,
        baseline_bench_fds,
        final_bench_fds,
        pumiced_fd_delta,
        bench_fd_delta,
        rss_drift_kib,
        pss_drift_kib,
        leaked_sandboxes,
        leaked_fd_details,
        bench_leaked_fd_details,
        fd_leak_free,
        zombie_free,
        sandbox_cleanup_verified,
        rss_drift_ok,
        pss_drift_ok,
        latencies,
        passed,
    })
}

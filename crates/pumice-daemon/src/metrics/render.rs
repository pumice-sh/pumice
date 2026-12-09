use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::sync::atomic::Ordering;

use super::{DaemonMetrics, HistogramSnapshot};
use crate::sandbox::SandboxManager;
use crate::sandbox_state::SandboxPhase;

pub(super) async fn render_prometheus(
    metrics: &DaemonMetrics,
    manager: Option<&SandboxManager>,
) -> String {
    let live = match manager {
        Some(mgr) => {
            mgr.proxies().sync_metrics(metrics);
            LiveDaemonSnapshot::collect(mgr).await
        }
        None => LiveDaemonSnapshot::from_fallback(metrics),
    };
    format_prometheus(metrics, &live)
}

pub(super) fn render_prometheus_sync(metrics: &DaemonMetrics) -> String {
    let live = LiveDaemonSnapshot::from_fallback(metrics);
    format_prometheus(metrics, &live)
}

fn format_prometheus(metrics: &DaemonMetrics, live: &LiveDaemonSnapshot) -> String {
    let mut out = String::with_capacity(4096);

    write_metric_header(
        &mut out,
        "pumice_sandboxes_active",
        "gauge",
        "Current number of non-terminal sandboxes managed by pumiced.",
    );
    let _ = writeln!(out, "pumice_sandboxes_active {}", live.sandboxes_active);

    write_metric_header(
        &mut out,
        "pumice_sandboxes_by_state",
        "gauge",
        "Current number of sandboxes partitioned by lifecycle state.",
    );
    for (state, count) in &live.sandboxes_by_state {
        let _ = writeln!(
            out,
            "pumice_sandboxes_by_state{{state=\"{state}\"}} {count}"
        );
    }

    write_metric_header(
        &mut out,
        "pumice_checkpoints_total",
        "gauge",
        "Current number of checkpoints stored in the daemon checkpoint store.",
    );
    let _ = writeln!(out, "pumice_checkpoints_total {}", live.checkpoints_total);

    write_metric_header(
        &mut out,
        "pumice_pty_sessions_active",
        "gauge",
        "Current number of tracked interactive PTY sessions across live sandboxes.",
    );
    let _ = writeln!(
        out,
        "pumice_pty_sessions_active {}",
        live.pty_sessions_active
    );

    write_metric_header(
        &mut out,
        "pumice_spare_pool_warm",
        "gauge",
        "Current number of pre-spawned idle VMM processes in the spare pool.",
    );
    let _ = writeln!(out, "pumice_spare_pool_warm {}", live.spare_pool_warm);

    write_metric_header(
        &mut out,
        "pumice_spare_pool_target",
        "gauge",
        "Configured target size for the spare VMM pool.",
    );
    let _ = writeln!(out, "pumice_spare_pool_target {}", live.spare_pool_target);

    write_metric_header(
        &mut out,
        "pumice_spare_pool_hits_total",
        "counter",
        "Total number of spare VMM pool acquisitions satisfied by a pre-warmed idle VMM.",
    );
    let _ = writeln!(
        out,
        "pumice_spare_pool_hits_total {}",
        metrics.inner.spare_pool_hits.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_spare_pool_misses_total",
        "counter",
        "Total number of spare VMM pool acquisitions that fell back to a cold VMM spawn.",
    );
    let _ = writeln!(
        out,
        "pumice_spare_pool_misses_total {}",
        metrics.inner.spare_pool_misses.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_standby_pool_hits_total",
        "counter",
        "Total number of forks satisfied by a checkpoint-preloaded standby VMM.",
    );
    let _ = writeln!(
        out,
        "pumice_standby_pool_hits_total {}",
        metrics.inner.standby_pool_hits.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_standby_pool_misses_total",
        "counter",
        "Total number of forks that missed the checkpoint standby VMM cache.",
    );
    let _ = writeln!(
        out,
        "pumice_standby_pool_misses_total {}",
        metrics.inner.standby_pool_misses.load(Ordering::Relaxed)
    );

    let fork_hist = metrics.inner.fork_latency.snapshot();
    write_histogram(
        &mut out,
        "pumice_fork_duration_seconds",
        "Sandbox fork latency distribution in seconds.",
        &fork_hist,
    );

    let rollback_hist = metrics.inner.rollback_latency.snapshot();
    write_histogram(
        &mut out,
        "pumice_rollback_duration_seconds",
        "Sandbox in-place rollback latency distribution in seconds.",
        &rollback_hist,
    );

    let policy_blocks = metrics.inner.proxy_blocks_policy.load(Ordering::Relaxed);
    let ssrf_blocks = metrics.inner.proxy_blocks_ssrf.load(Ordering::Relaxed);
    let secret_blocks = metrics
        .inner
        .proxy_blocks_secret_leak
        .load(Ordering::Relaxed);
    let other_blocks = metrics.inner.proxy_blocks_other.load(Ordering::Relaxed);
    let total_blocks = policy_blocks
        .saturating_add(ssrf_blocks)
        .saturating_add(secret_blocks)
        .saturating_add(other_blocks);

    write_metric_header(
        &mut out,
        "pumice_proxy_listeners_active",
        "gauge",
        "Current number of active per-sandbox egress proxy listeners.",
    );
    let _ = writeln!(
        out,
        "pumice_proxy_listeners_active {}",
        live.proxy_listeners_active
    );

    write_metric_header(
        &mut out,
        "pumice_proxy_blocks_total",
        "counter",
        "Total number of sandbox egress requests blocked by pumice-proxy.",
    );
    let _ = writeln!(out, "pumice_proxy_blocks_total {total_blocks}");

    write_metric_header(
        &mut out,
        "pumice_proxy_blocks_by_reason_total",
        "counter",
        "Total number of proxy-blocked requests partitioned by denial reason.",
    );
    let _ = writeln!(
        out,
        "pumice_proxy_blocks_by_reason_total{{reason=\"policy\"}} {policy_blocks}"
    );
    let _ = writeln!(
        out,
        "pumice_proxy_blocks_by_reason_total{{reason=\"ssrf\"}} {ssrf_blocks}"
    );
    let _ = writeln!(
        out,
        "pumice_proxy_blocks_by_reason_total{{reason=\"secret_leak\"}} {secret_blocks}"
    );
    let _ = writeln!(
        out,
        "pumice_proxy_blocks_by_reason_total{{reason=\"other\"}} {other_blocks}"
    );

    write_metric_header(
        &mut out,
        "pumice_proxy_scrubs_total",
        "counter",
        "Total number of upstream proxy responses scrubbed for secret placeholders.",
    );
    let _ = writeln!(
        out,
        "pumice_proxy_scrubs_total {}",
        metrics.inner.proxy_scrubs.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_disk_leases_active",
        "gauge",
        "Current number of active persistent disk attachment leases.",
    );
    let _ = writeln!(out, "pumice_disk_leases_active {}", live.disk_leases_active);

    write_metric_header(
        &mut out,
        "pumice_disk_leases_by_mode",
        "gauge",
        "Current active persistent disk leases partitioned by attachment mode.",
    );
    let _ = writeln!(
        out,
        "pumice_disk_leases_by_mode{{mode=\"read_write\"}} {}",
        live.disk_leases_rw
    );
    let _ = writeln!(
        out,
        "pumice_disk_leases_by_mode{{mode=\"read_only\"}} {}",
        live.disk_leases_ro
    );

    write_metric_header(
        &mut out,
        "pumice_disk_leases_acquired_total",
        "counter",
        "Total number of persistent disk attachment leases acquired.",
    );
    let _ = writeln!(
        out,
        "pumice_disk_leases_acquired_total {}",
        metrics.inner.disk_leases_acquired.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_disk_leases_released_total",
        "counter",
        "Total number of persistent disk attachment leases released.",
    );
    let _ = writeln!(
        out,
        "pumice_disk_leases_released_total {}",
        metrics.inner.disk_leases_released.load(Ordering::Relaxed)
    );

    write_metric_header(
        &mut out,
        "pumice_daemon_uptime_seconds",
        "gauge",
        "Daemon uptime in seconds since metrics registry initialization.",
    );
    let _ = writeln!(
        out,
        "pumice_daemon_uptime_seconds {:.6}",
        metrics.inner.started_at.elapsed().as_secs_f64()
    );

    if let Some(open_fds) = read_self_open_fds() {
        write_metric_header(
            &mut out,
            "pumice_daemon_open_fds",
            "gauge",
            "Current number of open file descriptors in the pumiced process.",
        );
        let _ = writeln!(out, "pumice_daemon_open_fds {open_fds}");
    }

    if let Some(rss_bytes) = read_self_rss_bytes() {
        write_metric_header(
            &mut out,
            "pumice_daemon_resident_memory_bytes",
            "gauge",
            "Current resident set size (RSS) of the pumiced process in bytes.",
        );
        let _ = writeln!(out, "pumice_daemon_resident_memory_bytes {rss_bytes}");
    }

    out
}

#[derive(Debug)]
struct LiveDaemonSnapshot {
    sandboxes_active: u64,
    sandboxes_by_state: [(&'static str, u64); 8],
    checkpoints_total: u64,
    pty_sessions_active: u64,
    spare_pool_warm: u64,
    spare_pool_target: u64,
    proxy_listeners_active: u64,
    disk_leases_active: u64,
    disk_leases_rw: u64,
    disk_leases_ro: u64,
}

impl LiveDaemonSnapshot {
    fn from_fallback(metrics: &DaemonMetrics) -> Self {
        let active = metrics
            .inner
            .active_sandboxes_fallback
            .load(Ordering::Relaxed);
        let disk_active = metrics
            .inner
            .disk_leases_active_fallback
            .load(Ordering::Relaxed);
        Self {
            sandboxes_active: active,
            sandboxes_by_state: [
                ("starting", 0),
                ("ready", active),
                ("running", 0),
                ("checkpointing", 0),
                ("rolling_back", 0),
                ("stopping", 0),
                ("stopped", 0),
                ("failed", 0),
            ],
            checkpoints_total: 0,
            pty_sessions_active: 0,
            spare_pool_warm: 0,
            spare_pool_target: 0,
            proxy_listeners_active: 0,
            disk_leases_active: disk_active,
            disk_leases_rw: 0,
            disk_leases_ro: 0,
        }
    }

    async fn collect(manager: &SandboxManager) -> Self {
        let mut starting = 0u64;
        let mut ready = 0u64;
        let mut running = 0u64;
        let mut checkpointing = 0u64;
        let mut rolling_back = 0u64;
        let mut stopping = 0u64;
        let mut stopped = 0u64;
        let mut failed = 0u64;
        let mut pty_sessions_active = 0u64;
        let mut disk_leases_active = 0u64;
        let mut disk_leases_rw = 0u64;
        let mut disk_leases_ro = 0u64;

        if let Ok(guard) = manager.sandboxes.read() {
            for sb in guard.values() {
                match sb.phase {
                    SandboxPhase::Starting => starting += 1,
                    SandboxPhase::Ready => ready += 1,
                    SandboxPhase::Running => running += 1,
                    SandboxPhase::Checkpointing => checkpointing += 1,
                    SandboxPhase::RollingBack => rolling_back += 1,
                    SandboxPhase::Stopping => stopping += 1,
                    SandboxPhase::Stopped => stopped += 1,
                    SandboxPhase::Failed => failed += 1,
                }
                pty_sessions_active = pty_sessions_active
                    .saturating_add(u64::try_from(sb.pty_sessions.len()).unwrap_or(u64::MAX));
                if sb.disk_lease.is_some() {
                    disk_leases_active += 1;
                    if sb.disk_info.as_ref().is_some_and(|d| d.read_only) {
                        disk_leases_ro += 1;
                    } else {
                        disk_leases_rw += 1;
                    }
                }
            }
        }

        let sandboxes_active = starting
            .saturating_add(ready)
            .saturating_add(running)
            .saturating_add(checkpointing)
            .saturating_add(rolling_back);
        let checkpoints_total =
            u64::try_from(manager.checkpoints().list(&HashMap::new()).len()).unwrap_or(u64::MAX);
        let spare_pool_warm =
            u64::try_from(manager.spare_pool().warm_count().await).unwrap_or(u64::MAX);
        let spare_pool_target =
            u64::try_from(manager.spare_pool().target_size()).unwrap_or(u64::MAX);
        let proxy_listeners_active =
            u64::try_from(manager.proxies().active_count()).unwrap_or(u64::MAX);

        Self {
            sandboxes_active,
            sandboxes_by_state: [
                ("starting", starting),
                ("ready", ready),
                ("running", running),
                ("checkpointing", checkpointing),
                ("rolling_back", rolling_back),
                ("stopping", stopping),
                ("stopped", stopped),
                ("failed", failed),
            ],
            checkpoints_total,
            pty_sessions_active,
            spare_pool_warm,
            spare_pool_target,
            proxy_listeners_active,
            disk_leases_active,
            disk_leases_rw,
            disk_leases_ro,
        }
    }
}

fn write_metric_header(out: &mut String, name: &str, metric_type: &str, help: &str) {
    let escaped_help = help.replace('\\', "\\\\").replace('\n', "\\n");
    let _ = writeln!(out, "# HELP {name} {escaped_help}");
    let _ = writeln!(out, "# TYPE {name} {metric_type}");
}

fn write_histogram(out: &mut String, name: &str, help: &str, snap: &HistogramSnapshot) {
    write_metric_header(out, name, "histogram", help);
    for (le, count) in &snap.buckets {
        let _ = writeln!(out, "{name}_bucket{{le=\"{le}\"}} {count}");
    }
    let _ = writeln!(out, "{name}_bucket{{le=\"+Inf\"}} {}", snap.count);
    let _ = writeln!(out, "{name}_sum {:.9}", snap.sum_secs);
    let _ = writeln!(out, "{name}_count {}", snap.count);
}

fn read_self_open_fds() -> Option<u64> {
    let entries = fs::read_dir("/proc/self/fd").ok()?;
    let count = entries.filter_map(Result::ok).count();
    u64::try_from(count).ok()
}

fn read_self_rss_bytes() -> Option<u64> {
    let raw = fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = raw.split_whitespace().nth(1)?.parse().ok()?;
    #[cfg(unix)]
    let page_size = {
        // SAFETY: standard POSIX sysconf query for OS page size.
        let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        u64::try_from(sz).ok().filter(|&v| v > 0).unwrap_or(4096)
    };
    #[cfg(not(unix))]
    let page_size = 4096u64;
    resident_pages.checked_mul(page_size)
}

//! Read-only Prometheus text exposition metrics and localhost HTTP endpoint for `pumiced`.
//!
//! Opt-in via `--metrics-addr <LOOPBACK_ADDR>` (`PUMICE_METRICS_ADDR`). When disabled (the
//! default), no TCP socket is bound and daemon startup/tests remain completely unchanged.

mod render;
mod server;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use pumice_proxy::MetricsSnapshot;

pub use server::{MetricsServer, validate_metrics_addr};

use crate::sandbox::SandboxManager;

/// Prometheus text exposition format `Content-Type` header value (`0.0.4`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Latency histogram bucket upper bounds in seconds (50 us to 10 s).
pub const LATENCY_BUCKETS_SECS: &[f64] = &[
    0.000_05, 0.000_1, 0.000_25, 0.000_5, 0.001, 0.002_5, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5,
    1.0, 2.5, 5.0, 10.0,
];

static GLOBAL_METRICS: OnceLock<DaemonMetrics> = OnceLock::new();

/// Classification of proxy egress blocks for Prometheus counter breakdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyBlockReason {
    Policy,
    Ssrf,
    SecretLeak,
    Other,
}

#[derive(Debug)]
struct LatencyHistogram {
    buckets: Vec<(f64, AtomicU64)>,
    overflow: AtomicU64,
    sum_nanos: AtomicU64,
}

impl LatencyHistogram {
    fn new(bounds: &[f64]) -> Self {
        let buckets = bounds
            .iter()
            .copied()
            .map(|le| (le, AtomicU64::new(0)))
            .collect();
        Self {
            buckets,
            overflow: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    fn observe(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        let idx = self.buckets.partition_point(|(le, _)| *le < secs);
        if let Some((_, bucket)) = self.buckets.get(idx) {
            bucket.fetch_add(1, Ordering::Relaxed);
        } else {
            self.overflow.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn observe_micros(&self, micros: u64) {
        self.observe(Duration::from_micros(micros));
    }

    fn snapshot(&self) -> HistogramSnapshot {
        let mut cumulative = 0u64;
        let mut buckets = Vec::with_capacity(self.buckets.len());
        for (le, cnt) in &self.buckets {
            cumulative = cumulative.saturating_add(cnt.load(Ordering::Relaxed));
            buckets.push((*le, cumulative));
        }
        let count = cumulative.saturating_add(self.overflow.load(Ordering::Relaxed));
        let sum_nanos = self.sum_nanos.load(Ordering::Relaxed);
        HistogramSnapshot {
            buckets,
            count,
            sum_secs: (sum_nanos as f64) / 1_000_000_000.0,
        }
    }
}

#[derive(Debug, Clone)]
struct HistogramSnapshot {
    buckets: Vec<(f64, u64)>,
    count: u64,
    sum_secs: f64,
}

#[derive(Debug)]
struct DaemonMetricsInner {
    started_at: Instant,
    spare_pool_hits: AtomicU64,
    spare_pool_misses: AtomicU64,
    standby_pool_hits: AtomicU64,
    standby_pool_misses: AtomicU64,
    fork_latency: LatencyHistogram,
    rollback_latency: LatencyHistogram,
    proxy_blocks_policy: AtomicU64,
    proxy_blocks_ssrf: AtomicU64,
    proxy_blocks_secret_leak: AtomicU64,
    proxy_blocks_other: AtomicU64,
    proxy_scrubs: AtomicU64,
    disk_leases_acquired: AtomicU64,
    disk_leases_released: AtomicU64,
    disk_leases_active_fallback: AtomicU64,
    active_sandboxes_fallback: AtomicU64,
}

impl DaemonMetricsInner {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            spare_pool_hits: AtomicU64::new(0),
            spare_pool_misses: AtomicU64::new(0),
            standby_pool_hits: AtomicU64::new(0),
            standby_pool_misses: AtomicU64::new(0),
            fork_latency: LatencyHistogram::new(LATENCY_BUCKETS_SECS),
            rollback_latency: LatencyHistogram::new(LATENCY_BUCKETS_SECS),
            proxy_blocks_policy: AtomicU64::new(0),
            proxy_blocks_ssrf: AtomicU64::new(0),
            proxy_blocks_secret_leak: AtomicU64::new(0),
            proxy_blocks_other: AtomicU64::new(0),
            proxy_scrubs: AtomicU64::new(0),
            disk_leases_acquired: AtomicU64::new(0),
            disk_leases_released: AtomicU64::new(0),
            disk_leases_active_fallback: AtomicU64::new(0),
            active_sandboxes_fallback: AtomicU64::new(0),
        }
    }
}

/// Lock-free Prometheus metrics registry for `pumiced`.
///
/// Cloning is cheap (shares the underlying atomic counters via [`Arc`]). Daemon subsystems can
/// either hold a clone or call [`DaemonMetrics::global()`] to record observations.
#[derive(Debug, Clone)]
pub struct DaemonMetrics {
    inner: Arc<DaemonMetricsInner>,
}

impl Default for DaemonMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl DaemonMetrics {
    /// Create an isolated metrics registry (useful in unit/integration tests).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(DaemonMetricsInner::new()),
        }
    }

    /// Return the process-wide shared [`DaemonMetrics`] registry.
    #[must_use]
    pub fn global() -> &'static Self {
        GLOBAL_METRICS.get_or_init(Self::new)
    }

    /// Record an idle spare-VMM pool hit.
    pub fn record_spare_pool_hit(&self) {
        self.inner.spare_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an idle spare-VMM pool miss (cold spawn fallback).
    pub fn record_spare_pool_miss(&self) {
        self.inner.spare_pool_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkpoint-preloaded standby-VMM pool hit.
    pub fn record_standby_pool_hit(&self) {
        self.inner.standby_pool_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a checkpoint-preloaded standby-VMM pool miss.
    pub fn record_standby_pool_miss(&self) {
        self.inner
            .standby_pool_misses
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Observe a sandbox fork duration.
    pub fn observe_fork_duration(&self, duration: Duration) {
        self.inner.fork_latency.observe(duration);
    }

    /// Observe a sandbox fork duration in microseconds.
    pub fn observe_fork_micros(&self, micros: u64) {
        self.inner.fork_latency.observe_micros(micros);
    }

    /// Observe an in-place rollback duration.
    pub fn observe_rollback_duration(&self, duration: Duration) {
        self.inner.rollback_latency.observe(duration);
    }

    /// Observe an in-place rollback duration in microseconds.
    pub fn observe_rollback_micros(&self, micros: u64) {
        self.inner.rollback_latency.observe_micros(micros);
    }

    /// Record a single proxy-blocked request without a specific reason breakdown.
    pub fn record_proxy_block(&self) {
        self.record_proxy_block_reason(ProxyBlockReason::Other);
    }

    /// Record a single proxy-blocked request classified by [`ProxyBlockReason`].
    pub fn record_proxy_block_reason(&self, reason: ProxyBlockReason) {
        self.add_proxy_blocks_reason(reason, 1);
    }

    /// Add `count` proxy-blocked requests classified by [`ProxyBlockReason`].
    pub fn add_proxy_blocks_reason(&self, reason: ProxyBlockReason, count: u64) {
        let target = match reason {
            ProxyBlockReason::Policy => &self.inner.proxy_blocks_policy,
            ProxyBlockReason::Ssrf => &self.inner.proxy_blocks_ssrf,
            ProxyBlockReason::SecretLeak => &self.inner.proxy_blocks_secret_leak,
            ProxyBlockReason::Other => &self.inner.proxy_blocks_other,
        };
        target.fetch_add(count, Ordering::Relaxed);
    }

    /// Record a single upstream response secret scrub event.
    pub fn record_proxy_scrub(&self) {
        self.add_proxy_scrubs(1);
    }

    /// Add `count` upstream response secret scrub events.
    pub fn add_proxy_scrubs(&self, count: u64) {
        self.inner.proxy_scrubs.fetch_add(count, Ordering::Relaxed);
    }

    /// Record the delta between two [`pumice_proxy::MetricsSnapshot`] samples without double
    /// counting.
    pub fn observe_proxy_snapshot_delta(&self, prev: &MetricsSnapshot, curr: &MetricsSnapshot) {
        let policy = curr.denied_policy.saturating_sub(prev.denied_policy);
        let ssrf = curr.denied_ssrf.saturating_sub(prev.denied_ssrf);
        let secret_leak = curr
            .denied_secret_leak
            .saturating_sub(prev.denied_secret_leak);
        let scrubbed = curr
            .responses_scrubbed
            .saturating_sub(prev.responses_scrubbed);

        if policy > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::Policy, policy);
        }
        if ssrf > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::Ssrf, ssrf);
        }
        if secret_leak > 0 {
            self.add_proxy_blocks_reason(ProxyBlockReason::SecretLeak, secret_leak);
        }
        if scrubbed > 0 {
            self.add_proxy_scrubs(scrubbed);
        }
    }

    /// Record a persistent disk attachment lease acquisition.
    pub fn record_disk_lease_acquire(&self) {
        self.inner
            .disk_leases_acquired
            .fetch_add(1, Ordering::Relaxed);
        self.inner
            .disk_leases_active_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a persistent disk attachment lease release (saturating at zero).
    pub fn record_disk_lease_release(&self) {
        self.inner
            .disk_leases_released
            .fetch_add(1, Ordering::Relaxed);
        let mut cur = self
            .inner
            .disk_leases_active_fallback
            .load(Ordering::Relaxed);
        while cur > 0 {
            match self
                .inner
                .disk_leases_active_fallback
                .compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    /// Update the fallback active sandbox gauge when rendering without a live [`SandboxManager`].
    pub fn set_active_sandboxes(&self, count: u64) {
        self.inner
            .active_sandboxes_fallback
            .store(count, Ordering::Relaxed);
    }

    /// Render Prometheus text exposition (`0.0.4`), sampling live gauges from `manager` when
    /// provided.
    pub async fn render_prometheus(&self, manager: Option<&SandboxManager>) -> String {
        render::render_prometheus(self, manager).await
    }

    /// Render Prometheus text exposition (`0.0.4`) synchronously using recorded counters/gauges.
    #[must_use]
    pub fn render_prometheus_sync(&self) -> String {
        render::render_prometheus_sync(self)
    }
}

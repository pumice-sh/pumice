//! Prometheus 0.0.4 metrics rendering and structured audit logging for `pumice-hub`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use tracing::info;

use crate::api::HubState;
use crate::state::HostState;

/// Lock-free atomic counters exported via `/metrics` and `/v1/fleet/metrics`.
#[derive(Debug, Default)]
pub struct HubMetrics {
    pub leases_created_ok: AtomicU64,
    pub leases_created_no_host: AtomicU64,
    pub leases_created_error: AtomicU64,
    pub leases_released: AtomicU64,
    pub leases_reaped: AtomicU64,
    pub tunnels_connected: AtomicU64,
    pub tunnels_rejected: AtomicU64,
    pub tunnels_disconnected: AtomicU64,
    pub cache_hydrations_hydrated: AtomicU64,
    pub cache_hydrations_local_hit: AtomicU64,
    pub cache_hydrations_not_found: AtomicU64,
    pub cache_hydrations_error: AtomicU64,
    pub oidc_verified_ok: AtomicU64,
    pub oidc_verified_denied: AtomicU64,
}

impl HubMetrics {
    /// Increment a counter with relaxed ordering.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Emit a structured audit event for control-plane security/lifecycle actions (never logs tokens).
pub fn emit_audit_event(event: &str, actor: &str, resource: &str, outcome: &str, detail: &str) {
    info!(
        target: "pumice_hub::audit",
        event,
        actor,
        resource,
        outcome,
        detail,
        "fleet audit"
    );
}

/// Render current fleet gauges and counters in Prometheus text exposition format (`0.0.4`).
///
/// # Errors
/// Returns an error if querying the backing [`crate::store::FleetStore`] fails.
pub async fn render_prometheus_metrics(state: &HubState) -> Result<String> {
    let (hosts, leases) = state
        .store_call(|s| Ok((s.list_hosts(None)?, s.list_leases(None)?)))
        .await
        .context("querying store for Prometheus metrics")?;

    let mut state_enrolling = 0_u64;
    let mut state_ready = 0_u64;
    let mut state_offline = 0_u64;
    let mut state_draining = 0_u64;
    let mut state_draining_offline = 0_u64;
    let mut tunneled_connected = 0_u64;
    let mut artifact_store_hosts = 0_u64;
    let mut sandboxes_active = 0_u64;
    let mut mem_available_mib = 0_u64;

    for h in &hosts {
        match h.state {
            HostState::Enrolling => state_enrolling += 1,
            HostState::Ready => state_ready += 1,
            HostState::Offline => state_offline += 1,
            HostState::Draining => state_draining += 1,
            HostState::DrainingOffline => state_draining_offline += 1,
        }
        if state.tunnels().is_connected(&h.host_id) {
            tunneled_connected += 1;
        }
        if state.host_has_artifact_store(&h.host_id) {
            artifact_store_hosts += 1;
        }
        sandboxes_active = sandboxes_active.saturating_add(h.active_sandboxes);
        mem_available_mib = mem_available_mib.saturating_add(h.mem_available_mib);
    }

    let leases_active =
        u64::try_from(leases.iter().filter(|l| l.state.is_active()).count()).unwrap_or(u64::MAX);

    let m = state.metrics();
    let mut out = String::with_capacity(2048);

    write_counter(
        &mut out,
        "pumice_hub_leases_created_total",
        "Total fleet lease creation outcomes by result.",
        &[
            ("ok", m.leases_created_ok.load(Ordering::Relaxed)),
            ("no_host", m.leases_created_no_host.load(Ordering::Relaxed)),
            ("error", m.leases_created_error.load(Ordering::Relaxed)),
        ],
    );
    write_single_metric(
        &mut out,
        "pumice_hub_leases_released_total",
        "counter",
        "Total fleet leases explicitly released.",
        m.leases_released.load(Ordering::Relaxed),
    );
    write_single_metric(
        &mut out,
        "pumice_hub_leases_reaped_total",
        "counter",
        "Total expired fleet leases reaped by background loop.",
        m.leases_reaped.load(Ordering::Relaxed),
    );
    write_counter(
        &mut out,
        "pumice_hub_tunnels_events_total",
        "Total WebSocket reverse-tunnel connection lifecycle events.",
        &[
            ("connected", m.tunnels_connected.load(Ordering::Relaxed)),
            ("rejected", m.tunnels_rejected.load(Ordering::Relaxed)),
            (
                "disconnected",
                m.tunnels_disconnected.load(Ordering::Relaxed),
            ),
        ],
    );
    write_counter(
        &mut out,
        "pumice_hub_cache_hydrations_total",
        "Total cold-node S3/R2 cache hydration outcomes during lease placement.",
        &[
            (
                "hydrated",
                m.cache_hydrations_hydrated.load(Ordering::Relaxed),
            ),
            (
                "local_hit",
                m.cache_hydrations_local_hit.load(Ordering::Relaxed),
            ),
            (
                "not_found",
                m.cache_hydrations_not_found.load(Ordering::Relaxed),
            ),
            ("error", m.cache_hydrations_error.load(Ordering::Relaxed)),
        ],
    );
    write_counter(
        &mut out,
        "pumice_hub_oidc_verifications_total",
        "Total GitHub Actions OIDC JWT verification outcomes.",
        &[
            ("ok", m.oidc_verified_ok.load(Ordering::Relaxed)),
            ("denied", m.oidc_verified_denied.load(Ordering::Relaxed)),
        ],
    );

    let _ = writeln!(
        out,
        "# HELP pumice_hub_hosts_total Enrolled fleet hosts by state."
    );
    let _ = writeln!(out, "# TYPE pumice_hub_hosts_total gauge");
    for (label, count) in [
        ("ENROLLING", state_enrolling),
        ("READY", state_ready),
        ("OFFLINE", state_offline),
        ("DRAINING", state_draining),
        ("DRAINING_OFFLINE", state_draining_offline),
    ] {
        let _ = writeln!(out, "pumice_hub_hosts_total{{state=\"{label}\"}} {count}");
    }

    write_single_metric(
        &mut out,
        "pumice_hub_hosts_tunnel_connected",
        "gauge",
        "Currently connected host NAT reverse tunnels.",
        tunneled_connected,
    );
    write_single_metric(
        &mut out,
        "pumice_hub_hosts_artifact_store_configured",
        "gauge",
        "Enrolled hosts advertising S3/R2 lazy hydration support.",
        artifact_store_hosts,
    );
    write_single_metric(
        &mut out,
        "pumice_hub_leases_active",
        "gauge",
        "Currently active fleet compute leases.",
        leases_active,
    );
    write_single_metric(
        &mut out,
        "pumice_hub_sandboxes_active_total",
        "gauge",
        "Total active microVM sandboxes reported across enrolled hosts.",
        sandboxes_active,
    );
    write_single_metric(
        &mut out,
        "pumice_hub_memory_available_mib_total",
        "gauge",
        "Total available host RAM (MiB) reported across enrolled hosts.",
        mem_available_mib,
    );

    Ok(out)
}

fn write_counter(out: &mut String, name: &str, help: &str, series: &[(&str, u64)]) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    for (label, value) in series {
        let _ = writeln!(out, "{name}{{result=\"{label}\"}} {value}");
    }
}

fn write_single_metric(out: &mut String, name: &str, kind: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
    let _ = writeln!(out, "{name} {value}");
}

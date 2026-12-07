//! Background host status polling, stale-host offline detection, and expired-lease reaping.

use std::time::Duration;

use anyhow::Result;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::api::HubState;
use crate::metrics::{HubMetrics, emit_audit_event};
use crate::state::LeaseState;
use crate::store::{ArtifactKind, HostArtifact, HostHeartbeatUpdate, HostRecord, now_unix_ms};

/// Poll a single enrolled host's `/v1/node/status` and persist updated telemetry & artifacts.
///
/// # Errors
/// Returns an error if querying the host or updating the store fails.
pub async fn poll_host_once(state: &HubState, host: &HostRecord) -> Result<()> {
    let status = state.http.get_node_status(host).await?;
    let artifact_store_configured = status.artifact_store_configured;
    let mut artifacts = Vec::new();
    for cp in status.warm_checkpoints {
        artifacts.push(HostArtifact {
            kind: ArtifactKind::WarmC0,
            artifact_key: cp.warm_spec_hash,
            checkpoint_id: Some(cp.checkpoint_id),
        });
    }
    for key in status.cache_keys {
        artifacts.push(HostArtifact {
            kind: ArtifactKind::CacheKey,
            artifact_key: key,
            checkpoint_id: None,
        });
    }

    let ready_for_work = if state.config.require_kvm_ready {
        status.kvm_available && status.assets_valid
    } else {
        true
    };

    let update = HostHeartbeatUpdate {
        host_id: host.host_id.clone(),
        arch: status.arch,
        labels: status.labels,
        mem_total_mib: status.mem_total_mib,
        mem_available_mib: status.mem_available_mib,
        mem_reserve_mib: status.mem_reserve_mib,
        active_sandboxes: status.active_sandboxes,
        max_sandboxes: status.max_sandboxes,
        spare_pool_warm: status.spare_pool_warm,
        ficlone_supported: status.ficlone_supported,
        artifacts,
        ready_for_work,
        observed_at_ms: now_unix_ms(),
    };

    state
        .store_call(move |s| s.record_heartbeat(update))
        .await?;
    state.set_host_artifact_store(&host.host_id, artifact_store_configured);
    Ok(())
}

/// Poll all enrolled hosts once and mark hosts exceeding `heartbeat_timeout_secs` offline.
pub async fn poll_once(state: &HubState) -> usize {
    let hosts = match state.store_call(|s| s.list_hosts(None)).await {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "failed listing hosts for heartbeat poll");
            return 0;
        }
    };

    let mut successes = 0_usize;
    for host in hosts {
        match poll_host_once(state, &host).await {
            Ok(()) => successes += 1,
            Err(err) => {
                debug!(host_id = %host.host_id, error = %err, "host heartbeat probe failed");
            }
        }
    }

    let timeout_ms = state.config.heartbeat_timeout_secs.saturating_mul(1000);
    let cutoff = now_unix_ms().saturating_sub(timeout_ms);
    if let Err(err) = state
        .store_call(move |s| s.mark_stale_hosts_offline(cutoff))
        .await
    {
        warn!(error = %err, "failed marking stale hosts offline");
    }

    successes
}

/// Reap expired active leases: revoke host token, remove sandbox on host, and transition to `EXPIRED`.
pub async fn reap_expired_leases_once(state: &HubState) -> usize {
    let now = now_unix_ms();
    let expired = match state
        .store_call(move |s| s.list_expired_active_leases(now))
        .await
    {
        Ok(list) => list,
        Err(err) => {
            warn!(error = %err, "failed listing expired leases");
            return 0;
        }
    };

    let mut reaped = 0_usize;
    for lease in expired {
        if let Some(ref host_id) = lease.host_id
            && let Ok(host) = state
                .store_call({
                    let id = host_id.clone();
                    move |s| s.get_host(&id)
                })
                .await
        {
            if let Some(ref token_id) = lease.host_token_id
                && let Err(err) = state.http.revoke_lease_token(&host, token_id).await
            {
                warn!(lease_id = %lease.lease_id, error = %err, "revoke expired host lease token failed");
            }
            if let Some(ref sandbox_id) = lease.sandbox_id
                && let Err(err) = state.http.remove_sandbox(&host, sandbox_id).await
            {
                warn!(lease_id = %lease.lease_id, error = %err, "remove expired sandbox on host failed");
            }
        }

        state.evict_proxy_token(&lease.lease_id);
        let lease_id = lease.lease_id.clone();
        let prev_state = lease.state;
        match state
            .store_call(move |s| {
                s.transition_lease_state(&lease_id, prev_state, LeaseState::Expired)
            })
            .await
        {
            Ok(_) => {
                reaped += 1;
                HubMetrics::inc(&state.metrics().leases_reaped);
                emit_audit_event("lease.reap", "reaper", &lease.lease_id, "ok", "");
            }
            Err(err) => {
                warn!(lease_id = %lease.lease_id, error = %err, "transition expired lease failed")
            }
        }
    }
    reaped
}

/// Spawn background host heartbeat poller and expired-lease reaper loops until shutdown fires.
pub fn spawn_background_loops(
    state: HubState,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut poll_tick =
            tokio::time::interval(Duration::from_secs(state.config.heartbeat_interval_secs));
        let mut reap_tick =
            tokio::time::interval(Duration::from_secs(state.config.reaper_interval_secs));

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = poll_tick.tick() => {
                    let _ = poll_once(&state).await;
                }
                _ = reap_tick.tick() => {
                    let _ = reap_expired_leases_once(&state).await;
                }
            }
        }
    })
}

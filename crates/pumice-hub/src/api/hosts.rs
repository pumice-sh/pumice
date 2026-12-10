use std::collections::BTreeMap;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};

use crate::auth::HubPrincipal;
use crate::metrics::emit_audit_event;
use crate::state::HostState;
use crate::store::{ArtifactKind, HostRecord, NewHostRecord};

use super::{ApiError, HubState, JsonBody, JsonResp};

fn ensure_admin(principal: &HubPrincipal) -> Result<(), ApiError> {
    if principal.is_admin() {
        Ok(())
    } else {
        Err(ApiError::forbidden("FleetAdmin privileges required"))
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct EnrollHostReq {
    pub host_id: String,
    pub endpoint_url: String,
    pub auth_token_ref: String,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
    #[serde(default = "default_arch")]
    pub arch: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default = "default_max_sb")]
    pub max_sandboxes: u32,
    #[serde(default = "default_mem_reserve")]
    pub mem_reserve_mib: u64,
}

fn default_arch() -> String {
    std::env::consts::ARCH.to_owned()
}
const fn default_max_sb() -> u32 {
    64
}
const fn default_mem_reserve() -> u64 {
    1024
}

#[derive(Debug, Serialize)]
pub(super) struct HostSummaryJson {
    pub host_id: String,
    pub org_id: String,
    pub endpoint_url: String,
    pub state: HostState,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    pub ficlone_supported: bool,
    pub tunnel_connected: bool,
    pub artifact_store_configured: bool,
    pub last_heartbeat_ms: Option<u64>,
    pub created_at_ms: u64,
    pub warm_c0_hashes: Vec<String>,
    pub cache_keys: Vec<String>,
}

fn host_to_json(
    host: HostRecord,
    artifacts: Vec<crate::store::HostArtifact>,
    tunnel_connected: bool,
    artifact_store_configured: bool,
) -> HostSummaryJson {
    let mut warm_c0_hashes = Vec::new();
    let mut cache_keys = Vec::new();
    for art in artifacts {
        match art.kind {
            ArtifactKind::WarmC0 => warm_c0_hashes.push(art.artifact_key),
            ArtifactKind::CacheKey => cache_keys.push(art.artifact_key),
        }
    }
    HostSummaryJson {
        host_id: host.host_id,
        org_id: host.org_id,
        endpoint_url: host.endpoint_url,
        state: host.state,
        arch: host.arch,
        labels: host.labels,
        mem_total_mib: host.mem_total_mib,
        mem_available_mib: host.mem_available_mib,
        mem_reserve_mib: host.mem_reserve_mib,
        active_sandboxes: host.active_sandboxes,
        max_sandboxes: host.max_sandboxes,
        spare_pool_warm: host.spare_pool_warm,
        ficlone_supported: host.ficlone_supported,
        tunnel_connected,
        artifact_store_configured,
        last_heartbeat_ms: host.last_heartbeat_ms,
        created_at_ms: host.created_at_ms,
        warm_c0_hashes,
        cache_keys,
    }
}

pub(super) async fn handle_enroll_host(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    JsonBody(body): JsonBody<EnrollHostReq>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let host_id = body.host_id.trim().to_owned();
    let endpoint_url = body.endpoint_url.trim().trim_end_matches('/').to_owned();
    let auth_token_ref = body.auth_token_ref.trim().to_owned();
    if host_id.is_empty() || endpoint_url.is_empty() || auth_token_ref.is_empty() {
        return Err(ApiError::bad_request(
            "`host_id`, `endpoint_url`, and `auth_token_ref` must not be empty",
        ));
    }
    if (auth_token_ref.starts_with("file:") || auth_token_ref.starts_with("env:"))
        && !principal.is_bootstrap_admin()
    {
        return Err(ApiError::bad_request(
            "`file:` and `env:` auth_token_ref schemes are restricted to the bootstrap admin",
        ));
    }
    if let Some(tun_id) = endpoint_url.strip_prefix("tunnel://") {
        if tun_id != host_id {
            return Err(ApiError::bad_request(format!(
                "tunnel endpoint `{endpoint_url}` must match host_id `{host_id}`"
            )));
        }
    } else if !endpoint_url.starts_with("http://") && !endpoint_url.starts_with("https://") {
        return Err(ApiError::bad_request(
            "`endpoint_url` must start with http://, https://, or tunnel://<host_id>",
        ));
    }

    let org_id = principal.org_id().to_owned();
    let host = state
        .store_call(move |s| {
            s.enroll_host(NewHostRecord {
                host_id,
                org_id,
                endpoint_url,
                auth_token_ref,
                ca_cert_pem: body.ca_cert_pem,
                arch: body.arch,
                labels: body.labels,
                max_sandboxes: body.max_sandboxes.max(1),
                mem_reserve_mib: body.mem_reserve_mib,
            })
        })
        .await
        .map_err(ApiError::from_store)?;

    let connected = state.tunnels().is_connected(&host.host_id);
    let art_store = state.host_has_artifact_store(&host.host_id);
    emit_audit_event(
        "host.enroll",
        &principal.audit_actor(),
        &host.host_id,
        "ok",
        &host.endpoint_url,
    );
    Ok((
        StatusCode::CREATED,
        JsonResp(host_to_json(host, Vec::new(), connected, art_store)),
    ))
}

pub(super) async fn handle_list_hosts(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let (hosts, mut artifacts_map) = state
        .store_call(move |s| {
            let h = s.list_hosts(Some(&org))?;
            let a = s.list_all_host_artifacts()?;
            Ok((h, a))
        })
        .await
        .map_err(ApiError::from_store)?;

    let out: Vec<HostSummaryJson> = hosts
        .into_iter()
        .map(|h| {
            let arts = artifacts_map.remove(&h.host_id).unwrap_or_default();
            let connected = state.tunnels().is_connected(&h.host_id);
            let art_store = state.host_has_artifact_store(&h.host_id);
            host_to_json(h, arts, connected, art_store)
        })
        .collect();
    Ok(JsonResp(serde_json::json!({ "hosts": out })))
}

pub(super) async fn handle_get_host(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let (host, arts) = state
        .store_call(move |s| {
            let h = s.get_host(&id)?;
            let a = s.list_host_artifacts(&h.host_id)?;
            Ok((h, a))
        })
        .await
        .map_err(ApiError::from_store)?;
    if host.org_id != org {
        return Err(ApiError::not_found("host not found"));
    }
    let connected = state.tunnels().is_connected(&host.host_id);
    let art_store = state.host_has_artifact_store(&host.host_id);
    Ok(JsonResp(host_to_json(host, arts, connected, art_store)))
}

pub(super) async fn handle_drain_host(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let updated = state
        .store_call(move |s| {
            let current = s.get_host(&id)?;
            if current.org_id != org {
                return Err(crate::store::StoreError::NotFound(format!("host `{id}`")));
            }
            let next = match current.state {
                HostState::Enrolling | HostState::Ready => HostState::Draining,
                HostState::Offline => HostState::DrainingOffline,
                HostState::Draining | HostState::DrainingOffline => current.state,
            };
            s.transition_host_state(&id, current.state, next)
        })
        .await
        .map_err(ApiError::from_store)?;
    emit_audit_event(
        "host.drain",
        &principal.audit_actor(),
        &updated.host_id,
        "ok",
        "",
    );
    Ok(JsonResp(serde_json::json!({
        "host_id": updated.host_id,
        "state": updated.state
    })))
}

pub(super) async fn handle_undrain_host(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let updated = state
        .store_call(move |s| {
            let current = s.get_host(&id)?;
            if current.org_id != org {
                return Err(crate::store::StoreError::NotFound(format!("host `{id}`")));
            }
            let next = match current.state {
                HostState::Draining => HostState::Ready,
                HostState::DrainingOffline => HostState::Offline,
                HostState::Enrolling | HostState::Ready | HostState::Offline => current.state,
            };
            s.transition_host_state(&id, current.state, next)
        })
        .await
        .map_err(ApiError::from_store)?;
    emit_audit_event(
        "host.undrain",
        &principal.audit_actor(),
        &updated.host_id,
        "ok",
        "",
    );
    Ok(JsonResp(serde_json::json!({
        "host_id": updated.host_id,
        "state": updated.state
    })))
}

pub(super) async fn handle_delete_host(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let deleted_id = id.clone();
    state
        .store_call(move |s| {
            let host = s.get_host(&id)?;
            if host.org_id != org {
                return Err(crate::store::StoreError::NotFound(format!("host `{id}`")));
            }
            let leases = s.list_leases(Some(&org))?;
            if leases
                .into_iter()
                .any(|l| l.host_id.as_deref() == Some(id.as_str()) && l.state.is_active())
            {
                return Err(crate::store::StoreError::InvalidTransition(format!(
                    "cannot remove host `{id}` while active leases remain"
                )));
            }
            s.delete_host(&id)
        })
        .await
        .map_err(ApiError::from_store)?;
    emit_audit_event(
        "host.delete",
        &principal.audit_actor(),
        &deleted_id,
        "ok",
        "",
    );
    Ok(JsonResp(serde_json::json!({ "deleted": true })))
}

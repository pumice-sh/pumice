use std::collections::BTreeMap;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::auth::HubPrincipal;
use crate::host_client::{
    CreateHostSandboxReq, HostSandboxDiskReq, HostSandboxNetworkReq, MintHostLeaseTokenReq,
};
use crate::metrics::{HubMetrics, emit_audit_event};
use crate::scheduler::{HostCandidate, PlacementRequest, select_host};
use crate::state::{AccessMode, CacheMode, LeaseState};
use crate::store::{LeaseRecord, NewLeaseRecord, now_unix_ms};
use crate::warm::WarmSpec;

use super::{ApiError, HubState, JsonBody, JsonResp};

const MAX_STATIC_LEASE_TTL_SECS: u64 = 7200;

#[derive(Debug, Deserialize)]
pub(super) struct CreateLeaseReq {
    pub idempotency_key: String,
    #[serde(default = "default_arch")]
    pub arch: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub warm_spec_hash: Option<String>,
    #[serde(default)]
    pub warm_spec: Option<WarmSpec>,
    #[serde(default)]
    pub cache_key: Option<String>,
    #[serde(default)]
    pub cache_mount_path: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub workspace_branch: Option<String>,
    #[serde(default = "default_vcpu")]
    pub vcpu: u32,
    #[serde(default = "default_mem_mib")]
    pub mem_mib: u64,
    #[serde(default = "default_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default)]
    pub access_mode: AccessMode,
    #[serde(default)]
    pub cache_mode: Option<CacheMode>,
    #[serde(default = "default_true")]
    pub allow_exec: bool,
    #[serde(default = "default_true")]
    pub allow_rollback: bool,
    #[serde(default = "default_true")]
    pub allow_cas_sync: bool,
    #[serde(default)]
    pub allow_mcp: bool,
}

fn default_arch() -> String {
    std::env::consts::ARCH.to_owned()
}
const fn default_vcpu() -> u32 {
    2
}
const fn default_mem_mib() -> u64 {
    512
}
const fn default_ttl_secs() -> u64 {
    900
}
const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub(super) struct DirectLeaseAccessJson {
    pub endpoint_url: String,
    pub sandbox_id: String,
    pub lease_token: String,
}

#[derive(Debug, Serialize)]
pub(super) struct LeaseResponseJson {
    pub lease: LeaseRecordJson,
    pub proxy_url: Option<String>,
    pub direct: Option<DirectLeaseAccessJson>,
}

#[derive(Debug, Serialize)]
pub(super) struct LeaseRecordJson {
    pub lease_id: String,
    pub org_id: String,
    pub idempotency_key: String,
    pub state: LeaseState,
    pub principal_kind: String,
    pub owner_subject: String,
    pub owner_kind: String,
    pub repo: Option<String>,
    pub pr_number: Option<u64>,
    pub host_id: Option<String>,
    pub sandbox_id: Option<String>,
    pub workspace_branch: Option<String>,
    pub access_mode: AccessMode,
    pub cache_mode: CacheMode,
    pub mem_mib: u64,
    pub vcpu: u32,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<LeaseRecord> for LeaseRecordJson {
    fn from(r: LeaseRecord) -> Self {
        Self {
            lease_id: r.lease_id,
            org_id: r.org_id,
            idempotency_key: r.idempotency_key,
            state: r.state,
            principal_kind: r.principal_kind,
            owner_subject: r.owner_subject,
            owner_kind: r.owner_kind,
            repo: r.repo,
            pr_number: r.pr_number,
            host_id: r.host_id,
            sandbox_id: r.sandbox_id,
            workspace_branch: r.workspace_branch,
            access_mode: r.access_mode,
            cache_mode: r.cache_mode,
            mem_mib: r.mem_mib,
            vcpu: r.vcpu,
            ttl_secs: r.ttl_secs,
            expires_at_ms: r.expires_at_ms,
            created_at_ms: r.created_at_ms,
            updated_at_ms: r.updated_at_ms,
        }
    }
}

struct EffectivePolicy {
    org_id: String,
    principal_kind: String,
    owner_subject: String,
    owner_kind: String,
    labels: BTreeMap<String, String>,
    repo: Option<String>,
    pr_number: Option<u64>,
    cache_mode: CacheMode,
    network: Option<HostSandboxNetworkReq>,
    vcpu: u32,
    mem_mib: u64,
    ttl_secs: u64,
    max_concurrent_per_repo: Option<u32>,
    max_concurrent_per_pr: Option<u32>,
}

/// Map a declarative OIDC `egress_profile` into a concrete `pumiced` [`HostSandboxNetworkReq`].
///
/// Unknown non-empty profiles are rejected fail-closed rather than silently booting unrestricted.
pub(crate) fn resolve_egress_profile(
    profile: &str,
) -> Result<Option<HostSandboxNetworkReq>, ApiError> {
    let trimmed = profile.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed {
        "none" | "deny-all" | "strict-pr" | "default-pr" => Ok(Some(HostSandboxNetworkReq {
            enabled: false,
            allowed_hosts: Vec::new(),
            deny_connect: false,
        })),
        other => {
            if let Some(rest) = other.strip_prefix("allow:") {
                let hosts: Vec<String> = rest
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if hosts.is_empty()
                    || hosts
                        .iter()
                        .any(|h| h.chars().any(|c| c.is_whitespace() || c.is_control()))
                {
                    return Err(ApiError::bad_request(format!(
                        "invalid `egress_profile` allowlist `{trimmed}`"
                    )));
                }
                Ok(Some(HostSandboxNetworkReq {
                    enabled: true,
                    allowed_hosts: hosts,
                    deny_connect: false,
                }))
            } else {
                Err(ApiError::bad_request(format!(
                    "unsupported `egress_profile` `{trimmed}` (expected `none`, `deny-all`, `strict-pr`, `default-pr`, or `allow:<host1>,<host2>`)"
                )))
            }
        }
    }
}

fn resolve_policy(
    principal: &HubPrincipal,
    req: &CreateLeaseReq,
) -> Result<EffectivePolicy, ApiError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(ApiError::bad_request("`idempotency_key` must not be empty"));
    }
    if req.ttl_secs == 0 {
        return Err(ApiError::bad_request("`ttl_secs` must be >= 1"));
    }
    if let Some(ref mount) = req.cache_mount_path {
        let trimmed = mount.trim();
        if !trimmed.starts_with('/')
            || trimmed.contains("..")
            || trimmed.chars().any(char::is_control)
        {
            return Err(ApiError::bad_request(
                "invalid `cache_mount_path` (must start with '/' without '..')",
            ));
        }
    }
    if req.allow_cas_sync
        && req
            .workspace_branch
            .as_deref()
            .is_none_or(|b| b.trim().is_empty())
    {
        return Err(ApiError::bad_request(
            "`workspace_branch` is required when `allow_cas_sync` is enabled",
        ));
    }

    let owner_subject = principal.owner_subject();
    let owner_kind = principal.owner_kind().to_owned();

    match principal {
        HubPrincipal::FleetAdmin { org_id, .. } => Ok(EffectivePolicy {
            org_id: org_id.clone(),
            principal_kind: "fleet_admin".to_owned(),
            owner_subject,
            owner_kind,
            labels: req.labels.clone(),
            repo: req.repo.clone(),
            pr_number: req.pr_number,
            cache_mode: req.cache_mode.unwrap_or(CacheMode::Rw),
            network: None,
            vcpu: req.vcpu.max(1),
            mem_mib: req.mem_mib.max(64),
            ttl_secs: req.ttl_secs.min(MAX_STATIC_LEASE_TTL_SECS),
            max_concurrent_per_repo: None,
            max_concurrent_per_pr: None,
        }),
        HubPrincipal::StaticToken {
            org_id,
            allowed_tiers,
            role,
            ..
        } => {
            if !allowed_tiers.is_empty() {
                let requested_tier = req.labels.get("tier");
                if requested_tier.is_none_or(|t| !allowed_tiers.iter().any(|a| a == t)) {
                    return Err(ApiError::forbidden(
                        "requested `labels.tier` is not permitted by this API token",
                    ));
                }
            }
            Ok(EffectivePolicy {
                org_id: org_id.clone(),
                principal_kind: role.as_str().to_ascii_lowercase(),
                owner_subject,
                owner_kind,
                labels: req.labels.clone(),
                repo: req.repo.clone(),
                pr_number: req.pr_number,
                cache_mode: req.cache_mode.unwrap_or(CacheMode::Ro),
                network: None,
                vcpu: req.vcpu.max(1),
                mem_mib: req.mem_mib.max(64),
                ttl_secs: req.ttl_secs.min(MAX_STATIC_LEASE_TTL_SECS),
                max_concurrent_per_repo: None,
                max_concurrent_per_pr: None,
            })
        }
        HubPrincipal::OidcWorkflow(grant) => {
            let network = resolve_egress_profile(&grant.egress_profile)?;
            let mut labels = req.labels.clone();
            labels.insert("tier".to_owned(), grant.target_tier.clone());
            Ok(EffectivePolicy {
                org_id: grant.org_id.clone(),
                principal_kind: "oidc".to_owned(),
                owner_subject,
                owner_kind,
                labels,
                repo: Some(grant.repository.clone()),
                pr_number: grant.pr_number,
                cache_mode: grant.cache_mode,
                network,
                vcpu: req.vcpu.clamp(1, grant.max_vcpu.max(1)),
                mem_mib: req.mem_mib.clamp(64, grant.max_mem_mib.max(64)),
                ttl_secs: req
                    .ttl_secs
                    .min(grant.max_lease_ttl_secs)
                    .min(MAX_STATIC_LEASE_TTL_SECS),
                max_concurrent_per_repo: Some(grant.max_concurrent_per_repo),
                max_concurrent_per_pr: Some(grant.max_concurrent_per_pr),
            })
        }
    }
}

pub(super) async fn handle_create_lease(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    JsonBody(body): JsonBody<CreateLeaseReq>,
) -> Result<impl IntoResponse, ApiError> {
    let policy = resolve_policy(&principal, &body)?;
    let lease_id = format!("lease-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now_ms = now_unix_ms();
    let expires_at_ms = now_ms.saturating_add(policy.ttl_secs.saturating_mul(1000));
    let workspace_branch = body
        .workspace_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let (lease, created) = state
        .store_call({
            let org_id = policy.org_id.clone();
            let idempotency_key = body.idempotency_key.trim().to_owned();
            let principal_kind = policy.principal_kind.clone();
            let owner_subject = policy.owner_subject.clone();
            let owner_kind = policy.owner_kind.clone();
            let repo = policy.repo.clone();
            let pr_number = policy.pr_number;
            let branch = workspace_branch.clone();
            move |s| {
                s.create_or_get_lease_with_quota(NewLeaseRecord {
                    lease_id,
                    org_id,
                    idempotency_key,
                    principal_kind,
                    owner_subject,
                    owner_kind,
                    repo,
                    pr_number,
                    workspace_branch: branch,
                    access_mode: body.access_mode,
                    cache_mode: policy.cache_mode,
                    mem_mib: policy.mem_mib,
                    vcpu: policy.vcpu,
                    ttl_secs: policy.ttl_secs,
                    expires_at_ms,
                    max_concurrent_per_repo: policy.max_concurrent_per_repo,
                    max_concurrent_per_pr: policy.max_concurrent_per_pr,
                })
            }
        })
        .await
        .map_err(ApiError::from_store)?;

    if !created {
        let proxy_url = (lease.state == LeaseState::Running
            && lease.access_mode != AccessMode::Direct)
            .then(|| format!("/v1/fleet/leases/{}/proxy", lease.lease_id));
        return Ok((
            StatusCode::OK,
            JsonResp(LeaseResponseJson {
                lease: lease.into(),
                proxy_url,
                direct: None,
            }),
        ));
    }

    let (hosts, mut artifacts_map, mut placed_map) = state
        .store_call({
            let org_id = policy.org_id.clone();
            move |s| {
                let h = s.list_hosts(Some(&org_id))?;
                let a = s.list_all_host_artifacts()?;
                let p = s.list_placed_lease_loads()?;
                Ok((h, a, p))
            }
        })
        .await
        .map_err(ApiError::from_store)?;

    let candidates: Vec<HostCandidate> = hosts
        .iter()
        .filter(|host| {
            let tunneled = crate::tunnel::is_tunnel_endpoint(&host.endpoint_url);
            if tunneled && !state.tunnels().is_connected(&host.host_id) {
                return false;
            }
            !(tunneled && body.access_mode == AccessMode::Direct)
        })
        .cloned()
        .map(|host| {
            let artifacts = artifacts_map.remove(&host.host_id).unwrap_or_default();
            let (placed_leases, placed_mem_mib) =
                placed_map.remove(&host.host_id).unwrap_or((0, 0));
            HostCandidate {
                host,
                artifacts,
                placed_leases,
                placed_mem_mib,
            }
        })
        .collect();

    let computed_warm_hash = match (&body.warm_spec_hash, &body.warm_spec) {
        (Some(explicit), _) => Some(explicit.clone()),
        (None, Some(spec)) => Some(
            spec.compute_hash()
                .map_err(|e| ApiError::bad_request(format!("invalid `warm_spec`: {e}")))?,
        ),
        (None, None) => None,
    };

    let decision = match select_host(
        &PlacementRequest {
            org_id: policy.org_id.clone(),
            arch: body.arch.clone(),
            required_labels: policy.labels.clone(),
            mem_mib: policy.mem_mib,
            warm_spec_hash: computed_warm_hash,
            cache_key: body.cache_key.clone(),
        },
        &candidates,
    ) {
        Ok(dec) => dec,
        Err(err) => {
            HubMetrics::inc(&state.metrics().leases_created_no_host);
            emit_audit_event(
                "lease.create",
                &principal.audit_actor(),
                &lease.lease_id,
                "no_host",
                &err.to_string(),
            );
            let id = lease.lease_id.clone();
            let _ = state
                .store_call(move |s| {
                    s.transition_lease_state(&id, LeaseState::Pending, LeaseState::Failed)
                })
                .await;
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_eligible_host",
                err.to_string(),
            ));
        }
    };

    let host = hosts
        .into_iter()
        .find(|h| h.host_id == decision.host_id)
        .ok_or_else(|| ApiError::internal("scheduler returned unknown host_id"))?;

    let placed = state
        .store_call({
            let lid = lease.lease_id.clone();
            let hid = host.host_id.clone();
            let mem = policy.mem_mib;
            move |s| s.place_lease(&lid, &hid, mem)
        })
        .await
        .map_err(ApiError::from_store)?;

    let mut hydrated_from_s3 = false;
    let use_cache = match (&body.cache_key, decision.matched_cache_key) {
        (Some(_), true) => true,
        (Some(ck), false) if state.host_has_artifact_store(&host.host_id) => {
            match state.http.hydrate_cache_base(&host, ck).await {
                Ok(resp) if resp.status == "hydrated" => {
                    HubMetrics::inc(&state.metrics().cache_hydrations_hydrated);
                    hydrated_from_s3 = true;
                    true
                }
                Ok(resp) if resp.status == "local_hit" => {
                    HubMetrics::inc(&state.metrics().cache_hydrations_local_hit);
                    hydrated_from_s3 = true;
                    true
                }
                Ok(resp) => {
                    HubMetrics::inc(&state.metrics().cache_hydrations_not_found);
                    tracing::debug!(
                        host_id = %host.host_id,
                        cache_key = %ck,
                        status = %resp.status,
                        "remote cache key not present in S3/R2 artifact store"
                    );
                    false
                }
                Err(err) => {
                    HubMetrics::inc(&state.metrics().cache_hydrations_error);
                    warn!(
                        host_id = %host.host_id,
                        cache_key = %ck,
                        error = %err,
                        "cold-node cache hydration failed; proceeding without cache attachment"
                    );
                    false
                }
            }
        }
        _ => false,
    };

    let disk = match (&body.cache_key, use_cache) {
        (Some(ck), true) => Some(HostSandboxDiskReq {
            disk_id: String::new(),
            mount_path: body
                .cache_mount_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("/cache")
                .to_owned(),
            read_only: policy.cache_mode == CacheMode::Ro,
            cache_key: Some(ck.clone()),
        }),
        _ => None,
    };

    let sb_req = CreateHostSandboxReq {
        name: Some(placed.lease_id.clone()),
        vcpu_count: Some(policy.vcpu),
        mem_size_mib: Some(policy.mem_mib),
        labels: BTreeMap::from([("pumice.lease_id".to_owned(), placed.lease_id.clone())]),
        network: policy.network.clone(),
        disk,
    };
    let sandbox_res = match decision.matched_checkpoint_id {
        Some(ref cp_id) => state.http.fork_sandbox(&host, cp_id, &sb_req).await,
        None => state.http.create_sandbox(&host, &sb_req).await,
    };
    let sandbox_id = match sandbox_res {
        Ok(id) => id,
        Err(err) => {
            HubMetrics::inc(&state.metrics().leases_created_error);
            let lid = placed.lease_id.clone();
            let _ = state
                .store_call(move |s| {
                    s.transition_lease_state(&lid, LeaseState::Placed, LeaseState::Failed)
                })
                .await;
            return Err(ApiError::bad_gateway(format!(
                "failed provisioning sandbox on `{}`: {err}",
                host.host_id
            )));
        }
    };

    if hydrated_from_s3 {
        let _ = crate::poller::poll_host_once(&state, &host).await;
    }

    let mint_res = state
        .http
        .mint_lease_token(
            &host,
            &MintHostLeaseTokenReq {
                lease_id: placed.lease_id.clone(),
                sandbox_id: sandbox_id.clone(),
                workspace_branch: workspace_branch.clone(),
                allow_exec: body.allow_exec,
                allow_rollback: body.allow_rollback,
                allow_cas_sync: body.allow_cas_sync,
                allow_mcp: body.allow_mcp,
                ttl_secs: policy.ttl_secs,
            },
        )
        .await;
    let minted = match mint_res {
        Ok(m) => m,
        Err(err) => {
            HubMetrics::inc(&state.metrics().leases_created_error);
            if let Err(rm_err) = state.http.remove_sandbox(&host, &sandbox_id).await {
                warn!(sandbox_id = %sandbox_id, error = %rm_err, "failed cleanup after lease token mint error");
            }
            let lid = placed.lease_id.clone();
            let _ = state
                .store_call(move |s| {
                    s.transition_lease_state(&lid, LeaseState::Placed, LeaseState::Failed)
                })
                .await;
            return Err(ApiError::bad_gateway(format!(
                "failed minting host lease token on `{}`: {err}",
                host.host_id
            )));
        }
    };

    state.store_proxy_token(placed.lease_id.clone(), minted.token.clone());
    let running = match state
        .store_call({
            let lid = placed.lease_id.clone();
            let sbid = sandbox_id.clone();
            let tid = minted.token_id.clone();
            move |s| s.mark_lease_running(&lid, &sbid, &tid)
        })
        .await
    {
        Ok(r) => r,
        Err(err) => {
            state.evict_proxy_token(&placed.lease_id);
            let _ = state.http.revoke_lease_token(&host, &minted.token_id).await;
            let _ = state.http.remove_sandbox(&host, &sandbox_id).await;
            return Err(ApiError::from_store(err));
        }
    };

    let is_tunneled = crate::tunnel::is_tunnel_endpoint(&host.endpoint_url);
    let proxy_url = (running.access_mode != AccessMode::Direct || is_tunneled)
        .then(|| format!("/v1/fleet/leases/{}/proxy", running.lease_id));
    let direct = (running.access_mode != AccessMode::Proxy && !is_tunneled).then_some(
        DirectLeaseAccessJson {
            endpoint_url: host.endpoint_url,
            sandbox_id,
            lease_token: minted.token,
        },
    );

    HubMetrics::inc(&state.metrics().leases_created_ok);
    emit_audit_event(
        "lease.create",
        &principal.audit_actor(),
        &running.lease_id,
        "ok",
        &host.host_id,
    );

    Ok((
        StatusCode::CREATED,
        JsonResp(LeaseResponseJson {
            lease: running.into(),
            proxy_url,
            direct,
        }),
    ))
}

pub(super) async fn handle_list_leases(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let leases = state
        .store_call(move |s| s.list_leases(Some(&org)))
        .await
        .map_err(ApiError::from_store)?;
    let is_admin = principal.is_admin();
    let owner_subject = principal.owner_subject();
    let out: Vec<LeaseRecordJson> = leases
        .into_iter()
        .filter(|l| is_admin || l.owner_subject == owner_subject)
        .map(Into::into)
        .collect();
    Ok(JsonResp(serde_json::json!({ "leases": out })))
}

pub(super) async fn handle_get_lease(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let lease = state
        .store_call(move |s| s.get_lease(&id))
        .await
        .map_err(ApiError::from_store)?;
    if lease.org_id != org {
        return Err(ApiError::not_found("lease not found"));
    }
    if !principal.is_admin() && lease.owner_subject != principal.owner_subject() {
        return Err(ApiError::forbidden(
            "lease belongs to a different principal",
        ));
    }
    Ok(JsonResp(LeaseRecordJson::from(lease)))
}

pub(super) async fn handle_release_lease(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let lease = state
        .store_call({
            let lid = id.clone();
            move |s| s.get_lease(&lid)
        })
        .await
        .map_err(ApiError::from_store)?;
    if lease.org_id != org {
        return Err(ApiError::not_found("lease not found"));
    }
    if !principal.is_admin() && lease.owner_subject != principal.owner_subject() {
        return Err(ApiError::forbidden(
            "lease belongs to a different principal",
        ));
    }

    if let Some(ref host_id) = lease.host_id
        && let Ok(host) = state
            .store_call({
                let hid = host_id.clone();
                move |s| s.get_host(&hid)
            })
            .await
    {
        if let Some(ref tid) = lease.host_token_id {
            let _ = state.http.revoke_lease_token(&host, tid).await;
        }
        if let Some(ref sbid) = lease.sandbox_id {
            let _ = state.http.remove_sandbox(&host, sbid).await;
        }
    }
    state.evict_proxy_token(&lease.lease_id);

    let final_state = if lease.state == LeaseState::Running {
        LeaseState::Completed
    } else if lease.state.is_active() {
        LeaseState::Failed
    } else {
        return Ok(JsonResp(serde_json::json!({
            "released": true,
            "state": lease.state
        })));
    };

    let updated = state
        .store_call(move |s| s.transition_lease_state(&id, lease.state, final_state))
        .await
        .map_err(ApiError::from_store)?;
    HubMetrics::inc(&state.metrics().leases_released);
    emit_audit_event(
        "lease.release",
        &principal.audit_actor(),
        &updated.lease_id,
        "ok",
        "",
    );
    Ok(JsonResp(serde_json::json!({
        "released": true,
        "state": updated.state
    })))
}

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::HubPrincipal;
use crate::auth::tokens::mint_api_token;
use crate::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER};
use crate::state::{ApiRole, CacheMode};
use crate::store::{OidcPolicyRecord, now_unix_ms};

use super::{ApiError, HubState, JsonBody, JsonResp};

fn ensure_admin(principal: &HubPrincipal) -> Result<(), ApiError> {
    if principal.is_admin() {
        Ok(())
    } else {
        Err(ApiError::forbidden("FleetAdmin privileges required"))
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateOidcPolicyReq {
    pub name: String,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    pub repo_pattern: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub ref_pattern: Option<String>,
    #[serde(default)]
    pub workflow_ref_pattern: Option<String>,
    pub target_tier: String,
    #[serde(default)]
    pub egress_profile: Option<String>,
    #[serde(default)]
    pub cache_mode: CacheMode,
    #[serde(default = "default_repo_conc")]
    pub max_concurrent_per_repo: u32,
    #[serde(default = "default_pr_conc")]
    pub max_concurrent_per_pr: u32,
    #[serde(default = "default_policy_ttl")]
    pub max_lease_ttl_secs: u64,
    #[serde(default = "default_policy_vcpu")]
    pub max_vcpu: u32,
    #[serde(default = "default_policy_mem")]
    pub max_mem_mib: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_repo_conc() -> u32 {
    8
}
const fn default_pr_conc() -> u32 {
    2
}
const fn default_policy_ttl() -> u64 {
    1800
}
const fn default_policy_vcpu() -> u32 {
    4
}
const fn default_policy_mem() -> u64 {
    4096
}
const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
pub(super) struct OidcPolicyResp {
    pub policy_id: String,
    pub org_id: String,
    pub name: String,
    pub issuer: String,
    pub audience: String,
    pub repo_pattern: String,
    pub events: Vec<String>,
    pub ref_pattern: Option<String>,
    pub workflow_ref_pattern: Option<String>,
    pub target_tier: String,
    pub egress_profile: String,
    pub cache_mode: CacheMode,
    pub max_concurrent_per_repo: u32,
    pub max_concurrent_per_pr: u32,
    pub max_lease_ttl_secs: u64,
    pub max_vcpu: u32,
    pub max_mem_mib: u64,
    pub enabled: bool,
    pub created_at_ms: u64,
}

impl From<OidcPolicyRecord> for OidcPolicyResp {
    fn from(r: OidcPolicyRecord) -> Self {
        Self {
            policy_id: r.policy_id,
            org_id: r.org_id,
            name: r.name,
            issuer: r.issuer,
            audience: r.audience,
            repo_pattern: r.repo_pattern,
            events: r.events,
            ref_pattern: r.ref_pattern,
            workflow_ref_pattern: r.workflow_ref_pattern,
            target_tier: r.target_tier,
            egress_profile: r.egress_profile,
            cache_mode: r.cache_mode,
            max_concurrent_per_repo: r.max_concurrent_per_repo,
            max_concurrent_per_pr: r.max_concurrent_per_pr,
            max_lease_ttl_secs: r.max_lease_ttl_secs,
            max_vcpu: r.max_vcpu,
            max_mem_mib: r.max_mem_mib,
            enabled: r.enabled,
            created_at_ms: r.created_at_ms,
        }
    }
}

pub(super) async fn handle_create_oidc_policy(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    JsonBody(body): JsonBody<CreateOidcPolicyReq>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    if body.name.trim().is_empty()
        || body.repo_pattern.trim().is_empty()
        || body.target_tier.trim().is_empty()
    {
        return Err(ApiError::bad_request(
            "`name`, `repo_pattern`, and `target_tier` must not be empty",
        ));
    }
    let events = if body.events.is_empty() {
        vec!["pull_request".to_owned()]
    } else {
        body.events
    };
    let egress_profile = body
        .egress_profile
        .unwrap_or_else(|| "default-pr".to_owned());
    let _ = super::leases::resolve_egress_profile(&egress_profile)?;
    let record = OidcPolicyRecord {
        policy_id: format!("pol-{}", &Uuid::new_v4().simple().to_string()[..12]),
        org_id: principal.org_id().to_owned(),
        name: body.name.trim().to_owned(),
        issuer: body
            .issuer
            .unwrap_or_else(|| DEFAULT_GITHUB_OIDC_ISSUER.to_owned()),
        audience: body
            .audience
            .unwrap_or_else(|| DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned()),
        repo_pattern: body.repo_pattern.trim().to_owned(),
        events,
        ref_pattern: body.ref_pattern,
        workflow_ref_pattern: body.workflow_ref_pattern,
        target_tier: body.target_tier.trim().to_owned(),
        egress_profile,
        cache_mode: body.cache_mode,
        max_concurrent_per_repo: body.max_concurrent_per_repo.max(1),
        max_concurrent_per_pr: body.max_concurrent_per_pr.max(1),
        max_lease_ttl_secs: body.max_lease_ttl_secs.max(1),
        max_vcpu: body.max_vcpu.max(1),
        max_mem_mib: body.max_mem_mib.max(64),
        enabled: body.enabled,
        created_at_ms: now_unix_ms(),
    };
    let saved = state
        .store_call(move |s| s.insert_oidc_policy(record))
        .await
        .map_err(ApiError::from_store)?;
    Ok((StatusCode::CREATED, JsonResp(OidcPolicyResp::from(saved))))
}

pub(super) async fn handle_list_oidc_policies(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let list = state
        .store_call(move |s| s.list_oidc_policies(Some(&org)))
        .await
        .map_err(ApiError::from_store)?;
    let policies: Vec<OidcPolicyResp> = list.into_iter().map(Into::into).collect();
    Ok(JsonResp(serde_json::json!({ "policies": policies })))
}

pub(super) async fn handle_delete_oidc_policy(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let deleted = state
        .store_call(move |s| s.delete_oidc_policy(&org, &id))
        .await
        .map_err(ApiError::from_store)?;
    if !deleted {
        return Err(ApiError::not_found("oidc policy not found"));
    }
    Ok(JsonResp(serde_json::json!({ "deleted": true })))
}

#[derive(Debug, Deserialize)]
pub(super) struct MintHubApiTokenReq {
    pub name: String,
    pub role: ApiRole,
    #[serde(default)]
    pub allowed_tiers: Vec<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

pub(super) async fn handle_mint_api_token(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    JsonBody(body): JsonBody<MintHubApiTokenReq>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    if body.name.trim().is_empty() {
        return Err(ApiError::bad_request("token `name` must not be empty"));
    }
    let org = principal.org_id().to_owned();
    let minted = state
        .store_call(move |s| {
            mint_api_token(
                s,
                &org,
                body.name.trim().to_owned(),
                body.role,
                body.allowed_tiers,
                body.ttl_secs,
            )
        })
        .await
        .map_err(ApiError::from_store)?;

    Ok((
        StatusCode::CREATED,
        JsonResp(serde_json::json!({
            "token_id": minted.token_id,
            "token": minted.token,
            "org_id": minted.org_id,
            "name": minted.name,
            "role": minted.role,
            "allowed_tiers": minted.allowed_tiers,
            "expires_at_ms": minted.expires_at_ms,
            "created_at_ms": minted.created_at_ms,
        })),
    ))
}

pub(super) async fn handle_list_api_tokens(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let records = state
        .store_call(move |s| s.list_api_tokens(Some(&org)))
        .await
        .map_err(ApiError::from_store)?;
    let tokens: Vec<serde_json::Value> = records
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "token_id": r.token_id,
                "org_id": r.org_id,
                "name": r.name,
                "role": r.role,
                "allowed_tiers": r.allowed_tiers,
                "expires_at_ms": r.expires_at_ms,
                "revoked_at_ms": r.revoked_at_ms,
                "created_at_ms": r.created_at_ms,
            })
        })
        .collect();
    Ok(JsonResp(serde_json::json!({ "tokens": tokens })))
}

pub(super) async fn handle_revoke_api_token(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_admin(&principal)?;
    let org = principal.org_id().to_owned();
    let revoked = state
        .store_call(move |s| s.revoke_api_token(&org, &id, now_unix_ms()))
        .await
        .map_err(ApiError::from_store)?;
    if !revoked {
        return Err(ApiError::not_found(
            "api token not found or already revoked",
        ));
    }
    Ok(JsonResp(serde_json::json!({ "deleted": true })))
}

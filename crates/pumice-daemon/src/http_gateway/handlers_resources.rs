use axum::extract::{Path, State};
use axum::http::StatusCode;
use pumice_disk::{CacheBaseInfo, CacheKey, DiskError};
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CloneDiskRequest, CreateDiskRequest, DeleteCacheBaseRequest, DeleteDiskRequest,
    DeleteWorkspaceBranchRequest, GetDiskRequest, ListCacheBasesRequest, ListDisksRequest,
    ListWorkspaceBranchesRequest, PromoteCacheBaseRequest, RollbackDiskRequest,
    SnapshotDiskRequest,
};
use tonic::Request as TonicRequest;

use super::GatewayState;
use super::convert::disk_clone_method_from_i32;
use super::types::{
    CacheBaseEnvelopeJson, CacheBaseInfoJson, CloneDiskRequestJson, CreateDiskRequestJson,
    DeleteCacheBaseResponseJson, DeletedResponseJson, DiffWorkspaceRequestJson,
    DiffWorkspaceResponseJson, DiskCloneResponseJson, DiskEnvelopeJson,
    ForkWorkspaceBranchRequestJson, ForkWorkspaceBranchResponseJson, HttpGatewayError,
    HydrateCacheResponseJson, JsonBody, JsonResponse, ListCacheBasesResponseJson,
    ListDisksResponseJson, ListWorkspaceBranchesResponseJson, MergeBackWorkspaceRequestJson,
    MergeBackWorkspaceResponseJson, OptionalJsonBody, PromoteCacheBaseRequestJson,
    PublishCacheResponseJson, RollbackDiskRequestJson, SnapshotDiskRequestJson,
    SnapshotDiskResponseJson, SnapshotWorkspaceRequestJson, SnapshotWorkspaceResponseJson,
    SyncWorkspaceFromRequestJson, SyncWorkspaceFromResponseJson, SyncWorkspaceToRequestJson,
    SyncWorkspaceToResponseJson,
};

pub(super) async fn handle_list_disks(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<ListDisksResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .list_disks(TonicRequest::new(ListDisksRequest {}))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ListDisksResponseJson {
        disks: resp.disks.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_create_disk(
    State(state): State<GatewayState>,
    OptionalJsonBody(body): OptionalJsonBody<CreateDiskRequestJson>,
) -> Result<(StatusCode, JsonResponse<DiskEnvelopeJson>), HttpGatewayError> {
    let resp = state
        .service
        .create_disk(TonicRequest::new(CreateDiskRequest {
            id: body.id,
            size_bytes: body.size_bytes,
            label: body.label,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk = resp.disk.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "CreateDisk response omitted disk metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(DiskEnvelopeJson { disk: disk.into() }),
    ))
}

pub(super) async fn handle_get_disk(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<DiskEnvelopeJson>, HttpGatewayError> {
    let resp = state
        .service
        .get_disk(TonicRequest::new(GetDiskRequest { disk_id: id }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk = resp.disk.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "GetDisk response omitted disk metadata",
        )
    })?;
    Ok(JsonResponse(DiskEnvelopeJson { disk: disk.into() }))
}

pub(super) async fn handle_delete_disk(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<DeletedResponseJson>, HttpGatewayError> {
    state
        .service
        .delete_disk(TonicRequest::new(DeleteDiskRequest { disk_id: id }))
        .await
        .map_err(HttpGatewayError::from)?;
    Ok(JsonResponse(DeletedResponseJson { deleted: true }))
}

pub(super) async fn handle_snapshot_disk(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<SnapshotDiskRequestJson>,
) -> Result<(StatusCode, JsonResponse<SnapshotDiskResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .snapshot_disk(TonicRequest::new(SnapshotDiskRequest {
            disk_id: id,
            snapshot_id: body.snapshot_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk_resp = state
        .service
        .get_disk(TonicRequest::new(GetDiskRequest {
            disk_id: resp.disk_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk = disk_resp.disk.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "GetDisk response omitted disk metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(SnapshotDiskResponseJson {
            disk: disk.into(),
            snapshot_id: resp.snapshot_id,
            clone_method: disk_clone_method_from_i32(resp.clone_method),
        }),
    ))
}

pub(super) async fn handle_clone_disk(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    OptionalJsonBody(body): OptionalJsonBody<CloneDiskRequestJson>,
) -> Result<(StatusCode, JsonResponse<DiskCloneResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .clone_disk(TonicRequest::new(CloneDiskRequest {
            source_disk_id: id,
            source_snapshot_id: body.source_snapshot_id,
            new_disk_id: body.new_disk_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk = resp.disk.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "CloneDisk response omitted disk metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(DiskCloneResponseJson {
            disk: disk.into(),
            clone_method: disk_clone_method_from_i32(resp.clone_method),
        }),
    ))
}

pub(super) async fn handle_rollback_disk(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
    JsonBody(body): JsonBody<RollbackDiskRequestJson>,
) -> Result<JsonResponse<DiskCloneResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .rollback_disk(TonicRequest::new(RollbackDiskRequest {
            disk_id: id,
            snapshot_id: body.snapshot_id,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let disk = resp.disk.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "RollbackDisk response omitted disk metadata",
        )
    })?;
    Ok(JsonResponse(DiskCloneResponseJson {
        disk: disk.into(),
        clone_method: disk_clone_method_from_i32(resp.clone_method),
    }))
}

pub(super) async fn handle_list_caches(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<ListCacheBasesResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .list_cache_bases(TonicRequest::new(ListCacheBasesRequest {}))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ListCacheBasesResponseJson {
        caches: resp.caches.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_promote_cache(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<PromoteCacheBaseRequestJson>,
) -> Result<(StatusCode, JsonResponse<CacheBaseEnvelopeJson>), HttpGatewayError> {
    let resp = state
        .service
        .promote_cache_base(TonicRequest::new(PromoteCacheBaseRequest {
            source_disk_id: body.source_disk_id,
            cache_key: body.cache_key,
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let cache = resp.cache.ok_or_else(|| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "PromoteCacheBase response omitted cache metadata",
        )
    })?;
    Ok((
        StatusCode::CREATED,
        JsonResponse(CacheBaseEnvelopeJson {
            cache: cache.into(),
        }),
    ))
}

pub(super) async fn handle_delete_cache(
    State(state): State<GatewayState>,
    Path(key): Path<String>,
) -> Result<JsonResponse<DeleteCacheBaseResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .delete_cache_base(TonicRequest::new(DeleteCacheBaseRequest { cache_key: key }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(DeleteCacheBaseResponseJson {
        cache_key: resp.cache_key,
        deleted: resp.deleted,
    }))
}

fn cache_info_to_json(info: CacheBaseInfo) -> CacheBaseInfoJson {
    CacheBaseInfoJson {
        key: info.key.as_str().to_owned(),
        digest_sha256: info.digest_sha256,
        logical_bytes: info.logical_bytes,
        allocated_bytes: info.allocated_bytes,
        block_size: info.block_size,
    }
}

pub(super) async fn handle_hydrate_cache(
    State(state): State<GatewayState>,
    Path(key): Path<String>,
) -> Result<JsonResponse<HydrateCacheResponseJson>, HttpGatewayError> {
    let Some(hydrator) = state.manager.artifact_hydrator() else {
        return Err(HttpGatewayError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "artifact S3/R2 store is not configured",
        ));
    };
    let cache_key = CacheKey::try_new(&key)
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;
    let (status, info) = hydrator
        .hydrate_cache_base(state.manager.disks(), &cache_key)
        .await
        .map_err(|err| match err.downcast_ref::<DiskError>() {
            Some(DiskError::QuotaExceeded { .. }) => HttpGatewayError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                "resource_exhausted",
                err.to_string(),
            ),
            _ => HttpGatewayError::new(
                StatusCode::BAD_GATEWAY,
                "artifact_hydration_failed",
                format!("failed hydrating cache '{}': {err}", cache_key.as_str()),
            ),
        })?;
    Ok(JsonResponse(HydrateCacheResponseJson {
        cache_key: cache_key.as_str().to_owned(),
        status: status.as_str().to_owned(),
        cache: info.map(cache_info_to_json),
    }))
}

pub(super) async fn handle_publish_cache(
    State(state): State<GatewayState>,
    Path(key): Path<String>,
) -> Result<JsonResponse<PublishCacheResponseJson>, HttpGatewayError> {
    let Some(hydrator) = state.manager.artifact_hydrator() else {
        return Err(HttpGatewayError::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            "artifact S3/R2 store is not configured",
        ));
    };
    let cache_key = CacheKey::try_new(&key)
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;
    let manifest = hydrator
        .publish_cache_base(state.manager.disks(), &cache_key)
        .await
        .map_err(|err| match err.downcast_ref::<DiskError>() {
            Some(DiskError::NotFound(_)) => HttpGatewayError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("cache base '{}' not found locally", cache_key.as_str()),
            ),
            _ => HttpGatewayError::new(
                StatusCode::BAD_GATEWAY,
                "artifact_publish_failed",
                format!("failed publishing cache '{}': {err}", cache_key.as_str()),
            ),
        })?;
    Ok(JsonResponse(PublishCacheResponseJson {
        cache_key: manifest.cache_key,
        sha256: manifest.sha256,
        logical_bytes: manifest.logical_bytes,
        compressed_bytes: manifest.compressed_bytes,
        updated_at_ms: manifest.updated_at_ms,
    }))
}

pub(super) async fn handle_list_workspace_branches(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<ListWorkspaceBranchesResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .list_workspace_branches(TonicRequest::new(ListWorkspaceBranchesRequest {}))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(ListWorkspaceBranchesResponseJson {
        branches: resp.branches.into_iter().map(Into::into).collect(),
    }))
}

pub(super) async fn handle_snapshot_workspace(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<SnapshotWorkspaceRequestJson>,
) -> Result<(StatusCode, JsonResponse<SnapshotWorkspaceResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .snapshot_workspace(TonicRequest::new(body.into()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok((StatusCode::CREATED, JsonResponse(resp.into())))
}

pub(super) async fn handle_fork_workspace_branch(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<ForkWorkspaceBranchRequestJson>,
) -> Result<(StatusCode, JsonResponse<ForkWorkspaceBranchResponseJson>), HttpGatewayError> {
    let resp = state
        .service
        .fork_workspace_branch(TonicRequest::new(body.into()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok((
        StatusCode::CREATED,
        JsonResponse(ForkWorkspaceBranchResponseJson {
            branch: resp.branch.map(Into::into),
        }),
    ))
}

pub(super) async fn handle_delete_workspace_branch(
    State(state): State<GatewayState>,
    Path(branch): Path<String>,
) -> Result<JsonResponse<DeletedResponseJson>, HttpGatewayError> {
    let branch = branch.strip_prefix('/').unwrap_or(&branch).to_string();
    state
        .service
        .delete_workspace_branch(TonicRequest::new(DeleteWorkspaceBranchRequest { branch }))
        .await
        .map_err(HttpGatewayError::from)?;
    Ok(JsonResponse(DeletedResponseJson { deleted: true }))
}

pub(super) async fn handle_diff_workspace(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<DiffWorkspaceRequestJson>,
) -> Result<JsonResponse<DiffWorkspaceResponseJson>, HttpGatewayError> {
    let detailed = state
        .manager
        .workspaces()
        .diff_workspace_detailed(body.into())
        .await
        .map_err(|err| HttpGatewayError::from(crate::service::map_sandbox_error(err)))?;
    Ok(JsonResponse(super::convert::diff_detailed_to_json(
        detailed,
    )))
}

pub(super) async fn handle_sync_workspace_to(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<SyncWorkspaceToRequestJson>,
) -> Result<JsonResponse<SyncWorkspaceToResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .sync_workspace_to_sandbox(TonicRequest::new(body.into()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(resp.into()))
}

pub(super) async fn handle_sync_workspace_from(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<SyncWorkspaceFromRequestJson>,
) -> Result<JsonResponse<SyncWorkspaceFromResponseJson>, HttpGatewayError> {
    let resp = state
        .service
        .sync_workspace_from_sandbox(TonicRequest::new(body.into()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    Ok(JsonResponse(resp.into()))
}

pub(super) async fn handle_merge_back_workspace(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<MergeBackWorkspaceRequestJson>,
) -> Result<JsonResponse<MergeBackWorkspaceResponseJson>, HttpGatewayError> {
    let allow_high_risk = body.allow_high_risk_paths;
    let res = state
        .manager
        .workspaces()
        .merge_back_detailed(body.into(), allow_high_risk)
        .await
        .map_err(|err| match err {
            crate::workspace_cas::MergeBackDetailedError::Cas(cas_err) => match cas_err {
                pumice_cas::CasError::UnsafeMergePath { .. } => HttpGatewayError::new(
                    StatusCode::BAD_REQUEST,
                    "unsafe_merge_path",
                    cas_err.to_string(),
                ),
                pumice_cas::CasError::HighRiskMergeBlocked { ref warnings } => {
                    let paths: Vec<&str> = warnings.iter().map(|w| w.path.as_str()).collect();
                    HttpGatewayError::conflict(
                        "high_risk_merge_blocked",
                        format!("{cas_err} [{}]", paths.join(", ")),
                    )
                }
                other => HttpGatewayError::from(crate::service::map_sandbox_error(
                    crate::workspace_cas::map_cas_error(other),
                )),
            },
            crate::workspace_cas::MergeBackDetailedError::Sandbox(sb_err) => {
                HttpGatewayError::from(crate::service::map_sandbox_error(sb_err))
            }
        })?;
    let mut json_resp: MergeBackWorkspaceResponseJson = res.response.into();
    json_resp.security_warnings = res
        .security_warnings
        .into_iter()
        .map(|w| super::types::MergeSecurityWarningJson {
            path: w.path.as_str().to_string(),
            reason: w.reason,
        })
        .collect();
    Ok(JsonResponse(json_resp))
}

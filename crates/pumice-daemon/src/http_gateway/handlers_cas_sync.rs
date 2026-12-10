use std::collections::{BTreeMap, HashSet, VecDeque};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use pumice_cas::{
    BranchName, CasError, CommitOptions, Compression, Digest, FlatEntry, RelPath, WorkspaceStore,
};
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;

use crate::service::map_sandbox_error;
use crate::workspace_cas::map_cas_error;

use super::GatewayState;
use super::auth::AuthPrincipal;
use super::lease_auth::LeaseTokenScope;
use super::types::{
    HttpGatewayError, JsonBody, JsonResponse, deserialize_null_default, encode_base64,
};

/// Maximum accepted raw blob upload size for `PUT /v1/cas/blobs/{digest}` (64 MiB).
pub const MAX_CAS_BLOB_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CasMissingBlobsRequestJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasMissingBlobsResponseJson {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasPutBlobResponseJson {
    pub digest: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CasCommitRequestJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub branch: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub entries: BTreeMap<String, FlatEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub message: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub author: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasCommitResponseJson {
    pub branch: String,
    pub commit_id: String,
    pub tree_id: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub symlink_count: u64,
    pub total_bytes: u64,
    pub deduplicated_blobs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CasExportDeltaRequestJson {
    #[serde(default)]
    pub base_commit: Option<String>,
    #[serde(default)]
    pub base_branch: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub target_branch: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasExportDeltaResponseJson {
    pub base_tree: String,
    pub target_tree: String,
    pub target_commit_id: String,
    pub compression: String,
    pub archive_b64: String,
    pub deletes: Vec<String>,
    pub unchanged_entries: u64,
    pub unchanged_bytes: u64,
    pub transfer_bytes: u64,
}

fn map_cas_http_error(err: CasError) -> HttpGatewayError {
    match err {
        CasError::UnsafeMergePath { .. } => HttpGatewayError::new(
            StatusCode::BAD_REQUEST,
            "unsafe_merge_path",
            err.to_string(),
        ),
        CasError::HighRiskMergeBlocked { ref warnings } => {
            let paths: Vec<&str> = warnings.iter().map(|w| w.path.as_str()).collect();
            HttpGatewayError::conflict(
                "high_risk_merge_blocked",
                format!("{err} [{}]", paths.join(", ")),
            )
        }
        other => HttpGatewayError::from(map_sandbox_error(map_cas_error(other))),
    }
}

async fn run_cas_blocking<F, T>(f: F) -> Result<T, HttpGatewayError>
where
    F: FnOnce() -> Result<T, HttpGatewayError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|err| {
        HttpGatewayError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            format!("CAS worker task failed: {err}"),
        )
    })?
}

fn parse_digest_param(raw: &str) -> Result<Digest, HttpGatewayError> {
    Digest::from_hex(raw).map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))
}

fn resolve_base_tree(
    store: &WorkspaceStore,
    base_commit: Option<&str>,
    base_branch: Option<&str>,
) -> Result<Digest, HttpGatewayError> {
    let commit_ref = base_commit.filter(|s| !s.is_empty());
    let branch_ref = base_branch.filter(|s| !s.is_empty());

    match (commit_ref, branch_ref) {
        (Some(_), Some(_)) => Err(HttpGatewayError::invalid_argument(
            "specify only one of `base_commit` or `base_branch`",
        )),
        (None, None) => Err(HttpGatewayError::invalid_argument(
            "either `base_commit` or `base_branch` is required",
        )),
        (Some(raw_digest), None) => {
            let digest = parse_digest_param(raw_digest)?;
            if let Ok(commit) = store.get_commit(digest) {
                return Ok(commit.tree);
            }
            if store.objects().get_tree(digest).is_ok() {
                return Ok(digest);
            }
            Err(HttpGatewayError::not_found(format!(
                "base commit or tree `{raw_digest}` not found"
            )))
        }
        (None, Some(raw_branch)) => {
            let branch = BranchName::parse(raw_branch).map_err(map_cas_http_error)?;
            let head = store.branch_head(&branch).map_err(map_cas_http_error)?;
            let commit = store.get_commit(head).map_err(map_cas_http_error)?;
            Ok(commit.tree)
        }
    }
}

fn ensure_lease_branch_access(
    scope: &LeaseTokenScope,
    requested_branch: &str,
) -> Result<(), HttpGatewayError> {
    if !scope.allow_cas_sync {
        return Err(HttpGatewayError::forbidden(
            "lease token lacks allow_cas_sync capability",
        ));
    }
    match scope.workspace_branch.as_deref() {
        Some(bound) if bound == requested_branch => Ok(()),
        Some(_) => Err(HttpGatewayError::forbidden(
            "lease token is bound to a different workspace branch",
        )),
        None => Err(HttpGatewayError::forbidden(
            "lease token is not bound to a workspace branch",
        )),
    }
}

fn is_commit_ancestor(
    store: &WorkspaceStore,
    head_commit: Digest,
    target_commit: Digest,
) -> Result<bool, HttpGatewayError> {
    const MAX_ANCESTRY_VISITS: usize = 4096;
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([head_commit]);

    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur) {
            continue;
        }
        if cur == target_commit {
            return Ok(true);
        }
        if visited.len() >= MAX_ANCESTRY_VISITS {
            break;
        }
        if let Ok(commit) = store.get_commit(cur) {
            for parent in commit.parents {
                if !visited.contains(&parent) {
                    queue.push_back(parent);
                }
            }
        }
    }
    Ok(false)
}

fn lease_branch_blob_digests(
    store: &WorkspaceStore,
    scope: &LeaseTokenScope,
) -> Result<HashSet<Digest>, HttpGatewayError> {
    if !scope.allow_cas_sync {
        return Err(HttpGatewayError::forbidden(
            "lease token lacks allow_cas_sync capability",
        ));
    }
    let Some(ref raw_branch) = scope.workspace_branch else {
        return Err(HttpGatewayError::forbidden(
            "lease token is not bound to a workspace branch",
        ));
    };
    let branch = BranchName::parse(raw_branch)
        .map_err(|_| HttpGatewayError::forbidden("invalid lease workspace branch"))?;
    match store.branch_head(&branch) {
        Ok(head) => {
            let commit = store.get_commit(head).map_err(map_cas_http_error)?;
            let flat = store
                .objects()
                .flatten_tree(commit.tree)
                .map_err(map_cas_http_error)?;
            Ok(flat.values().filter_map(FlatEntry::file_digest).collect())
        }
        Err(CasError::BranchNotFound { .. }) => Ok(HashSet::new()),
        Err(other) => Err(map_cas_http_error(other)),
    }
}

fn lease_uploaded_digests(state: &GatewayState, token_id: &str) -> HashSet<Digest> {
    state
        .lease_uploaded_blobs
        .read()
        .ok()
        .and_then(|map| map.get(token_id).cloned())
        .unwrap_or_default()
}

pub(super) async fn handle_missing_blobs(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    JsonBody(body): JsonBody<CasMissingBlobsRequestJson>,
) -> Result<JsonResponse<CasMissingBlobsResponseJson>, HttpGatewayError> {
    let mut parsed = Vec::with_capacity(body.digests.len());
    for raw in &body.digests {
        parsed.push(parse_digest_param(raw)?);
    }
    let store = state.manager.workspaces().store().clone();

    let missing = if let AuthPrincipal::Lease(scope) = principal {
        let uploaded = lease_uploaded_digests(&state, &scope.token_id);
        let (authorized_set, missing_authorized) = run_cas_blocking({
            let store = store.clone();
            let parsed = parsed.clone();
            move || {
                let reachable = lease_branch_blob_digests(&store, &scope)?;
                let mut authorized_set = HashSet::new();
                let mut authorized = Vec::new();
                for digest in parsed {
                    if (reachable.contains(&digest) || uploaded.contains(&digest))
                        && authorized_set.insert(digest)
                    {
                        authorized.push(digest);
                    }
                }
                let missing_authorized = store.missing_blobs(&authorized);
                Ok((authorized_set, missing_authorized))
            }
        })
        .await?;

        let still_missing: HashSet<Digest> =
            if let Some(hydrator) = state.manager.artifact_hydrator() {
                hydrator
                    .hydrate_cas_blobs(&store, &missing_authorized)
                    .await
                    .into_iter()
                    .collect()
            } else {
                missing_authorized.into_iter().collect()
            };

        parsed
            .into_iter()
            .filter(|d| !authorized_set.contains(d) || still_missing.contains(d))
            .map(|d| d.to_hex())
            .collect()
    } else {
        let missing_digests = run_cas_blocking({
            let store = store.clone();
            move || Ok(store.missing_blobs(&parsed))
        })
        .await?;

        let remaining = if let Some(hydrator) = state.manager.artifact_hydrator() {
            hydrator.hydrate_cas_blobs(&store, &missing_digests).await
        } else {
            missing_digests
        };
        remaining.into_iter().map(|d| d.to_hex()).collect()
    };

    Ok(JsonResponse(CasMissingBlobsResponseJson { missing }))
}

pub(super) async fn handle_put_blob(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(digest_hex): Path<String>,
    req: Request,
) -> Result<JsonResponse<CasPutBlobResponseJson>, HttpGatewayError> {
    let expected = parse_digest_param(&digest_hex)?;

    let declared_len = match req.headers().get(CONTENT_LENGTH) {
        Some(val) => {
            let s = val
                .to_str()
                .map_err(|_| HttpGatewayError::invalid_argument("invalid Content-Length header"))?;
            let len = s
                .trim()
                .parse::<usize>()
                .map_err(|_| HttpGatewayError::invalid_argument("invalid Content-Length header"))?;
            if len > MAX_CAS_BLOB_BYTES {
                return Err(HttpGatewayError::payload_too_large(format!(
                    "blob upload size {len} exceeds {MAX_CAS_BLOB_BYTES} byte limit"
                )));
            }
            len
        }
        None => 0,
    };

    let mut data_stream = req.into_body().into_data_stream();
    let mut bytes = Vec::with_capacity(declared_len.min(1024 * 1024));
    while let Some(frame_res) = data_stream.next().await {
        let frame = frame_res.map_err(|err| {
            HttpGatewayError::invalid_argument(format!("failed to read request body: {err}"))
        })?;
        if frame.is_empty() {
            continue;
        }
        let next_len = bytes.len().checked_add(frame.len()).ok_or_else(|| {
            HttpGatewayError::payload_too_large(format!(
                "blob upload exceeds {MAX_CAS_BLOB_BYTES} byte limit"
            ))
        })?;
        if next_len > MAX_CAS_BLOB_BYTES {
            return Err(HttpGatewayError::payload_too_large(format!(
                "blob upload exceeds {MAX_CAS_BLOB_BYTES} byte limit"
            )));
        }
        bytes.extend_from_slice(&frame);
    }

    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let raw = bytes::Bytes::from(bytes);
    let store = state.manager.workspaces().store().clone();
    run_cas_blocking({
        let raw_ref = raw.clone();
        move || {
            store
                .put_verified_blob(expected, &raw_ref)
                .map_err(|err| match err {
                    CasError::CorruptObject { .. } => {
                        HttpGatewayError::invalid_argument(err.to_string())
                    }
                    other => map_cas_http_error(other),
                })
        }
    })
    .await?;

    if let AuthPrincipal::Lease(ref scope) = principal
        && let Ok(mut uploaded) = state.lease_uploaded_blobs.write()
    {
        uploaded
            .entry(scope.token_id.clone())
            .or_default()
            .insert(expected);
    }

    if let Some(hydrator) = state.manager.artifact_hydrator() {
        hydrator.publish_cas_blob_async(expected, raw);
    }

    Ok(JsonResponse(CasPutBlobResponseJson {
        digest: expected.to_hex(),
        size,
    }))
}

pub(super) async fn handle_get_blob(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(digest_hex): Path<String>,
) -> Result<Response, HttpGatewayError> {
    let digest = parse_digest_param(&digest_hex)?;
    let store = state.manager.workspaces().store().clone();
    let uploaded = match &principal {
        AuthPrincipal::Lease(scope) => lease_uploaded_digests(&state, &scope.token_id),
        _ => HashSet::new(),
    };
    let maybe_bytes = run_cas_blocking({
        let store = store.clone();
        move || {
            if let AuthPrincipal::Lease(ref scope) = principal {
                let reachable = lease_branch_blob_digests(&store, scope)?;
                if !reachable.contains(&digest) && !uploaded.contains(&digest) {
                    return Err(HttpGatewayError::forbidden(
                        "blob is not reachable from the lease workspace branch",
                    ));
                }
            }
            match store.objects().get_blob(digest) {
                Ok(b) => Ok(Some(b)),
                Err(CasError::ObjectNotFound { .. }) => Ok(None),
                Err(other) => Err(map_cas_http_error(other)),
            }
        }
    })
    .await?;

    let bytes = match maybe_bytes {
        Some(b) => b,
        None => {
            let hydrated = match state.manager.artifact_hydrator() {
                Some(hydrator) => {
                    hydrator
                        .hydrate_cas_blob(&store, digest)
                        .await
                        .map_err(|err| {
                            HttpGatewayError::new(
                                StatusCode::BAD_GATEWAY,
                                "artifact_hydration_failed",
                                format!("hydrating CAS blob failed: {err}"),
                            )
                        })?
                }
                None => None,
            };
            hydrated.ok_or_else(|| {
                map_cas_http_error(CasError::ObjectNotFound {
                    kind: "blob",
                    digest: digest.to_hex(),
                })
            })?
        }
    };

    let content_len = bytes.len().to_string();
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(val) = HeaderValue::from_str(&content_len) {
        resp.headers_mut().insert(CONTENT_LENGTH, val);
    }
    Ok(resp)
}

pub(super) async fn handle_commit_flat_tree(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    JsonBody(body): JsonBody<CasCommitRequestJson>,
) -> Result<(StatusCode, JsonResponse<CasCommitResponseJson>), HttpGatewayError> {
    let branch = BranchName::parse(&body.branch).map_err(map_cas_http_error)?;
    let lease_check = match &principal {
        AuthPrincipal::Lease(scope) => {
            ensure_lease_branch_access(scope, branch.as_str())?;
            Some((
                scope.clone(),
                lease_uploaded_digests(&state, &scope.token_id),
            ))
        }
        _ => None,
    };
    let mut flat_entries = BTreeMap::new();
    for (raw_path, entry) in body.entries {
        let rel = RelPath::parse(&raw_path).map_err(map_cas_http_error)?;
        flat_entries.insert(rel, entry);
    }

    let message = if body.message.is_empty() {
        "remote cas commit".to_owned()
    } else {
        body.message
    };
    let mut opts = CommitOptions::new(message);
    if !body.author.is_empty() {
        opts.author = Some(body.author);
    }

    let store = state.manager.workspaces().store().clone();
    let result = run_cas_blocking(move || {
        if let Some((ref scope, ref uploaded)) = lease_check {
            let reachable = lease_branch_blob_digests(&store, scope)?;
            for entry in flat_entries.values() {
                if let Some(digest) = entry.file_digest()
                    && !reachable.contains(&digest)
                    && !uploaded.contains(&digest)
                {
                    return Err(HttpGatewayError::forbidden(
                        "commit references blob digest not reachable from lease workspace branch or uploaded by this lease",
                    ));
                }
            }
        }
        let snap = store
            .commit_flat_tree(&branch, flat_entries, &opts)
            .map_err(|err| match err {
                CasError::CorruptObject { .. } => {
                    HttpGatewayError::invalid_argument(err.to_string())
                }
                other => map_cas_http_error(other),
            })?;
        let commit_id = store.branch_head(&branch).map_err(map_cas_http_error)?;
        Ok(CasCommitResponseJson {
            branch: branch.as_str().to_owned(),
            commit_id: commit_id.to_hex(),
            tree_id: snap.tree.to_hex(),
            file_count: snap.files,
            dir_count: snap.dirs,
            symlink_count: snap.symlinks,
            total_bytes: snap.total_bytes,
            deduplicated_blobs: snap.deduplicated_blobs,
        })
    })
    .await?;

    Ok((StatusCode::CREATED, JsonResponse(result)))
}

pub(super) async fn handle_export_delta(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    JsonBody(body): JsonBody<CasExportDeltaRequestJson>,
) -> Result<JsonResponse<CasExportDeltaResponseJson>, HttpGatewayError> {
    let target_branch = BranchName::parse(&body.target_branch).map_err(map_cas_http_error)?;
    if let AuthPrincipal::Lease(ref scope) = principal {
        ensure_lease_branch_access(scope, target_branch.as_str())?;
    }
    let base_commit = body.base_commit;
    let base_branch = body.base_branch;
    let store = state.manager.workspaces().store().clone();

    let result = run_cas_blocking(move || {
        let target_commit_id = store
            .branch_head(&target_branch)
            .map_err(map_cas_http_error)?;
        let target_commit = store
            .get_commit(target_commit_id)
            .map_err(map_cas_http_error)?;
        if let AuthPrincipal::Lease(_) = principal {
            if let Some(raw_branch) = base_branch.as_deref().filter(|s| !s.is_empty())
                && raw_branch != target_branch.as_str()
            {
                return Err(HttpGatewayError::forbidden(
                    "lease token cannot reference a different base_branch",
                ));
            }
            if let Some(raw_commit) = base_commit.as_deref().filter(|s| !s.is_empty()) {
                let base_digest = parse_digest_param(raw_commit)?;
                if !is_commit_ancestor(&store, target_commit_id, base_digest)? {
                    return Err(HttpGatewayError::forbidden(
                        "base_commit is not an ancestor of the lease workspace branch",
                    ));
                }
            }
        }
        let base_tree = resolve_base_tree(&store, base_commit.as_deref(), base_branch.as_deref())?;
        let bundle = store
            .export_delta_bundle(base_tree, target_commit.tree, Compression::Gzip)
            .map_err(map_cas_http_error)?;

        Ok(CasExportDeltaResponseJson {
            base_tree: bundle.base_tree.to_hex(),
            target_tree: bundle.target_tree.to_hex(),
            target_commit_id: target_commit_id.to_hex(),
            compression: "gzip".to_owned(),
            archive_b64: encode_base64(&bundle.archive),
            deletes: bundle
                .deletes
                .into_iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
            unchanged_entries: bundle.unchanged_entries,
            unchanged_bytes: bundle.unchanged_bytes,
            transfer_bytes: bundle.transfer_bytes,
        })
    })
    .await?;

    Ok(JsonResponse(result))
}

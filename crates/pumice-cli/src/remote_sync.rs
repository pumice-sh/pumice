//! Remote CAS workspace synchronization (`push --remote`, `pull --remote`, `merge-back --remote`).
//!
//! Uses `WorkspaceStore::scan_directory_manifest` locally with an ephemeral `TempDir` CAS store,
//! negotiates missing blobs via `/v1/cas/missing-blobs`, uploads missing blobs to
//! `/v1/cas/blobs/{digest}`, commits flat manifests to `/v1/cas/commits`, and pulls/applies
//! remote delta bundles from `/v1/cas/export-delta` with full `pumice_cas` Invariant I7,
//! `.git` hard-block, and Host-RCE `merge_guard` enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use bytes::Bytes;
use pumice_cas::classify_high_risk_path;
use pumice_cas::{
    BranchName, CasError, CommitOptions, Compression, DeltaBundle, DiffEntry, Digest, DriftPolicy,
    DriftReason, FlatEntry, GitDirPolicy, HostDriftConflict, IngestOptions, MergeBackOptions,
    MergeBackPlan, MergeSecurityWarning, RelPath, TreeDiff, WorkspaceStore,
};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::remote_http::{
    DEFAULT_MAX_RESPONSE_BYTES, EXPORT_DELTA_MAX_RESPONSE_BYTES, RemoteHttpClient,
};

/// Maximum single blob upload size accepted by `PUT /v1/cas/blobs/{digest}` (64 MiB).
pub const MAX_CAS_BLOB_BYTES: usize = 64 * 1024 * 1024;

const MISSING_BLOBS_BATCH_SIZE: usize = 10_000;

#[derive(Debug, Serialize)]
struct CasMissingBlobsRequest {
    digests: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CasMissingBlobsResponse {
    missing: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[expect(
    dead_code,
    reason = "fields are deserialized to validate the remote PUT blob JSON response schema"
)]
struct CasPutBlobResponse {
    digest: String,
    size: u64,
}

#[derive(Debug, Serialize)]
struct CasCommitRequest {
    branch: String,
    entries: BTreeMap<String, FlatEntry>,
    message: String,
    author: String,
}

#[derive(Debug, Deserialize)]
struct CasCommitResponse {
    branch: String,
    commit_id: String,
    tree_id: String,
    file_count: u64,
    dir_count: u64,
    symlink_count: u64,
    total_bytes: u64,
    deduplicated_blobs: u64,
}

#[derive(Debug, Serialize)]
struct CasExportDeltaRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    base_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    base_branch: Option<String>,
    target_branch: String,
}

#[derive(Debug, Deserialize)]
struct CasExportDeltaResponse {
    base_tree: String,
    target_tree: String,
    target_commit_id: String,
    compression: String,
    archive_b64: String,
    deletes: Vec<String>,
    unchanged_entries: u64,
    unchanged_bytes: u64,
    transfer_bytes: u64,
}

#[derive(Debug, Serialize)]
struct CasWorkspaceDiffRequest {
    base_ref: String,
    target_ref: String,
    include_patch: bool,
    context_lines: u32,
}

#[derive(Debug, Deserialize)]
struct CasWorkspaceDiffEntry {
    path: String,
    kind: String,
    old_kind: String,
    new_kind: String,
    old_size: u64,
    new_size: u64,
    #[serde(default)]
    old_digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CasWorkspaceDiffResponse {
    entries: Vec<CasWorkspaceDiffEntry>,
}

/// Request JSON matching `MergeBackWorkspaceRequestJson` on `POST /v1/workspaces/merge-back`.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteMergeBackRequest {
    pub base_ref: String,
    pub target_ref: String,
    pub host_dir: String,
    pub dry_run: bool,
    pub drift_policy: &'static str,
    pub git_mode: &'static str,
    pub git_branch: String,
    pub git_base_rev: String,
    pub git_allow_dirty: bool,
    pub commit_message: String,
    pub author_name: String,
    pub author_email: String,
    pub allow_high_risk_paths: bool,
}

/// Security warning returned by remote merge-back or pull.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteMergeSecurityWarning {
    pub path: String,
    pub reason: String,
}

impl From<&MergeSecurityWarning> for RemoteMergeSecurityWarning {
    fn from(w: &MergeSecurityWarning) -> Self {
        Self {
            path: w.path.as_str().to_owned(),
            reason: w.reason.clone(),
        }
    }
}

/// Diff stats returned by remote `merge-back` or `pull`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemoteDiffStats {
    pub added: u64,
    pub deleted: u64,
    pub modified: u64,
    pub bytes_added: u64,
    pub bytes_deleted: u64,
}

impl RemoteDiffStats {
    fn from_tree_diff(diff: &TreeDiff) -> Self {
        let mut bytes_added = 0u64;
        let mut bytes_deleted = 0u64;
        for entry in &diff.entries {
            match entry {
                DiffEntry::Added { entry, .. } => {
                    bytes_added = bytes_added.saturating_add(entry.file_size());
                }
                DiffEntry::Deleted { previous, .. } => {
                    bytes_deleted = bytes_deleted.saturating_add(previous.file_size());
                }
                DiffEntry::Modified {
                    previous, current, ..
                }
                | DiffEntry::TypeChanged {
                    previous, current, ..
                } => {
                    bytes_deleted = bytes_deleted.saturating_add(previous.file_size());
                    bytes_added = bytes_added.saturating_add(current.file_size());
                }
            }
        }
        Self {
            added: diff.stats.added,
            deleted: diff.stats.deleted,
            modified: diff.stats.modified.saturating_add(diff.stats.type_changed),
            bytes_added,
            bytes_deleted,
        }
    }
}

/// Drift entry returned by remote `merge-back` or `pull`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDriftEntry {
    pub path: String,
    pub reason: String,
}

impl From<&HostDriftConflict> for RemoteDriftEntry {
    fn from(c: &HostDriftConflict) -> Self {
        let reason = match c.reason {
            DriftReason::ModifiedOnHost => "modified_on_host",
            DriftReason::DeletedOnHost => "deleted_on_host",
            DriftReason::AddedOnHost => "added_on_host",
            DriftReason::TypeChangedOnHost => "type_changed_on_host",
            _ => "host_drift",
        };
        Self {
            path: c.path.as_str().to_owned(),
            reason: reason.to_owned(),
        }
    }
}

/// Response JSON returned by `POST /v1/workspaces/merge-back`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteMergeBackResponse {
    pub applied: bool,
    pub dry_run: bool,
    pub base_tree: String,
    pub target_tree: String,
    pub stats: RemoteDiffStats,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unified_patch: String,
    pub conflicting_drift: Vec<RemoteDriftEntry>,
    pub non_conflicting_drift: Vec<RemoteDriftEntry>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub git_commit_oid: String,
    #[serde(default)]
    pub security_warnings: Vec<RemoteMergeSecurityWarning>,
}

/// Summary returned by [`remote_push`].
#[derive(Debug, Clone, Serialize)]
pub struct RemotePushReport {
    pub branch: String,
    pub dry_run: bool,
    pub commit_id: String,
    pub tree_id: String,
    pub file_count: u64,
    pub dir_count: u64,
    pub symlink_count: u64,
    pub total_bytes: u64,
    pub missing_blobs: u64,
    pub uploaded_blobs: u64,
    pub uploaded_bytes: u64,
    pub deduplicated_blobs: u64,
}

/// Summary returned by [`remote_pull`].
#[derive(Debug, Clone, Serialize)]
pub struct RemotePullReport {
    pub branch: String,
    pub base_ref: String,
    pub target_commit_id: String,
    pub base_tree: String,
    pub target_tree: String,
    pub base_matched_local: bool,
    pub applied: bool,
    pub dry_run: bool,
    pub stats: RemoteDiffStats,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub unified_patch: String,
    pub conflicting_drift: Vec<RemoteDriftEntry>,
    pub non_conflicting_drift: Vec<RemoteDriftEntry>,
    pub security_warnings: Vec<RemoteMergeSecurityWarning>,
    pub unchanged_entries: u64,
    pub unchanged_bytes: u64,
    pub transfer_bytes: u64,
}

/// Scan `local_dir`, upload missing blobs incrementally to `client`, and commit to `branch`.
///
/// # Errors
/// Returns an error if `branch` or `local_dir` fails validation, scanning detects Invariant I7
/// violations, any blob exceeds 64 MiB, or remote HTTP CAS endpoints fail.
pub async fn remote_push(
    client: &RemoteHttpClient,
    local_dir: &Path,
    branch: &str,
    message: Option<&str>,
    author: Option<&str>,
    dry_run: bool,
) -> Result<RemotePushReport> {
    let parsed_branch = BranchName::parse(branch)
        .map_err(|err| anyhow!("invalid workspace branch `{branch}`: {err}"))?;
    validate_local_dir_target(local_dir)?;

    let local_owned = local_dir.to_path_buf();
    let scan = tokio::task::spawn_blocking(move || scan_local_workspace(&local_owned))
        .await
        .context("local workspace scan task panicked")??;

    let digest_hexes: Vec<String> = scan.blob_paths.keys().map(Digest::to_hex).collect();
    let mut missing_hexes = Vec::new();
    let mut seen_missing = BTreeSet::new();
    for chunk in digest_hexes.chunks(MISSING_BLOBS_BATCH_SIZE) {
        let resp: CasMissingBlobsResponse = client
            .post_json(
                "/v1/cas/missing-blobs",
                &CasMissingBlobsRequest {
                    digests: chunk.to_vec(),
                },
                DEFAULT_MAX_RESPONSE_BYTES,
            )
            .await?;
        for hex in resp.missing {
            if seen_missing.insert(hex.clone()) {
                missing_hexes.push(hex);
            }
        }
    }

    let mut missing_digests = Vec::with_capacity(missing_hexes.len());
    let mut missing_bytes: u64 = 0;
    for hex in &missing_hexes {
        let digest = Digest::from_hex(hex)
            .with_context(|| format!("gateway returned invalid digest `{hex}`"))?;
        if !scan.blob_paths.contains_key(&digest) {
            bail!("gateway requested unexpected digest `{hex}` not present in local scan");
        }
        let size = scan.blob_sizes.get(&digest).copied().unwrap_or(0);
        if size > MAX_CAS_BLOB_BYTES as u64 {
            bail!(
                "local file for blob `{hex}` is {size} bytes, exceeding {MAX_CAS_BLOB_BYTES} byte upload limit"
            );
        }
        missing_bytes = missing_bytes.saturating_add(size);
        missing_digests.push(digest);
    }

    let missing_count = u64::try_from(missing_digests.len()).unwrap_or(u64::MAX);
    let unique_count = u64::try_from(scan.blob_paths.len()).unwrap_or(u64::MAX);

    if dry_run {
        return Ok(RemotePushReport {
            branch: parsed_branch.as_str().to_owned(),
            dry_run: true,
            commit_id: String::new(),
            tree_id: String::new(),
            file_count: scan.file_count,
            dir_count: scan.dir_count,
            symlink_count: scan.symlink_count,
            total_bytes: scan.total_bytes,
            missing_blobs: missing_count,
            uploaded_blobs: 0,
            uploaded_bytes: missing_bytes,
            deduplicated_blobs: unique_count.saturating_sub(missing_count),
        });
    }

    let mut uploaded_bytes: u64 = 0;
    for digest in &missing_digests {
        let path = scan
            .blob_paths
            .get(digest)
            .context("missing path for scanned digest")?
            .clone();
        let expected = *digest;
        let data =
            tokio::task::spawn_blocking(move || read_verified_blob_nofollow(&path, expected))
                .await
                .context("blob read task panicked")??;
        uploaded_bytes =
            uploaded_bytes.saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        let endpoint = format!("/v1/cas/blobs/{}", expected.to_hex());
        let _: CasPutBlobResponse = client
            .put_bytes(
                &endpoint,
                "application/octet-stream",
                Bytes::from(data),
                DEFAULT_MAX_RESPONSE_BYTES,
            )
            .await?;
    }

    let mut json_entries = BTreeMap::new();
    for (rel, entry) in scan.entries {
        json_entries.insert(rel.as_str().to_owned(), entry);
    }

    let commit_resp: CasCommitResponse = client
        .post_json(
            "/v1/cas/commits",
            &CasCommitRequest {
                branch: parsed_branch.as_str().to_owned(),
                entries: json_entries,
                message: message.unwrap_or("remote push from pumice cli").to_owned(),
                author: author.unwrap_or("").to_owned(),
            },
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .await?;

    Ok(RemotePushReport {
        branch: commit_resp.branch,
        dry_run: false,
        commit_id: commit_resp.commit_id,
        tree_id: commit_resp.tree_id,
        file_count: commit_resp.file_count,
        dir_count: commit_resp.dir_count,
        symlink_count: commit_resp.symlink_count,
        total_bytes: commit_resp.total_bytes,
        missing_blobs: missing_count,
        uploaded_blobs: missing_count,
        uploaded_bytes,
        deduplicated_blobs: commit_resp.deduplicated_blobs,
    })
}

/// Export an incremental delta from `base_ref -> target_branch` on `client` and safely apply it
/// to `local_dir` using `pumice_cas` Invariant I7 + `.git` hard-block + Host-RCE `merge_guard`.
///
/// # Errors
/// Returns an error if arguments or local paths are invalid, the delta fails verification,
/// any `.git` path is touched, host drift conflicts occur, or high-risk auto-execution paths are
/// touched without `allow_high_risk`.
pub async fn remote_pull(
    client: &RemoteHttpClient,
    local_dir: &Path,
    base_ref: &str,
    target_branch: &str,
    allow_high_risk: bool,
    dry_run: bool,
) -> Result<RemotePullReport> {
    let parsed_target = BranchName::parse(target_branch)
        .map_err(|err| anyhow!("invalid target workspace branch `{target_branch}`: {err}"))?;
    let trimmed_base = base_ref.trim();
    if trimmed_base.is_empty() {
        bail!("--base <BASE_BRANCH_OR_COMMIT> must not be empty");
    }
    let (base_commit, base_branch) = if Digest::from_hex(trimmed_base).is_ok() {
        (Some(trimmed_base.to_owned()), None)
    } else {
        let parsed_base = BranchName::parse(trimmed_base)
            .map_err(|err| anyhow!("invalid base ref `{trimmed_base}`: {err}"))?;
        (None, Some(parsed_base.as_str().to_owned()))
    };

    validate_local_dir_target(local_dir)?;

    let export_resp: CasExportDeltaResponse = client
        .post_json(
            "/v1/cas/export-delta",
            &CasExportDeltaRequest {
                base_commit,
                base_branch,
                target_branch: parsed_target.as_str().to_owned(),
            },
            EXPORT_DELTA_MAX_RESPONSE_BYTES,
        )
        .await?;

    let compression = match export_resp.compression.as_str() {
        "gzip" => Compression::Gzip,
        "none" => Compression::None,
        other => bail!("unsupported delta compression format `{other}`"),
    };
    let archive = base64::engine::general_purpose::STANDARD
        .decode(export_resp.archive_b64.as_bytes())
        .context("failed to decode base64 delta archive from remote gateway")?;
    let base_tree = Digest::from_hex(&export_resp.base_tree)
        .with_context(|| format!("invalid base_tree digest `{}`", export_resp.base_tree))?;
    let target_tree = Digest::from_hex(&export_resp.target_tree)
        .with_context(|| format!("invalid target_tree digest `{}`", export_resp.target_tree))?;

    let mut deletes = Vec::with_capacity(export_resp.deletes.len());
    for raw_del in &export_resp.deletes {
        let rel = RelPath::parse(raw_del)
            .map_err(|err| anyhow!("remote delta delete path `{raw_del}` rejected: {err}"))?;
        if is_blocked_git_rel_path(&rel) {
            bail!(
                "remote pull unconditionally blocked: delta delete path `{}` targets protected `.git` metadata",
                rel.as_str()
            );
        }
        deletes.push(rel);
    }

    let bundle = DeltaBundle {
        base_tree,
        target_tree,
        compression,
        archive,
        deletes,
        unchanged_entries: export_resp.unchanged_entries,
        unchanged_bytes: export_resp.unchanged_bytes,
        transfer_bytes: export_resp.transfer_bytes,
    };

    let local_for_snap = local_dir.to_path_buf();
    let (tmp, store, local_tree, local_entries) =
        tokio::task::spawn_blocking(move || snapshot_local_workspace(&local_for_snap))
            .await
            .context("local snapshot task panicked")??;

    let base_matched_local = local_tree == bundle.base_tree;
    let diff_entries = if !base_matched_local && bundle.base_tree != bundle.target_tree {
        let diff_resp: CasWorkspaceDiffResponse = client
            .post_json(
                "/v1/workspaces/diff",
                &CasWorkspaceDiffRequest {
                    base_ref: bundle.base_tree.to_hex(),
                    target_ref: bundle.target_tree.to_hex(),
                    include_patch: false,
                    context_lines: 0,
                },
                DEFAULT_MAX_RESPONSE_BYTES,
            )
            .await?;
        diff_resp.entries
    } else {
        Vec::new()
    };

    let local_owned = local_dir.to_path_buf();
    let outcome = tokio::task::spawn_blocking(move || {
        apply_remote_delta_safely(
            tmp,
            &store,
            &local_owned,
            local_tree,
            &local_entries,
            &bundle,
            &diff_entries,
            allow_high_risk,
            dry_run,
        )
    })
    .await
    .context("local delta merge-back task panicked")??;

    Ok(RemotePullReport {
        branch: parsed_target.as_str().to_owned(),
        base_ref: trimmed_base.to_owned(),
        target_commit_id: export_resp.target_commit_id,
        base_tree: outcome.base_tree.to_hex(),
        target_tree: outcome.target_tree.to_hex(),
        base_matched_local: outcome.base_matched_local,
        applied: outcome.applied,
        dry_run,
        stats: outcome.stats,
        unified_patch: outcome.unified_patch,
        conflicting_drift: outcome.conflicting_drift,
        non_conflicting_drift: outcome.non_conflicting_drift,
        security_warnings: outcome.security_warnings,
        unchanged_entries: export_resp.unchanged_entries,
        unchanged_bytes: export_resp.unchanged_bytes,
        transfer_bytes: export_resp.transfer_bytes,
    })
}

/// Forward a `merge-back` request to `POST /v1/workspaces/merge-back` on `client`.
///
/// # Errors
/// Returns an error if the HTTP request fails or the remote gateway rejects the merge-back
/// (e.g. `.git` hard block `400`, host drift/high-risk block `409`).
pub async fn remote_merge_back(
    client: &RemoteHttpClient,
    req: &RemoteMergeBackRequest,
) -> Result<RemoteMergeBackResponse> {
    client
        .post_json("/v1/workspaces/merge-back", req, DEFAULT_MAX_RESPONSE_BYTES)
        .await
}

struct ScannedWorkspace {
    entries: BTreeMap<RelPath, FlatEntry>,
    blob_paths: BTreeMap<Digest, std::path::PathBuf>,
    blob_sizes: BTreeMap<Digest, u64>,
    file_count: u64,
    dir_count: u64,
    symlink_count: u64,
    total_bytes: u64,
}

fn scan_local_workspace(local_dir: &Path) -> Result<ScannedWorkspace> {
    let tmp = TempDir::new().context("create ephemeral CAS temp dir")?;
    let store = WorkspaceStore::open(tmp.path().join("cas"))
        .map_err(|err| anyhow!("open ephemeral CAS store: {err}"))?;
    let (entries, blob_paths) = store
        .scan_directory_manifest(local_dir, &IngestOptions::for_host_git_worktree())
        .map_err(|err| anyhow!("failed scanning {}: {err}", local_dir.display()))?;

    let mut blob_sizes = BTreeMap::new();
    let mut file_count: u64 = 0;
    let mut dir_count: u64 = 0;
    let mut symlink_count: u64 = 0;
    let mut total_bytes: u64 = 0;

    for entry in entries.values() {
        match entry {
            FlatEntry::File { digest, size, .. } => {
                file_count = file_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(*size);
                blob_sizes.entry(*digest).or_insert(*size);
            }
            FlatEntry::Dir { .. } => {
                dir_count = dir_count.saturating_add(1);
            }
            FlatEntry::Symlink { .. } => {
                symlink_count = symlink_count.saturating_add(1);
            }
        }
    }

    Ok(ScannedWorkspace {
        entries,
        blob_paths,
        blob_sizes,
        file_count,
        dir_count,
        symlink_count,
        total_bytes,
    })
}

fn read_verified_blob_nofollow(path: &Path, expected: Digest) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open local file `{}` with O_NOFOLLOW", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("stat local file `{}`", path.display()))?;
    if !meta.is_file() {
        bail!("path `{}` is no longer a regular file", path.display());
    }
    if meta.len() > MAX_CAS_BLOB_BYTES as u64 {
        bail!(
            "local file `{}` ({} bytes) exceeds {MAX_CAS_BLOB_BYTES} byte upload limit",
            path.display(),
            meta.len()
        );
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    (&mut file)
        .take(MAX_CAS_BLOB_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("read local file `{}`", path.display()))?;
    if buf.len() > MAX_CAS_BLOB_BYTES {
        bail!(
            "local file `{}` grew past {MAX_CAS_BLOB_BYTES} byte upload limit during read",
            path.display()
        );
    }
    let actual = Digest::from_bytes(&buf);
    if actual != expected {
        bail!(
            "local file `{}` changed during push (expected SHA-256 {}, got {})",
            path.display(),
            expected.to_hex(),
            actual.to_hex()
        );
    }
    Ok(buf)
}

struct DeltaApplyOutcome {
    base_tree: Digest,
    target_tree: Digest,
    base_matched_local: bool,
    applied: bool,
    stats: RemoteDiffStats,
    unified_patch: String,
    conflicting_drift: Vec<RemoteDriftEntry>,
    non_conflicting_drift: Vec<RemoteDriftEntry>,
    security_warnings: Vec<RemoteMergeSecurityWarning>,
}

impl DeltaApplyOutcome {
    fn from_merge_plan(
        base_tree: Digest,
        base_matched_local: bool,
        applied: bool,
        plan: MergeBackPlan,
        conflicts: Option<&[HostDriftConflict]>,
        security_warnings: Option<&[MergeSecurityWarning]>,
    ) -> Self {
        let conflicting_drift = conflicts
            .unwrap_or(&plan.drift_conflicts)
            .iter()
            .map(RemoteDriftEntry::from)
            .collect();
        let security_warnings = security_warnings
            .unwrap_or(&plan.security_warnings)
            .iter()
            .map(RemoteMergeSecurityWarning::from)
            .collect();
        Self {
            base_tree,
            target_tree: plan.target_tree,
            base_matched_local,
            applied,
            stats: RemoteDiffStats::from_tree_diff(&plan.diff),
            unified_patch: plan.patch,
            conflicting_drift,
            non_conflicting_drift: plan
                .non_conflicting_drift
                .iter()
                .map(RemoteDriftEntry::from)
                .collect(),
            security_warnings,
        }
    }
}

fn snapshot_local_workspace(
    local_dir: &Path,
) -> Result<(
    TempDir,
    WorkspaceStore,
    Digest,
    BTreeMap<RelPath, FlatEntry>,
)> {
    let tmp = TempDir::new().context("create ephemeral CAS temp dir")?;
    let store = WorkspaceStore::open(tmp.path().join("cas"))
        .map_err(|err| anyhow!("open ephemeral CAS store: {err}"))?;

    let local_branch =
        BranchName::parse("local/host").map_err(|err| anyhow!("invalid internal branch: {err}"))?;
    let local_snap = store
        .commit_directory(
            &local_branch,
            local_dir,
            &IngestOptions::for_host_git_worktree(),
            CommitOptions::new("local host snapshot"),
        )
        .map_err(|err| anyhow!("failed snapshotting {}: {err}", local_dir.display()))?;

    let local_tree = local_snap.snapshot.tree;
    let local_entries = store
        .objects()
        .flatten_tree(local_tree)
        .map_err(format_merge_cas_error)?;
    Ok((tmp, store, local_tree, local_entries))
}

#[expect(
    clippy::too_many_arguments,
    reason = "atomic remote-delta application receives local snapshot, bundle, and safety policy flags"
)]
fn apply_remote_delta_safely(
    _tmp: TempDir,
    store: &WorkspaceStore,
    local_dir: &Path,
    local_tree: Digest,
    local_entries: &BTreeMap<RelPath, FlatEntry>,
    bundle: &DeltaBundle,
    diff_entries: &[CasWorkspaceDiffEntry],
    allow_high_risk: bool,
    dry_run: bool,
) -> Result<DeltaApplyOutcome> {
    let base_matched_local = local_tree == bundle.base_tree;
    let delta_ingest_opts = IngestOptions {
        git_dir_policy: GitDirPolicy::Protect,
        ..IngestOptions::default()
    };
    let merge_opts = MergeBackOptions {
        drift_policy: DriftPolicy::FailOnConflict,
        git_dir_policy: GitDirPolicy::Protect,
        allow_high_risk_paths: allow_high_risk,
        ..MergeBackOptions::default()
    };

    if base_matched_local {
        let applied_tree = store
            .apply_delta_bundle(local_tree, bundle, &delta_ingest_opts)
            .map_err(format_delta_cas_error)?;

        if dry_run {
            let plan = store
                .plan_merge_back(local_tree, applied_tree, local_dir, &merge_opts)
                .map_err(format_merge_cas_error)?;
            return Ok(DeltaApplyOutcome::from_merge_plan(
                bundle.base_tree,
                true,
                false,
                plan,
                None,
                None,
            ));
        }

        let res = store
            .merge_back_to_directory(local_tree, applied_tree, local_dir, &merge_opts)
            .map_err(format_merge_cas_error)?;

        let applied = !res.plan.diff.is_empty();
        return Ok(DeltaApplyOutcome::from_merge_plan(
            bundle.base_tree,
            true,
            applied,
            res.plan,
            None,
            Some(&res.security_warnings),
        ));
    }

    let applied_tree = match store.apply_delta_tar(
        local_tree,
        &bundle.archive,
        &bundle.deletes,
        bundle.compression,
        &delta_ingest_opts,
    ) {
        Ok(tree) => tree,
        Err(CasError::UnsafePath(msg)) => {
            let empty_tree = store
                .objects()
                .write_tree_from_flat(&BTreeMap::new())
                .map_err(format_merge_cas_error)?;
            let _ = store
                .apply_delta_tar(
                    empty_tree,
                    &bundle.archive,
                    &[],
                    bundle.compression,
                    &delta_ingest_opts,
                )
                .map_err(format_delta_cas_error)?;

            let conflicts = detect_mismatched_base_conflicts(local_entries, diff_entries, None)?;
            if conflicts.is_empty() {
                return Err(format_delta_cas_error(CasError::UnsafePath(msg)));
            }
            let warnings = collect_diff_security_warnings(diff_entries)?;
            if dry_run {
                return Ok(DeltaApplyOutcome {
                    base_tree: bundle.base_tree,
                    target_tree: bundle.target_tree,
                    base_matched_local: false,
                    applied: false,
                    stats: stats_from_diff_entries(diff_entries),
                    unified_patch: String::new(),
                    conflicting_drift: conflicts.iter().map(RemoteDriftEntry::from).collect(),
                    non_conflicting_drift: Vec::new(),
                    security_warnings: warnings
                        .iter()
                        .map(RemoteMergeSecurityWarning::from)
                        .collect(),
                });
            }
            if !allow_high_risk && !warnings.is_empty() {
                return Err(format_merge_cas_error(CasError::HighRiskMergeBlocked {
                    warnings,
                }));
            }
            return Err(format_merge_cas_error(CasError::HostDrift { conflicts }));
        }
        Err(err) => return Err(format_delta_cas_error(err)),
    };

    let applied_entries = store
        .objects()
        .flatten_tree(applied_tree)
        .map_err(format_merge_cas_error)?;
    let mismatched_conflicts =
        detect_mismatched_base_conflicts(local_entries, diff_entries, Some(&applied_entries))?;
    let plan = store
        .plan_merge_back(local_tree, applied_tree, local_dir, &merge_opts)
        .map_err(format_merge_cas_error)?;
    let combined_conflicts = merge_drift_conflicts(mismatched_conflicts, &plan.drift_conflicts);

    if dry_run {
        return Ok(DeltaApplyOutcome::from_merge_plan(
            bundle.base_tree,
            false,
            false,
            plan,
            Some(&combined_conflicts),
            None,
        ));
    }

    if !allow_high_risk && !plan.security_warnings.is_empty() {
        return Err(format_merge_cas_error(CasError::HighRiskMergeBlocked {
            warnings: plan.security_warnings,
        }));
    }
    if !combined_conflicts.is_empty() {
        return Err(format_merge_cas_error(CasError::HostDrift {
            conflicts: combined_conflicts,
        }));
    }

    let res = store
        .merge_back_to_directory(local_tree, applied_tree, local_dir, &merge_opts)
        .map_err(format_merge_cas_error)?;

    let applied = !res.plan.diff.is_empty();
    Ok(DeltaApplyOutcome::from_merge_plan(
        bundle.base_tree,
        false,
        applied,
        res.plan,
        None,
        Some(&res.security_warnings),
    ))
}

fn detect_mismatched_base_conflicts(
    local_entries: &BTreeMap<RelPath, FlatEntry>,
    diff_entries: &[CasWorkspaceDiffEntry],
    applied_entries: Option<&BTreeMap<RelPath, FlatEntry>>,
) -> Result<Vec<HostDriftConflict>> {
    let mut by_path: BTreeMap<RelPath, DriftReason> = BTreeMap::new();

    for d in diff_entries {
        let rel = RelPath::parse(&d.path)
            .map_err(|err| anyhow!("remote diff path `{}` rejected: {err}", d.path))?;
        let local_opt = local_entries.get(&rel);
        let target_opt = applied_entries.and_then(|map| map.get(&rel));

        match d.kind.as_str() {
            "ADDED" => {
                if let Some(local_entry) = local_opt {
                    if let Some(target_entry) = target_opt {
                        if local_entry != target_entry
                            && !(d.new_kind == "dir" && local_entry.kind_name() == "dir")
                        {
                            by_path
                                .entry(rel.clone())
                                .or_insert(DriftReason::AddedOnHost);
                        }
                    } else if !(d.new_kind == "dir" && local_entry.kind_name() == "dir") {
                        by_path
                            .entry(rel.clone())
                            .or_insert(DriftReason::AddedOnHost);
                    }
                }
                check_path_prefix_drift(local_entries, &rel, d.new_kind != "dir", &mut by_path);
            }
            "MODIFIED" => match local_opt {
                None => {
                    by_path
                        .entry(rel.clone())
                        .or_insert(DriftReason::DeletedOnHost);
                }
                Some(local_entry) => {
                    if target_opt == Some(local_entry) {
                        continue;
                    }
                    if local_entry.kind_name() != d.old_kind {
                        by_path
                            .entry(rel.clone())
                            .or_insert(DriftReason::TypeChangedOnHost);
                    } else if d.old_kind == "file" && local_file_differs_from_old(local_entry, d) {
                        by_path
                            .entry(rel.clone())
                            .or_insert(DriftReason::ModifiedOnHost);
                    }
                    check_path_prefix_drift(local_entries, &rel, d.new_kind != "dir", &mut by_path);
                }
            },
            "DELETED" => match local_opt {
                None => {
                    by_path
                        .entry(rel.clone())
                        .or_insert(DriftReason::DeletedOnHost);
                }
                Some(local_entry) => {
                    if local_entry.kind_name() != d.old_kind {
                        by_path
                            .entry(rel.clone())
                            .or_insert(DriftReason::TypeChangedOnHost);
                    } else if d.old_kind == "file" && local_file_differs_from_old(local_entry, d) {
                        by_path
                            .entry(rel.clone())
                            .or_insert(DriftReason::ModifiedOnHost);
                    }
                }
            },
            _ => {}
        }
    }

    Ok(by_path
        .into_iter()
        .map(|(path, reason)| HostDriftConflict { path, reason })
        .collect())
}

fn local_file_differs_from_old(local_entry: &FlatEntry, diff: &CasWorkspaceDiffEntry) -> bool {
    if let Some(ref expected_hex) = diff.old_digest {
        return local_entry
            .file_digest()
            .is_some_and(|digest| !digest.to_hex().eq_ignore_ascii_case(expected_hex));
    }
    local_entry.file_size() != diff.old_size
}

fn check_path_prefix_drift(
    local_entries: &BTreeMap<RelPath, FlatEntry>,
    rel: &RelPath,
    target_is_non_dir: bool,
    out: &mut BTreeMap<RelPath, DriftReason>,
) {
    let mut cur = rel.parent();
    while let Some(anc) = cur {
        if let Some(entry) = local_entries.get(&anc)
            && entry.kind_name() != "dir"
        {
            out.entry(anc.clone()).or_insert(DriftReason::AddedOnHost);
        }
        cur = anc.parent();
    }
    if target_is_non_dir {
        let prefix = format!("{}/", rel.as_str());
        for path in local_entries.keys() {
            if path.as_str().starts_with(&prefix) {
                out.entry(path.clone()).or_insert(DriftReason::AddedOnHost);
            }
        }
    }
}

fn merge_drift_conflicts(
    primary: Vec<HostDriftConflict>,
    secondary: &[HostDriftConflict],
) -> Vec<HostDriftConflict> {
    let mut map: BTreeMap<RelPath, DriftReason> = BTreeMap::new();
    for c in primary {
        map.entry(c.path).or_insert(c.reason);
    }
    for c in secondary {
        map.entry(c.path.clone()).or_insert(c.reason);
    }
    map.into_iter()
        .map(|(path, reason)| HostDriftConflict { path, reason })
        .collect()
}

fn collect_diff_security_warnings(
    diff_entries: &[CasWorkspaceDiffEntry],
) -> Result<Vec<MergeSecurityWarning>> {
    let mut warnings = Vec::new();
    for d in diff_entries {
        let rel = RelPath::parse(&d.path)
            .map_err(|err| anyhow!("remote diff path `{}` rejected: {err}", d.path))?;
        if let Some(w) = classify_high_risk_path(&rel) {
            warnings.push(w);
        }
    }
    Ok(warnings)
}

fn stats_from_diff_entries(diff_entries: &[CasWorkspaceDiffEntry]) -> RemoteDiffStats {
    let mut stats = RemoteDiffStats::default();
    for d in diff_entries {
        match d.kind.as_str() {
            "ADDED" => {
                stats.added = stats.added.saturating_add(1);
                stats.bytes_added = stats.bytes_added.saturating_add(d.new_size);
            }
            "DELETED" => {
                stats.deleted = stats.deleted.saturating_add(1);
                stats.bytes_deleted = stats.bytes_deleted.saturating_add(d.old_size);
            }
            "MODIFIED" => {
                stats.modified = stats.modified.saturating_add(1);
                stats.bytes_deleted = stats.bytes_deleted.saturating_add(d.old_size);
                stats.bytes_added = stats.bytes_added.saturating_add(d.new_size);
            }
            _ => {}
        }
    }
    stats
}

fn validate_local_dir_target(local_dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(local_dir).with_context(|| {
        format!(
            "local workspace directory `{}` does not exist or cannot be inspected",
            local_dir.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlink as local workspace directory root: {}",
            local_dir.display()
        );
    }
    if !meta.is_dir() {
        bail!(
            "local workspace path `{}` must be a directory",
            local_dir.display()
        );
    }
    Ok(())
}

fn is_blocked_git_rel_path(path: &RelPath) -> bool {
    let raw = path.as_str();
    raw == ".git" || raw.starts_with(".git/") || path.has_git_dir_component()
}

fn format_delta_cas_error(err: CasError) -> anyhow::Error {
    match err {
        CasError::ProtectedPath(msg) => {
            anyhow!("remote pull unconditionally blocked protected `.git` path in delta: {msg}")
        }
        other => format_merge_cas_error(other),
    }
}

fn format_merge_cas_error(err: CasError) -> anyhow::Error {
    match err {
        CasError::UnsafeMergePath { path, reason } => anyhow!(
            "remote pull unconditionally blocked unsafe path `{}`: {reason}",
            path.as_str()
        ),
        CasError::HighRiskMergeBlocked { warnings } => {
            let details: Vec<String> = warnings
                .iter()
                .map(|w| format!("{} ({})", w.path.as_str(), w.reason))
                .collect();
            anyhow!(
                "remote pull blocked: high-risk host auto-execution surface(s) touched [{}]. \
                 Inspect with --dry-run and re-run with --allow-high-risk if intended",
                details.join("; ")
            )
        }
        other => anyhow!("{other}"),
    }
}

#[cfg(test)]
mod tests {
    use pumice_cas::EntryMode;

    use super::*;

    fn file_entry(bytes: &[u8]) -> FlatEntry {
        FlatEntry::File {
            digest: Digest::from_bytes(bytes),
            size: u64::try_from(bytes.len()).expect("len fits u64"),
            mode: EntryMode::regular_default(),
        }
    }

    #[test]
    fn detect_mismatched_base_conflicts_catches_same_byte_length_edit_with_old_digest() {
        let path = RelPath::parse("src/config.txt").expect("valid relpath");
        let deleted_path = RelPath::parse("src/removed.txt").expect("valid relpath");
        let base_bytes = b"aaaa";
        let local_bytes = b"bbbb";
        let target_bytes = b"cccc";

        let mut local_entries = BTreeMap::new();
        local_entries.insert(path.clone(), file_entry(local_bytes));
        local_entries.insert(deleted_path.clone(), file_entry(local_bytes));

        let mut applied_entries = BTreeMap::new();
        applied_entries.insert(path.clone(), file_entry(target_bytes));

        let diff_entries = vec![
            CasWorkspaceDiffEntry {
                path: path.as_str().to_owned(),
                kind: "MODIFIED".to_owned(),
                old_kind: "file".to_owned(),
                new_kind: "file".to_owned(),
                old_size: 4,
                new_size: 4,
                old_digest: Some(Digest::from_bytes(base_bytes).to_hex()),
            },
            CasWorkspaceDiffEntry {
                path: deleted_path.as_str().to_owned(),
                kind: "DELETED".to_owned(),
                old_kind: "file".to_owned(),
                new_kind: String::new(),
                old_size: 4,
                new_size: 0,
                old_digest: Some(Digest::from_bytes(base_bytes).to_hex()),
            },
        ];

        let conflicts =
            detect_mismatched_base_conflicts(&local_entries, &diff_entries, Some(&applied_entries))
                .expect("detect conflicts");
        assert_eq!(
            conflicts,
            vec![
                HostDriftConflict {
                    path: path.clone(),
                    reason: DriftReason::ModifiedOnHost,
                },
                HostDriftConflict {
                    path: deleted_path.clone(),
                    reason: DriftReason::ModifiedOnHost,
                },
            ]
        );

        let mut clean_local = BTreeMap::new();
        clean_local.insert(path.clone(), file_entry(base_bytes));
        clean_local.insert(deleted_path, file_entry(base_bytes));
        let clean_conflicts =
            detect_mismatched_base_conflicts(&clean_local, &diff_entries, Some(&applied_entries))
                .expect("detect clean conflicts");
        assert!(clean_conflicts.is_empty(), "{clean_conflicts:?}");

        let mut already_target = BTreeMap::new();
        already_target.insert(path, file_entry(target_bytes));
        let target_conflicts = detect_mismatched_base_conflicts(
            &already_target,
            &diff_entries[..1],
            Some(&applied_entries),
        )
        .expect("detect target conflicts");
        assert!(target_conflicts.is_empty(), "{target_conflicts:?}");
    }

    #[test]
    fn detect_mismatched_base_conflicts_falls_back_to_size_when_old_digest_missing() {
        let path = RelPath::parse("note.txt").expect("valid relpath");
        let diff_entries = vec![CasWorkspaceDiffEntry {
            path: path.as_str().to_owned(),
            kind: "MODIFIED".to_owned(),
            old_kind: "file".to_owned(),
            new_kind: "file".to_owned(),
            old_size: 4,
            new_size: 4,
            old_digest: None,
        }];

        let mut same_len_local = BTreeMap::new();
        same_len_local.insert(path.clone(), file_entry(b"bbbb"));
        let same_len_conflicts =
            detect_mismatched_base_conflicts(&same_len_local, &diff_entries, None)
                .expect("fallback same len");
        assert!(same_len_conflicts.is_empty());

        let mut diff_len_local = BTreeMap::new();
        diff_len_local.insert(path.clone(), file_entry(b"bbbbb"));
        let diff_len_conflicts =
            detect_mismatched_base_conflicts(&diff_len_local, &diff_entries, None)
                .expect("fallback diff len");
        assert_eq!(
            diff_len_conflicts,
            vec![HostDriftConflict {
                path,
                reason: DriftReason::ModifiedOnHost,
            }]
        );
    }
}

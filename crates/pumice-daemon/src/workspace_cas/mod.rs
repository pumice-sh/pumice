//! Host-side content-addressed storage (CAS) workspace coordinator for `pumiced` (ADR-0003).
//!
//! Keeps FUSE completely out of the microVM guest execution hot path: all workspace snapshotting,
//! O(1) branching, diff/unified-patch rendering, incremental content-hash delta export, and safe
//! drift-checked host/Git merge-back run strictly on the host control plane via [`pumice_cas`].

mod merge_back;
mod proto;
mod sandbox_sync;
#[cfg(test)]
mod tests;

pub use proto::map_cas_error;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::AtomicU64;

use pumice_cas::{
    BranchName, CasError, CommitOptions, Digest, IngestOptions, MergeSecurityWarning, RelPath,
    UnifiedDiffOptions, WorkspaceStore,
};
use pumice_proto::v1::{
    DeleteWorkspaceBranchRequest, DeleteWorkspaceBranchResponse, DiffWorkspaceRequest,
    DiffWorkspaceResponse, ForkWorkspaceBranchRequest, ForkWorkspaceBranchResponse,
    ListWorkspaceBranchesResponse, MergeBackWorkspaceResponse, SandboxWorkspaceInfo,
    SnapshotWorkspaceRequest, SnapshotWorkspaceResponse, WorkspaceConfig,
};

use crate::archive::validate_guest_path;
use crate::sandbox_state::SandboxError;

use proto::{
    branch_to_proto, commit_to_proto, diff_entry_digests, diff_entry_to_proto,
    tree_diff_stats_to_proto,
};

/// Default guest path where CAS workspaces are synced when `guest_path` / `mount_path` is omitted.
pub const DEFAULT_WORKSPACE_GUEST_PATH: &str = "/workspace";

/// Validated workspace attachment specification extracted from [`WorkspaceConfig`] before VM boot.
#[derive(Debug, Clone)]
pub struct ValidatedWorkspaceSpec {
    /// Optional host directory or Git worktree to snapshot on creation/fork.
    pub host_repo_path: Option<PathBuf>,
    /// Target CAS branch name (if `None`, daemon derives `ws-<sandbox_id>`).
    pub branch: Option<BranchName>,
    /// Validated non-root guest path where the workspace tree is synced.
    pub mount_path: String,
    /// Whether to capture Git repository metadata (`HEAD`, branch, clean state) when snapshotting.
    pub git_repo: bool,
}

/// Detailed merge-back outcome including host auto-execution security warnings.
#[derive(Debug, Clone)]
pub struct MergeBackDetailedResult {
    /// Canonical proto response.
    pub response: MergeBackWorkspaceResponse,
    /// High-risk host auto-execution warnings detected in the merge diff.
    pub security_warnings: Vec<MergeSecurityWarning>,
}

/// Detailed workspace diff outcome including per-entry CAS blob digests.
#[derive(Debug, Clone)]
pub struct DiffWorkspaceDetailedResult {
    /// Canonical proto response.
    pub response: DiffWorkspaceResponse,
    /// `(old_digest, new_digest)` hex pairs aligned 1:1 with `response.entries`.
    pub entry_digests: Vec<(Option<String>, Option<String>)>,
}

/// Error returned by [`WorkspaceCasManager::merge_back_detailed`] preserving CAS-specific security errors.
#[derive(Debug)]
pub enum MergeBackDetailedError {
    /// Underlying CAS error (such as [`CasError::UnsafeMergePath`] or [`CasError::HighRiskMergeBlocked`]).
    Cas(CasError),
    /// Daemon/validation error.
    Sandbox(SandboxError),
}

impl From<CasError> for MergeBackDetailedError {
    fn from(err: CasError) -> Self {
        Self::Cas(err)
    }
}

impl From<SandboxError> for MergeBackDetailedError {
    fn from(err: SandboxError) -> Self {
        Self::Sandbox(err)
    }
}

impl MergeBackDetailedError {
    /// Convert into [`SandboxError`] for gRPC callers.
    #[must_use]
    pub fn into_sandbox_error(self) -> SandboxError {
        match self {
            Self::Cas(err) => map_cas_error(err),
            Self::Sandbox(err) => err,
        }
    }
}

/// Prepared tar.gz payload and optional tombstone deletions for syncing a workspace into a sandbox.
#[derive(Debug)]
pub struct PreparedWorkspacePush {
    /// Target CAS branch name.
    pub branch: String,
    /// Target CAS commit digest (hex).
    pub commit_id: String,
    /// Target Merkle tree digest.
    pub tree: Digest,
    /// Normalized guest destination directory.
    pub guest_path: String,
    /// `true` when computed as an incremental content-hash delta against the sandbox's prior sync.
    pub incremental: bool,
    /// `.tar.gz` bytes containing either the full tree or only changed/added entries.
    pub archive_tar_gz: Vec<u8>,
    /// Validated relative paths removed since the prior sync (deepest-first).
    pub deletes: Vec<RelPath>,
    /// Validated relative paths to remove before tar extraction (includes both `deletes` and
    /// type-changed paths such as `dir <-> file` or `symlink <-> file` so `pumice-agent` never
    /// hits `EISDIR`/`EEXIST` or follows an old symlink).
    pub pre_remove_paths: Vec<RelPath>,
    /// Number of entries written by `archive_tar_gz`.
    pub written_entries: u64,
    /// Number of unchanged entries skipped by incremental delta sync.
    pub unchanged_entries: u64,
    /// Preserved host repo path metadata if attached during creation.
    pub host_repo_path: String,
    /// Preserved base commit digest metadata if attached during creation.
    pub base_commit: String,
}

#[derive(Debug, Clone)]
pub(super) struct SyncedSandboxWorkspace {
    pub(super) branch: String,
    pub(super) mount_path: String,
    pub(super) base_commit: String,
    pub(super) head_commit: String,
    pub(super) tree: Digest,
    pub(super) host_repo_path: String,
    pub(super) updated_seq: u64,
}

impl SyncedSandboxWorkspace {
    pub(super) fn to_proto(&self) -> SandboxWorkspaceInfo {
        SandboxWorkspaceInfo {
            branch: self.branch.clone(),
            mount_path: self.mount_path.clone(),
            base_commit: self.base_commit.clone(),
            head_commit: self.head_commit.clone(),
            tree_id: self.tree.to_hex(),
            host_repo_path: self.host_repo_path.clone(),
        }
    }
}

/// Host-side CAS workspace manager owned by [`crate::sandbox::SandboxManager`].
#[derive(Debug)]
pub struct WorkspaceCasManager {
    pub(super) store: WorkspaceStore,
    pub(super) synced: RwLock<HashMap<(String, String), SyncedSandboxWorkspace>>,
    pub(super) next_seq: AtomicU64,
}

impl WorkspaceCasManager {
    /// Open or initialize the host-side CAS workspace store at `root`.
    pub fn open(root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let store = WorkspaceStore::open(root)?;
        Ok(Self {
            store,
            synced: RwLock::new(HashMap::new()),
            next_seq: AtomicU64::new(1),
        })
    }

    /// Borrow the underlying [`WorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &WorkspaceStore {
        &self.store
    }

    /// Validate a [`WorkspaceConfig`] attached to `CreateSandbox` or `ForkSandbox`.
    ///
    /// Returns `Ok(None)` when neither `host_repo_path` nor `branch` is set.
    pub fn validate_workspace_config(
        &self,
        cfg: &WorkspaceConfig,
    ) -> Result<Option<ValidatedWorkspaceSpec>, SandboxError> {
        if cfg.host_repo_path.is_empty() && cfg.branch.is_empty() {
            if !cfg.mount_path.is_empty() || cfg.git_repo || cfg.read_only_anchor {
                return Err(SandboxError::InvalidArgument(
                    "workspace must specify branch or host_repo_path when mount_path, git_repo, \
                     or read_only_anchor are set"
                        .to_string(),
                ));
            }
            return Ok(None);
        }

        let mount_path = normalize_workspace_guest_path(&cfg.mount_path)?;
        let branch = if cfg.branch.is_empty() {
            None
        } else {
            Some(BranchName::parse(&cfg.branch).map_err(map_cas_error)?)
        };

        let host_repo_path = if cfg.host_repo_path.is_empty() {
            let b = branch.as_ref().ok_or_else(|| {
                SandboxError::InvalidArgument(
                    "workspace must specify branch or host_repo_path".to_string(),
                )
            })?;
            let _ = self.store.branch_head(b).map_err(map_cas_error)?;
            None
        } else {
            let path = PathBuf::from(&cfg.host_repo_path);
            if !path.is_dir() {
                return Err(SandboxError::InvalidArgument(format!(
                    "workspace host_repo_path `{}` does not exist or is not a directory",
                    cfg.host_repo_path
                )));
            }
            Some(path)
        };

        Ok(Some(ValidatedWorkspaceSpec {
            host_repo_path,
            branch,
            mount_path,
            git_repo: cfg.git_repo,
        }))
    }

    /// Ensure the CAS branch required by `spec` exists (snapshotting `host_repo_path` when set)
    /// and return `(branch_name, commit_hex, host_repo_path_str)`.
    pub async fn materialize_workspace_spec(
        &self,
        sandbox_id: &str,
        spec: &ValidatedWorkspaceSpec,
    ) -> Result<(String, String, String), SandboxError> {
        let branch_name = match &spec.branch {
            Some(b) => b.clone(),
            None => BranchName::parse(&format!("ws-{sandbox_id}")).map_err(map_cas_error)?,
        };
        let Some(ref host_dir) = spec.host_repo_path else {
            let store = self.store.clone();
            let b = branch_name.clone();
            let head = run_blocking(move || store.branch_head(&b).map_err(map_cas_error)).await?;
            return Ok((
                branch_name.as_str().to_string(),
                head.to_hex(),
                String::new(),
            ));
        };

        let store = self.store.clone();
        let dir = host_dir.clone();
        let b = branch_name.clone();
        let use_git = spec.git_repo || dir.join(".git").exists();
        let sb_id = sandbox_id.to_string();

        let commit_hex = run_blocking(move || {
            let mut opts = CommitOptions::new(format!("Initial workspace snapshot for {sb_id}"));
            opts.metadata.insert("sandbox_id".to_string(), sb_id);
            let res = if use_git {
                store
                    .snapshot_git_repo(&dir, &b, opts)
                    .map(|g| g.commit)
                    .map_err(map_cas_error)?
            } else {
                let ingest = IngestOptions::for_host_git_worktree();
                store
                    .commit_directory(&b, &dir, &ingest, opts)
                    .map_err(map_cas_error)?
            };
            Ok(res.commit.to_hex())
        })
        .await?;

        Ok((
            branch_name.as_str().to_string(),
            commit_hex,
            host_dir.to_string_lossy().into_owned(),
        ))
    }

    /// Snapshot a host directory or Git repository into a CAS branch.
    pub async fn snapshot_workspace(
        &self,
        req: SnapshotWorkspaceRequest,
    ) -> Result<SnapshotWorkspaceResponse, SandboxError> {
        if req.host_path.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "host_path must not be empty".to_string(),
            ));
        }
        if req.branch.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "branch must not be empty".to_string(),
            ));
        }
        let branch = BranchName::parse(&req.branch).map_err(map_cas_error)?;
        let host_path = PathBuf::from(&req.host_path);
        if !host_path.is_dir() {
            return Err(SandboxError::InvalidArgument(format!(
                "host_path `{}` does not exist or is not a directory",
                req.host_path
            )));
        }

        let store = self.store.clone();
        let message = if req.message.is_empty() {
            format!("Snapshot {}", req.host_path)
        } else {
            req.message
        };
        let author = (!req.author.is_empty()).then_some(req.author);
        let git_repo = req.git_repo;

        run_blocking(move || {
            let mut commit_opts = CommitOptions::new(message);
            commit_opts.author = author;
            if git_repo {
                let git_res = store
                    .snapshot_git_repo(&host_path, &branch, commit_opts)
                    .map_err(map_cas_error)?;
                let commit_obj = store
                    .get_commit(git_res.commit.commit)
                    .map_err(map_cas_error)?;
                Ok(SnapshotWorkspaceResponse {
                    branch: branch.as_str().to_string(),
                    commit: Some(commit_to_proto(git_res.commit.commit, &commit_obj)),
                    file_count: git_res.commit.snapshot.files,
                    total_bytes: git_res.commit.snapshot.total_bytes,
                    new_blobs: git_res.commit.snapshot.new_blobs,
                    reused_blobs: git_res.commit.snapshot.deduplicated_blobs,
                    git_head_oid: git_res.git_status.head_oid,
                    git_branch: git_res.git_status.branch.unwrap_or_default(),
                    git_is_clean: git_res.git_status.is_clean,
                })
            } else {
                let ingest = IngestOptions::for_host_git_worktree();
                let res = store
                    .commit_directory(&branch, &host_path, &ingest, commit_opts)
                    .map_err(map_cas_error)?;
                let commit_obj = store.get_commit(res.commit).map_err(map_cas_error)?;
                Ok(SnapshotWorkspaceResponse {
                    branch: branch.as_str().to_string(),
                    commit: Some(commit_to_proto(res.commit, &commit_obj)),
                    file_count: res.snapshot.files,
                    total_bytes: res.snapshot.total_bytes,
                    new_blobs: res.snapshot.new_blobs,
                    reused_blobs: res.snapshot.deduplicated_blobs,
                    git_head_oid: String::new(),
                    git_branch: String::new(),
                    git_is_clean: false,
                })
            }
        })
        .await
    }

    /// List all CAS workspace branches in deterministic order.
    pub async fn list_branches(&self) -> Result<ListWorkspaceBranchesResponse, SandboxError> {
        let store = self.store.clone();
        run_blocking(move || {
            let raw = store.list_branches().map_err(map_cas_error)?;
            let mut branches = Vec::with_capacity(raw.len());
            for item in raw {
                let commit = store.get_commit(item.head).map_err(map_cas_error)?;
                branches.push(branch_to_proto(item.name.as_str(), item.head, &commit));
            }
            Ok(ListWorkspaceBranchesResponse { branches })
        })
        .await
    }

    /// Zero-copy `O(1)` fork of an existing CAS branch.
    pub async fn fork_branch(
        &self,
        req: ForkWorkspaceBranchRequest,
    ) -> Result<ForkWorkspaceBranchResponse, SandboxError> {
        let source = BranchName::parse(&req.source_branch).map_err(map_cas_error)?;
        let target = BranchName::parse(&req.new_branch).map_err(map_cas_error)?;
        let store = self.store.clone();
        run_blocking(move || {
            let head = store.fork_branch(&source, &target).map_err(map_cas_error)?;
            let commit = store.get_commit(head).map_err(map_cas_error)?;
            Ok(ForkWorkspaceBranchResponse {
                branch: Some(branch_to_proto(target.as_str(), head, &commit)),
            })
        })
        .await
    }

    /// Delete a CAS workspace branch reference.
    pub async fn delete_branch(
        &self,
        req: DeleteWorkspaceBranchRequest,
    ) -> Result<DeleteWorkspaceBranchResponse, SandboxError> {
        let branch = BranchName::parse(&req.branch).map_err(map_cas_error)?;
        let store = self.store.clone();
        run_blocking(move || {
            store.delete_branch(&branch).map_err(map_cas_error)?;
            Ok(DeleteWorkspaceBranchResponse {
                branch: branch.as_str().to_string(),
            })
        })
        .await
    }

    /// Compute structured diff and optional unified patch between `base_ref` and `target_ref`.
    pub async fn diff_workspace(
        &self,
        req: DiffWorkspaceRequest,
    ) -> Result<DiffWorkspaceResponse, SandboxError> {
        self.diff_workspace_detailed(req)
            .await
            .map(|detailed| detailed.response)
    }

    /// Compute structured diff, per-entry file digests, and optional unified patch between
    /// `base_ref` and `target_ref`.
    pub async fn diff_workspace_detailed(
        &self,
        req: DiffWorkspaceRequest,
    ) -> Result<DiffWorkspaceDetailedResult, SandboxError> {
        if req.base_ref.is_empty() || req.target_ref.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "base_ref and target_ref must not be empty".to_string(),
            ));
        }
        let store = self.store.clone();
        run_blocking(move || {
            let (_, base_tree) = resolve_ref_to_tree(&store, &req.base_ref)?;
            let (_, target_tree) = resolve_ref_to_tree(&store, &req.target_ref)?;
            let diff = store
                .diff_trees(base_tree, target_tree)
                .map_err(map_cas_error)?;
            let unified_patch = if req.include_patch {
                let mut opts = UnifiedDiffOptions::default();
                if req.context_lines > 0 {
                    opts.context_lines = req.context_lines as usize;
                }
                store
                    .render_unified_diff(&diff, &opts)
                    .map_err(map_cas_error)?
            } else {
                String::new()
            };

            let entries = diff.entries.iter().map(diff_entry_to_proto).collect();
            let entry_digests = diff.entries.iter().map(diff_entry_digests).collect();
            let stats = tree_diff_stats_to_proto(&diff);
            Ok(DiffWorkspaceDetailedResult {
                response: DiffWorkspaceResponse {
                    base_tree: base_tree.to_hex(),
                    target_tree: target_tree.to_hex(),
                    entries,
                    stats: Some(stats),
                    unified_patch,
                },
                entry_digests,
            })
        })
        .await
    }

    /// Clear all per-sandbox sync tracking records for `sandbox_id`.
    pub fn remove_sandbox(&self, sandbox_id: &str) {
        if let Ok(mut guard) = self.synced.write() {
            guard.retain(|(sb, _), _| sb != sandbox_id);
        }
    }

    /// Invalidate cached sync tracking for a single `(sandbox_id, guest_path)` mount (e.g. after a
    /// partial push failure so the next push performs a safe full sync).
    pub fn invalidate_sandbox_path(&self, sandbox_id: &str, guest_path: &str) {
        if let Ok(mut guard) = self.synced.write() {
            guard.remove(&(sandbox_id.to_string(), guest_path.to_string()));
        }
    }

    /// Return the most recently synced workspace metadata for `sandbox_id`, if any.
    #[must_use]
    pub fn get_sandbox_info(&self, sandbox_id: &str) -> Option<SandboxWorkspaceInfo> {
        let guard = self.synced.read().ok()?;
        guard
            .iter()
            .filter(|((sb, _), _)| sb == sandbox_id)
            .max_by_key(|(_, state)| state.updated_seq)
            .map(|(_, state)| state.to_proto())
    }
}

/// Validate and normalize a workspace guest destination path (rejecting `/` and traversal).
pub fn normalize_workspace_guest_path(raw: &str) -> Result<String, SandboxError> {
    let candidate = if raw.is_empty() {
        DEFAULT_WORKSPACE_GUEST_PATH
    } else {
        raw
    };
    validate_guest_path(candidate).map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
    let trimmed = candidate.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "workspace guest_path must not be root '/'".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub(super) async fn run_blocking<F, T>(f: F) -> Result<T, SandboxError>
where
    F: FnOnce() -> Result<T, SandboxError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| SandboxError::Internal(format!("workspace CAS worker failed: {err}")))?
}

pub(super) fn resolve_ref_to_tree(
    store: &WorkspaceStore,
    raw_ref: &str,
) -> Result<(Option<Digest>, Digest), SandboxError> {
    if let Ok(branch) = BranchName::parse(raw_ref) {
        match store.branch_head(&branch) {
            Ok(cid) => {
                let commit = store.get_commit(cid).map_err(map_cas_error)?;
                return Ok((Some(cid), commit.tree));
            }
            Err(CasError::BranchNotFound(_)) if raw_ref.len() == 64 => {}
            Err(err) => return Err(map_cas_error(err)),
        }
    }

    if raw_ref.len() == 64
        && let Ok(digest) = Digest::from_hex(raw_ref)
    {
        if let Ok(commit) = store.get_commit(digest) {
            return Ok((Some(digest), commit.tree));
        }
        if store.objects().get_tree(digest).is_ok() {
            return Ok((None, digest));
        }
        return Err(SandboxError::NotFound(format!(
            "workspace commit or tree `{raw_ref}` not found"
        )));
    }

    Err(SandboxError::NotFound(format!(
        "workspace ref `{raw_ref}` not found"
    )))
}

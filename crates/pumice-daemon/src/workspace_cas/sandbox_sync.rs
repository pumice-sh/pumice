use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use pumice_cas::{
    BranchName, CasError, CommitOptions, Compression, DeltaWrite, IngestOptions, RelPath,
};
use pumice_proto::v1::{
    CopyFormat as ProtoCopyFormat, SandboxWorkspaceInfo, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxResponse, WorkspaceDiffStats, run_command_event,
};
use pumice_proto::wire::CopyFormat as WireCopyFormat;
use tokio::sync::mpsc;

use crate::archive::ExtractLimits;
use crate::console_client::COPY_CHUNK_SIZE;
use crate::sandbox::SandboxManager;
use crate::sandbox_state::{RunCommandParams, SandboxError};

use super::proto::{commit_to_proto, map_cas_error, tree_diff_stats_to_proto};
use super::{
    PreparedWorkspacePush, SyncedSandboxWorkspace, WorkspaceCasManager,
    normalize_workspace_guest_path, run_blocking,
};

pub(super) const MAX_DELETE_PATHS_PER_BATCH: usize = 128;
const MAX_DELETE_ARG_BYTES: usize = 64 * 1024;

impl WorkspaceCasManager {
    /// Prepare a full or incremental `.tar.gz` bundle (plus any deleted paths) for pushing `branch`
    /// into `sandbox_id` at `guest_path`.
    pub async fn prepare_push_to_sandbox(
        &self,
        sandbox_id: &str,
        branch_raw: &str,
        guest_path_raw: &str,
        full_sync: bool,
        override_host_repo: Option<&str>,
    ) -> Result<PreparedWorkspacePush, SandboxError> {
        let branch = BranchName::parse(branch_raw).map_err(map_cas_error)?;
        let guest_path = normalize_workspace_guest_path(guest_path_raw)?;

        let prev = self
            .synced
            .read()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?
            .get(&(sandbox_id.to_string(), guest_path.clone()))
            .cloned();

        let prev_known_tree = prev.as_ref().map(|s| s.tree);
        let prev_tree = if full_sync { None } else { prev_known_tree };
        let host_repo_path = override_host_repo
            .map(ToOwned::to_owned)
            .or_else(|| prev.as_ref().map(|s| s.host_repo_path.clone()))
            .unwrap_or_default();
        let prev_base_commit = prev.as_ref().map(|s| s.base_commit.clone());

        let store = self.store.clone();
        run_blocking(move || {
            let commit_id = store.branch_head(&branch).map_err(map_cas_error)?;
            let commit = store.get_commit(commit_id).map_err(map_cas_error)?;
            let target_tree = commit.tree;
            let commit_hex = commit_id.to_hex();
            let base_commit = prev_base_commit.unwrap_or_else(|| commit_hex.clone());

            if let Some(base_tree) = prev_tree {
                let plan = store
                    .plan_delta(base_tree, target_tree)
                    .map_err(map_cas_error)?;
                let written_entries = plan.writes.len() as u64;
                let pre_remove_paths = collect_pre_remove_paths(&plan.deletes, &plan.writes);
                let bundle = store
                    .export_delta_bundle(base_tree, target_tree, Compression::Gzip)
                    .map_err(map_cas_error)?;
                Ok(PreparedWorkspacePush {
                    branch: branch.as_str().to_string(),
                    commit_id: commit_hex,
                    tree: target_tree,
                    guest_path,
                    incremental: true,
                    archive_tar_gz: bundle.archive,
                    deletes: bundle.deletes,
                    pre_remove_paths,
                    written_entries,
                    unchanged_entries: bundle.unchanged_entries,
                    host_repo_path,
                    base_commit,
                })
            } else {
                let (deletes, pre_remove_paths) = if let Some(prior_tree) = prev_known_tree {
                    let plan = store
                        .plan_delta(prior_tree, target_tree)
                        .map_err(map_cas_error)?;
                    let pre_remove = collect_pre_remove_paths(&plan.deletes, &plan.writes);
                    (plan.deletes, pre_remove)
                } else {
                    (Vec::new(), Vec::new())
                };
                let manifest = store.build_manifest(target_tree).map_err(map_cas_error)?;
                let written_entries = manifest.entries.len() as u64;
                let archive_tar_gz = store
                    .export_tree_tar(target_tree, Compression::Gzip)
                    .map_err(map_cas_error)?;
                Ok(PreparedWorkspacePush {
                    branch: branch.as_str().to_string(),
                    commit_id: commit_hex,
                    tree: target_tree,
                    guest_path,
                    incremental: false,
                    archive_tar_gz,
                    deletes,
                    pre_remove_paths,
                    written_entries,
                    unchanged_entries: 0,
                    host_repo_path,
                    base_commit,
                })
            }
        })
        .await
    }

    /// Record that `sandbox_id` now holds the tree described by `push`.
    pub fn record_push_complete(
        &self,
        sandbox_id: &str,
        push: &PreparedWorkspacePush,
    ) -> Result<SandboxWorkspaceInfo, SandboxError> {
        let state = SyncedSandboxWorkspace {
            branch: push.branch.clone(),
            mount_path: push.guest_path.clone(),
            base_commit: push.base_commit.clone(),
            head_commit: push.commit_id.clone(),
            tree: push.tree,
            host_repo_path: push.host_repo_path.clone(),
            updated_seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
        };
        let info = state.to_proto();
        self.synced
            .write()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?
            .insert((sandbox_id.to_string(), push.guest_path.clone()), state);
        Ok(info)
    }

    /// Ingest a validated `.tar.gz` pulled from a sandbox into `branch` and update the sandbox's
    /// synced tree state.
    pub async fn commit_pulled_tar(
        &self,
        sandbox_id: &str,
        branch_raw: &str,
        guest_path_raw: &str,
        tar_gz_bytes: Vec<u8>,
        message: String,
        author: String,
    ) -> Result<(SyncWorkspaceFromSandboxResponse, SandboxWorkspaceInfo), SandboxError> {
        let branch = BranchName::parse(branch_raw).map_err(map_cas_error)?;
        let guest_path = normalize_workspace_guest_path(guest_path_raw)?;
        let sb_id = sandbox_id.to_string();
        let store = self.store.clone();

        let (resp, new_tree, commit_hex, parent_hex) = run_blocking(move || {
            let prev_head = match store.branch_head(&branch) {
                Ok(h) => Some(h),
                Err(CasError::BranchNotFound(_)) => None,
                Err(err) => return Err(map_cas_error(err)),
            };
            let prev_tree = match prev_head {
                Some(h) => Some(store.get_commit(h).map_err(map_cas_error)?.tree),
                None => None,
            };

            let mut commit_opts = CommitOptions::new(if message.is_empty() {
                format!("Sync workspace from sandbox {sb_id}")
            } else {
                message
            });
            if !author.is_empty() {
                commit_opts.author = Some(author);
            }
            commit_opts.metadata.insert("sandbox_id".to_string(), sb_id);

            let ingest = IngestOptions::default();
            let res = store
                .commit_tar(
                    &branch,
                    &tar_gz_bytes,
                    Compression::Gzip,
                    &ingest,
                    commit_opts,
                )
                .map_err(map_cas_error)?;
            let commit_obj = store.get_commit(res.commit).map_err(map_cas_error)?;

            let diff_stats = if let Some(pt) = prev_tree {
                let d = store
                    .diff_trees(pt, res.snapshot.tree)
                    .map_err(map_cas_error)?;
                Some(tree_diff_stats_to_proto(&d))
            } else {
                Some(WorkspaceDiffStats {
                    added: res.snapshot.files + res.snapshot.dirs + res.snapshot.symlinks,
                    deleted: 0,
                    modified: 0,
                    bytes_added: res.snapshot.total_bytes,
                    bytes_deleted: 0,
                })
            };

            let commit_hex = res.commit.to_hex();
            let parent_hex = prev_head.map(|d| d.to_hex()).unwrap_or_default();
            let resp = SyncWorkspaceFromSandboxResponse {
                branch: branch.as_str().to_string(),
                commit: Some(commit_to_proto(res.commit, &commit_obj)),
                parent_commit_id: parent_hex.clone(),
                file_count: res.snapshot.files,
                total_bytes: res.snapshot.total_bytes,
                new_blobs: res.snapshot.new_blobs,
                reused_blobs: res.snapshot.deduplicated_blobs,
                diff_from_parent: diff_stats,
            };
            Ok((resp, res.snapshot.tree, commit_hex, parent_hex))
        })
        .await?;

        let mut guard = self
            .synced
            .write()
            .map_err(|_| SandboxError::Internal("workspace sync lock poisoned".to_string()))?;
        let key = (sandbox_id.to_string(), guest_path.clone());
        let (base_commit, host_repo_path) = match guard.get(&key) {
            Some(prev) => (prev.base_commit.clone(), prev.host_repo_path.clone()),
            None => (
                if parent_hex.is_empty() {
                    commit_hex.clone()
                } else {
                    parent_hex
                },
                String::new(),
            ),
        };
        let state = SyncedSandboxWorkspace {
            branch: branch_raw.to_string(),
            mount_path: guest_path,
            base_commit,
            head_commit: commit_hex,
            tree: new_tree,
            host_repo_path,
            updated_seq: self.next_seq.fetch_add(1, Ordering::Relaxed),
        };
        let info = state.to_proto();
        guard.insert(key, state);
        Ok((resp, info))
    }
}

impl SandboxManager {
    /// Push a CAS branch (incrementally if this sandbox already synced the target path) into a
    /// `Ready` sandbox via the existing guest vsock console copy protocol.
    pub async fn sync_workspace_to_sandbox(
        self: &Arc<Self>,
        sandbox_id: &str,
        branch: &str,
        guest_path: &str,
        full_sync: bool,
        override_host_repo: Option<&str>,
    ) -> Result<SyncWorkspaceToSandboxResponse, SandboxError> {
        let _ = self.require_ready_console(sandbox_id)?;
        let push = self
            .workspaces
            .prepare_push_to_sandbox(
                sandbox_id,
                branch,
                guest_path,
                full_sync,
                override_host_repo,
            )
            .await?;

        let mut mutated_guest = false;
        if !push.pre_remove_paths.is_empty() {
            for argv in chunk_remove_paths(&push.guest_path, &push.pre_remove_paths) {
                mutated_guest = true;
                let mut rx = match self
                    .run_command(RunCommandParams {
                        sandbox_id: sandbox_id.to_string(),
                        argv,
                        env: HashMap::new(),
                        cwd: String::new(),
                        timeout_ms: 30_000,
                        pty: None,
                    })
                    .await
                {
                    Ok(rx) => rx,
                    Err(err) => {
                        self.workspaces
                            .invalidate_sandbox_path(sandbox_id, &push.guest_path);
                        return Err(err);
                    }
                };
                while let Some(item) = rx.recv().await {
                    let ev = match item {
                        Ok(ev) => ev,
                        Err(s) => {
                            self.workspaces
                                .invalidate_sandbox_path(sandbox_id, &push.guest_path);
                            return Err(SandboxError::Internal(format!(
                                "workspace incremental delete failed inside sandbox \
                                 `{sandbox_id}`: {}",
                                s.message()
                            )));
                        }
                    };
                    if let Some(run_command_event::Event::Exit(exit)) = ev.event
                        && exit.exit_code != 0
                    {
                        self.workspaces
                            .invalidate_sandbox_path(sandbox_id, &push.guest_path);
                        return Err(SandboxError::Internal(format!(
                            "workspace incremental delete exited with status {} ({})",
                            exit.exit_code, exit.error_message
                        )));
                    }
                }
            }
        }

        let mut bytes_transferred = 0u64;
        if push.written_entries > 0 || !push.incremental {
            let total_bytes = push.archive_tar_gz.len() as u64;
            let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
            let archive_bytes = push.archive_tar_gz.clone();
            let pump = tokio::spawn(async move {
                for chunk in archive_bytes.chunks(COPY_CHUNK_SIZE) {
                    if tx.send(chunk.to_vec()).await.is_err() {
                        break;
                    }
                }
            });
            let copy_res = self
                .copy_to_sandbox(
                    sandbox_id,
                    push.guest_path.clone(),
                    WireCopyFormat::TarGz,
                    0o755,
                    total_bytes,
                    rx,
                )
                .await;
            let _ = pump.await;
            let done = match copy_res {
                Ok(done) => done,
                Err(err) => {
                    if mutated_guest {
                        self.workspaces
                            .invalidate_sandbox_path(sandbox_id, &push.guest_path);
                    }
                    return Err(err);
                }
            };
            bytes_transferred = if done.bytes_transferred > 0 {
                done.bytes_transferred
            } else {
                total_bytes
            };
        }

        let ws_info = self.workspaces.record_push_complete(sandbox_id, &push)?;
        let _ = self.set_workspace_info(sandbox_id, ws_info)?;

        Ok(SyncWorkspaceToSandboxResponse {
            branch: push.branch,
            commit_id: push.commit_id,
            tree_id: push.tree.to_hex(),
            guest_path: push.guest_path,
            incremental: push.incremental,
            written_entries: push.written_entries,
            deleted_entries: push.deletes.len() as u64,
            unchanged_entries: push.unchanged_entries,
            bytes_transferred,
        })
    }

    /// Pull a workspace directory from a `Ready` sandbox, validate against Invariant I7, and
    /// commit it into a host-side CAS workspace branch.
    pub async fn sync_workspace_from_sandbox(
        &self,
        sandbox_id: &str,
        branch: &str,
        guest_path: &str,
        message: String,
        author: String,
    ) -> Result<SyncWorkspaceFromSandboxResponse, SandboxError> {
        let _ = BranchName::parse(branch).map_err(map_cas_error)?;
        let normalized_guest_path = normalize_workspace_guest_path(guest_path)?;
        let outcome = self
            .copy_from_sandbox(
                sandbox_id,
                normalized_guest_path.clone(),
                ProtoCopyFormat::TarGz,
                ExtractLimits::default(),
            )
            .await?;

        let (resp, ws_info) = self
            .workspaces
            .commit_pulled_tar(
                sandbox_id,
                branch,
                &normalized_guest_path,
                outcome.bytes,
                message,
                author,
            )
            .await?;
        let _ = self.set_workspace_info(sandbox_id, ws_info)?;
        Ok(resp)
    }
}

fn collect_pre_remove_paths(deletes: &[RelPath], writes: &[DeltaWrite]) -> Vec<RelPath> {
    let mut set: BTreeSet<RelPath> = deletes.iter().cloned().collect();
    for write in writes {
        if let Some(ref prev) = write.previous
            && std::mem::discriminant(prev) != std::mem::discriminant(&write.entry)
        {
            set.insert(write.path.clone());
        }
    }
    let mut paths: Vec<RelPath> = set.into_iter().collect();
    paths.sort_by(|a, b| {
        b.as_str()
            .matches('/')
            .count()
            .cmp(&a.as_str().matches('/').count())
            .then_with(|| b.as_str().cmp(a.as_str()))
    });
    paths
}

pub(super) fn chunk_remove_paths(guest_path: &str, paths: &[RelPath]) -> Vec<Vec<String>> {
    let mut batches = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut current_bytes = 0usize;

    for rel in paths {
        let full = format!("{guest_path}/{}", rel.as_str());
        let item_bytes = full.len() + 8;
        let would_exceed = !current.is_empty()
            && (current.len() >= MAX_DELETE_PATHS_PER_BATCH
                || current_bytes.saturating_add(item_bytes) > MAX_DELETE_ARG_BYTES);
        if would_exceed {
            let mut argv = Vec::with_capacity(current.len() + 3);
            argv.push("/bin/rm".to_string());
            argv.push("-rf".to_string());
            argv.push("--".to_string());
            argv.extend(std::mem::take(&mut current));
            batches.push(argv);
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(item_bytes);
        current.push(full);
    }

    if !current.is_empty() {
        let mut argv = Vec::with_capacity(current.len() + 3);
        argv.push("/bin/rm".to_string());
        argv.push("-rf".to_string());
        argv.push("--".to_string());
        argv.extend(current);
        batches.push(argv);
    }
    batches
}

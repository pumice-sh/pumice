use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use pumice_proto::v1::{
    CloneDiskRequest, CreateDiskRequest, DeleteDiskRequest, DeleteWorkspaceBranchRequest,
    DiffWorkspaceRequest, ForkWorkspaceBranchRequest, GetDiskRequest, ListDisksRequest,
    ListWorkspaceBranchesRequest, MergeBackWorkspaceRequest, RollbackDiskRequest,
    SnapshotDiskRequest, SnapshotWorkspaceRequest, SyncWorkspaceFromSandboxRequest,
    SyncWorkspaceToSandboxRequest, WorkspaceDriftPolicy, WorkspaceGitMergeMode,
};
use serde_json::{Value, json};

use crate::commands::resolve_host_path_string;
use crate::image_build::{gc_images, inspect_image, list_images, remove_image, resolve_images_dir};
use crate::output::{
    CloneDiskView, CreateDiskView, DiskView, PtySessionView, RollbackDiskView, SnapshotDiskView,
    WorkspaceBranchView, WorkspaceCommitView, WorkspaceDiffStatsView,
};

use super::capture::{bound_diff_entries, bound_drift_entries, bound_text};
use super::parse::{
    opt_string, opt_u32, opt_u64, parse_pty_session_close_request, parse_pty_session_list_request,
    req_string, validate_object_args,
};

pub(super) async fn dispatch_workspace_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
) -> Result<Value> {
    match name {
        "workspace_snapshot" => {
            let raw_host_path = req_string(&args, "host_path")?;
            if raw_host_path.trim().is_empty() {
                bail!("`host_path` must not be empty");
            }
            let host_path = resolve_host_path_string(Path::new(&raw_host_path))?;
            let branch = req_string(&args, "branch")?;
            let resp = client
                .snapshot_workspace(SnapshotWorkspaceRequest {
                    host_path,
                    branch,
                    message: opt_string(&args, "message").unwrap_or_default(),
                    author: opt_string(&args, "author").unwrap_or_default(),
                    git_repo: args
                        .get("git_repo")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .await
                .context("SnapshotWorkspace RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit": resp.commit.as_ref().map(WorkspaceCommitView::from),
                "file_count": resp.file_count,
                "total_bytes": resp.total_bytes,
                "new_blobs": resp.new_blobs,
                "reused_blobs": resp.reused_blobs,
                "git_head_oid": resp.git_head_oid,
                "git_branch": resp.git_branch,
                "git_is_clean": resp.git_is_clean,
            }))
        }
        "workspace_branches" => {
            let resp = client
                .list_workspace_branches(ListWorkspaceBranchesRequest {})
                .await
                .context("ListWorkspaceBranches RPC failed")?
                .into_inner();
            let branches: Vec<WorkspaceBranchView> = resp
                .branches
                .iter()
                .map(WorkspaceBranchView::from)
                .collect();
            Ok(json!({ "branches": branches }))
        }
        "workspace_fork" => {
            let resp = client
                .fork_workspace_branch(ForkWorkspaceBranchRequest {
                    source_branch: req_string(&args, "source_branch")?,
                    new_branch: req_string(&args, "new_branch")?,
                })
                .await
                .context("ForkWorkspaceBranch RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch.as_ref().map(WorkspaceBranchView::from)
            }))
        }
        "workspace_remove" => {
            let resp = client
                .delete_workspace_branch(DeleteWorkspaceBranchRequest {
                    branch: req_string(&args, "branch")?,
                })
                .await
                .context("DeleteWorkspaceBranch RPC failed")?
                .into_inner();
            Ok(json!({ "branch": resp.branch, "deleted": true }))
        }
        "workspace_diff" => {
            let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
                Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
                None => default_max_output_bytes,
            };
            let resp = client
                .diff_workspace(DiffWorkspaceRequest {
                    base_ref: req_string(&args, "base_ref")?,
                    target_ref: req_string(&args, "target_ref")?,
                    include_patch: args
                        .get("include_patch")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    context_lines: opt_u32(&args, "context_lines")?.unwrap_or(3),
                })
                .await
                .context("DiffWorkspace RPC failed")?
                .into_inner();
            let entries_total = resp.entries.len();
            let (entries, entries_truncated) = bound_diff_entries(&resp.entries, max_output_bytes);
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, max_output_bytes);
            Ok(json!({
                "base_tree": resp.base_tree,
                "target_tree": resp.target_tree,
                "entries": entries,
                "entries_total": entries_total,
                "entries_truncated": entries_truncated,
                "stats": resp.stats.as_ref().map(WorkspaceDiffStatsView::from),
                "unified_patch": unified_patch,
                "patch_total_bytes": patch_total_bytes,
                "patch_truncated": patch_truncated,
                "truncated": entries_truncated || patch_truncated,
            }))
        }
        "workspace_push" => {
            let resp = client
                .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
                    sandbox_id: req_string(&args, "sandbox_id")?,
                    branch: req_string(&args, "branch")?,
                    guest_path: opt_string(&args, "guest_path").unwrap_or_default(),
                    full_sync: args
                        .get("full_sync")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                })
                .await
                .context("SyncWorkspaceToSandbox RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit_id": resp.commit_id,
                "tree_id": resp.tree_id,
                "guest_path": resp.guest_path,
                "incremental": resp.incremental,
                "written_entries": resp.written_entries,
                "deleted_entries": resp.deleted_entries,
                "unchanged_entries": resp.unchanged_entries,
                "bytes_transferred": resp.bytes_transferred,
            }))
        }
        "workspace_pull" => {
            let resp = client
                .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
                    sandbox_id: req_string(&args, "sandbox_id")?,
                    branch: req_string(&args, "branch")?,
                    guest_path: opt_string(&args, "guest_path").unwrap_or_default(),
                    message: opt_string(&args, "message").unwrap_or_default(),
                    author: opt_string(&args, "author").unwrap_or_default(),
                })
                .await
                .context("SyncWorkspaceFromSandbox RPC failed")?
                .into_inner();
            Ok(json!({
                "branch": resp.branch,
                "commit": resp.commit.as_ref().map(WorkspaceCommitView::from),
                "parent_commit_id": resp.parent_commit_id,
                "file_count": resp.file_count,
                "total_bytes": resp.total_bytes,
                "new_blobs": resp.new_blobs,
                "reused_blobs": resp.reused_blobs,
                "diff_from_parent": resp.diff_from_parent.as_ref().map(WorkspaceDiffStatsView::from),
            }))
        }
        "workspace_merge_back" => {
            let raw_host_dir = req_string(&args, "host_dir")?;
            if raw_host_dir.trim().is_empty() {
                bail!("`host_dir` must not be empty");
            }
            let host_dir = resolve_host_path_string(Path::new(&raw_host_dir))?;
            let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
                Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
                None => default_max_output_bytes,
            };
            let drift_policy = match opt_string(&args, "drift_policy")
                .unwrap_or_else(|| "fail_on_conflict".to_string())
                .as_str()
            {
                "fail_on_conflict" => WorkspaceDriftPolicy::FailOnConflict,
                "fail_on_any_drift" => WorkspaceDriftPolicy::FailOnAnyDrift,
                "force_overwrite" => WorkspaceDriftPolicy::ForceOverwrite,
                other => bail!("unknown `drift_policy` value `{other}`"),
            };
            let git_mode = match opt_string(&args, "git_mode")
                .unwrap_or_else(|| "none".to_string())
                .as_str()
            {
                "none" => WorkspaceGitMergeMode::None,
                "working_tree" => WorkspaceGitMergeMode::WorkingTree,
                "new_branch" => WorkspaceGitMergeMode::NewBranch,
                other => bail!("unknown `git_mode` value `{other}`"),
            };
            let git_branch = opt_string(&args, "git_branch").unwrap_or_default();
            if git_mode == WorkspaceGitMergeMode::NewBranch && git_branch.is_empty() {
                bail!("`git_branch` is required when `git_mode` is `new_branch`");
            }
            let resp = client
                .merge_back_workspace(MergeBackWorkspaceRequest {
                    base_ref: opt_string(&args, "base_ref").unwrap_or_default(),
                    target_ref: req_string(&args, "target_ref")?,
                    host_dir,
                    dry_run: args
                        .get("dry_run")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    drift_policy: drift_policy as i32,
                    git_mode: git_mode as i32,
                    git_branch,
                    git_base_rev: opt_string(&args, "git_base_rev").unwrap_or_default(),
                    git_allow_dirty: args
                        .get("git_allow_dirty")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    commit_message: opt_string(&args, "commit_message").unwrap_or_default(),
                    author_name: opt_string(&args, "author_name").unwrap_or_default(),
                    author_email: opt_string(&args, "author_email").unwrap_or_default(),
                })
                .await
                .context("MergeBackWorkspace RPC failed")?
                .into_inner();
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, max_output_bytes);
            let conflicting_drift_total = resp.conflicting_drift.len();
            let non_conflicting_drift_total = resp.non_conflicting_drift.len();
            let (conflicting_drift, conflict_truncated) =
                bound_drift_entries(&resp.conflicting_drift, max_output_bytes);
            let (non_conflicting_drift, non_conflict_truncated) =
                bound_drift_entries(&resp.non_conflicting_drift, max_output_bytes);
            let drift_truncated = conflict_truncated || non_conflict_truncated;
            Ok(json!({
                "applied": resp.applied,
                "dry_run": resp.dry_run,
                "base_tree": resp.base_tree,
                "target_tree": resp.target_tree,
                "stats": resp.stats.as_ref().map(WorkspaceDiffStatsView::from),
                "unified_patch": unified_patch,
                "patch_total_bytes": patch_total_bytes,
                "patch_truncated": patch_truncated,
                "conflicting_drift": conflicting_drift,
                "conflicting_drift_total": conflicting_drift_total,
                "non_conflicting_drift": non_conflicting_drift,
                "non_conflicting_drift_total": non_conflicting_drift_total,
                "drift_truncated": drift_truncated,
                "truncated": patch_truncated || drift_truncated,
                "git_branch": resp.git_branch,
                "git_commit_oid": resp.git_commit_oid,
            }))
        }
        other => bail!("unknown workspace MCP tool: {other}"),
    }
}

pub(super) async fn dispatch_disk_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
) -> Result<Value> {
    match name {
        "pumice_disk_create" => {
            let id = req_string(&args, "id")?;
            if id.trim().is_empty() {
                bail!("argument `id` must not be empty");
            }
            let size_bytes = opt_u64(&args, "size_bytes")?
                .ok_or_else(|| anyhow!("missing required argument `size_bytes`"))?;
            if size_bytes == 0 {
                bail!("`size_bytes` must be >= 1");
            }
            let resp = client
                .create_disk(CreateDiskRequest {
                    id,
                    size_bytes,
                    label: opt_string(&args, "label").unwrap_or_default(),
                })
                .await
                .context("CreateDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateDiskView::from(&resp))?)
        }
        "pumice_disk_get" => {
            let disk_id = req_string(&args, "disk_id")?;
            let resp = client
                .get_disk(GetDiskRequest { disk_id })
                .await
                .context("GetDisk RPC failed")?
                .into_inner();
            let disk = resp.disk.context("daemon returned empty GetDiskResponse")?;
            Ok(serde_json::to_value(DiskView::from(&disk))?)
        }
        "pumice_disk_list" => {
            let resp = client
                .list_disks(ListDisksRequest {})
                .await
                .context("ListDisks RPC failed")?
                .into_inner();
            let views: Vec<DiskView> = resp.disks.iter().map(DiskView::from).collect();
            Ok(json!({ "disks": views }))
        }
        "pumice_disk_delete" => {
            let disk_id = req_string(&args, "disk_id")?;
            let resp = client
                .delete_disk(DeleteDiskRequest { disk_id })
                .await
                .context("DeleteDisk RPC failed")?
                .into_inner();
            Ok(json!({ "disk_id": resp.disk_id, "deleted": true }))
        }
        "pumice_disk_snapshot" => {
            let disk_id = req_string(&args, "disk_id")?;
            let snapshot_id = req_string(&args, "snapshot_id")?;
            let resp = client
                .snapshot_disk(SnapshotDiskRequest {
                    disk_id,
                    snapshot_id,
                })
                .await
                .context("SnapshotDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(SnapshotDiskView::from(&resp))?)
        }
        "pumice_disk_clone" => {
            let source_disk_id = req_string(&args, "source_disk_id")?;
            let new_disk_id = req_string(&args, "new_disk_id")?;
            let source_snapshot_id = opt_string(&args, "source_snapshot_id").unwrap_or_default();
            let resp = client
                .clone_disk(CloneDiskRequest {
                    source_disk_id,
                    source_snapshot_id,
                    new_disk_id,
                })
                .await
                .context("CloneDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CloneDiskView::from(&resp))?)
        }
        "pumice_disk_rollback" => {
            let disk_id = req_string(&args, "disk_id")?;
            let snapshot_id = req_string(&args, "snapshot_id")?;
            let resp = client
                .rollback_disk(RollbackDiskRequest {
                    disk_id,
                    snapshot_id,
                })
                .await
                .context("RollbackDisk RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackDiskView::from(&resp))?)
        }
        other => bail!("unknown disk MCP tool: {other}"),
    }
}

fn resolve_images_dir_arg(args: &Value) -> Result<PathBuf> {
    let explicit = match args.get("images_dir") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                bail!("argument `images_dir` must not be empty or whitespace-only");
            }
            Some(PathBuf::from(s))
        }
        Some(_) => bail!("argument `images_dir` must be a string"),
    };
    Ok(resolve_images_dir(explicit.as_deref()))
}

pub(super) async fn dispatch_image_tool(name: &str, args: Value) -> Result<Value> {
    match name {
        "pumice_image_list" | "pumice_image_gc" => validate_object_args(&args, &["images_dir"])?,
        "pumice_image_inspect" | "pumice_image_rm" => {
            validate_object_args(&args, &["name", "images_dir"])?;
        }
        other => bail!("unknown image MCP tool: {other}"),
    }
    let images_dir = resolve_images_dir_arg(&args)?;
    let tool_name = name.to_string();
    tokio::task::spawn_blocking(move || match tool_name.as_str() {
        "pumice_image_list" => {
            let images = list_images(&images_dir)?;
            Ok(json!({
                "images_dir": images_dir.display().to_string(),
                "images": images,
            }))
        }
        "pumice_image_inspect" => {
            let image_name = req_string(&args, "name")?;
            let view = inspect_image(&images_dir, &image_name)?;
            Ok(serde_json::to_value(view)?)
        }
        "pumice_image_rm" => {
            let image_name = req_string(&args, "name")?;
            let removed_dir = remove_image(&images_dir, &image_name)?;
            Ok(json!({
                "name": image_name,
                "image_dir": removed_dir.display().to_string(),
                "removed": true,
            }))
        }
        "pumice_image_gc" => {
            let report = gc_images(&images_dir)?;
            Ok(serde_json::to_value(report)?)
        }
        other => bail!("unknown image MCP tool: {other}"),
    })
    .await
    .context("image MCP tool worker panicked")?
}

pub(super) async fn dispatch_pty_tool(
    client: &mut crate::client::RpcClient,
    name: &str,
    args: Value,
) -> Result<Value> {
    match name {
        "pumice_pty_session_list" => {
            let req = parse_pty_session_list_request(&args)?;
            let sandbox_id = req.sandbox_id.clone();
            let resp = client
                .list_pty_sessions(req)
                .await
                .context("ListPtySessions RPC failed")?
                .into_inner();
            let views: Vec<PtySessionView> =
                resp.sessions.iter().map(PtySessionView::from).collect();
            Ok(json!({
                "sandbox_id": sandbox_id,
                "sessions": views,
            }))
        }
        "pumice_pty_session_close" => {
            let req = parse_pty_session_close_request(&args)?;
            let resp = client
                .close_pty_session(req)
                .await
                .context("ClosePtySession RPC failed")?
                .into_inner();
            Ok(json!({
                "sandbox_id": resp.sandbox_id,
                "session_id": resp.session_id,
                "closed": resp.closed,
            }))
        }
        other => bail!("unknown PTY MCP tool: {other}"),
    }
}

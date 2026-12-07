//! OpenAPI 3.1.0 schemas for endpoints, checkpoints, PTY sessions, disks, and workspaces.

use serde_json::{Map, Value, json};

use super::openapi::{
    bool_s, enum_s, int_s, nullable_ref, obj_schema, ref_s, str_arr_s, str_map_s, str_s,
};

pub(super) fn insert_endpoint_schemas(s: &mut Map<String, Value>) {
    s.insert(
        "CreateSandboxRequest".into(),
        obj_schema(
            vec![
                ("name", str_s()),
                ("vcpu_count", int_s()),
                ("mem_size_mib", int_s()),
                ("env", str_map_s()),
                ("labels", str_map_s()),
                ("assets_dir", str_s()),
                ("boot_timeout_ms", int_s()),
                ("network", nullable_ref("NetworkConfig")),
                ("workspace", nullable_ref("WorkspaceConfig")),
                ("disk", nullable_ref("PersistentDiskConfig")),
            ],
            &[],
        ),
    );
    s.insert(
        "SandboxEnvelope".into(),
        obj_schema(vec![("sandbox", ref_s("SandboxInfo"))], &["sandbox"]),
    );
    s.insert(
        "ListSandboxesResponse".into(),
        obj_schema(
            vec![(
                "sandboxes",
                json!({"type": "array", "items": ref_s("SandboxInfo")}),
            )],
            &["sandboxes"],
        ),
    );
    s.insert(
        "RunCommandRequest".into(),
        obj_schema(
            vec![
                ("argv", str_arr_s()),
                ("env", str_map_s()),
                ("cwd", str_s()),
                ("timeout_ms", int_s()),
            ],
            &["argv"],
        ),
    );
    s.insert(
        "RunCommandResponse".into(),
        obj_schema(
            vec![
                ("exit_code", int_s()),
                ("signal", int_s()),
                ("status", ref_s("CommandExitStatus")),
                ("stdout", str_s()),
                ("stderr", str_s()),
                ("stdout_b64", str_s()),
                ("stderr_b64", str_s()),
                ("timed_out", bool_s()),
                ("cancelled", bool_s()),
                ("error_message", str_s()),
                ("duration_ms", int_s()),
            ],
            &[
                "exit_code",
                "signal",
                "status",
                "stdout",
                "stderr",
                "stdout_b64",
                "stderr_b64",
                "timed_out",
                "cancelled",
                "error_message",
                "duration_ms",
            ],
        ),
    );
    s.insert(
        "RollbackResponse".into(),
        obj_schema(
            vec![
                ("sandbox", ref_s("SandboxInfo")),
                ("epoch_id", int_s()),
                ("dirty_pages_discarded", int_s()),
                ("rollback_us", int_s()),
            ],
            &[
                "sandbox",
                "epoch_id",
                "dirty_pages_discarded",
                "rollback_us",
            ],
        ),
    );

    s.insert(
        "CheckpointInfo".into(),
        obj_schema(
            vec![
                ("id", str_s()),
                ("name", str_s()),
                ("source_sandbox_id", str_s()),
                ("vcpu_count", int_s()),
                ("mem_size_mib", int_s()),
                ("memory_file_bytes", int_s()),
                ("created_at_unix_ms", int_s()),
                ("ref_count", int_s()),
                ("labels", str_map_s()),
                ("asset_version", str_s()),
                ("parent_checkpoint_id", str_s()),
                ("depth", int_s()),
                ("child_count", int_s()),
                ("descendant_ref_count", int_s()),
            ],
            &["id"],
        ),
    );
    s.insert(
        "CreateCheckpointRequest".into(),
        obj_schema(vec![("name", str_s()), ("labels", str_map_s())], &[]),
    );
    s.insert(
        "CreateCheckpointResponse".into(),
        obj_schema(
            vec![
                ("checkpoint", ref_s("CheckpointInfo")),
                ("capture_us", int_s()),
            ],
            &["checkpoint", "capture_us"],
        ),
    );
    s.insert(
        "ListCheckpointsResponse".into(),
        obj_schema(
            vec![(
                "checkpoints",
                json!({"type": "array", "items": ref_s("CheckpointInfo")}),
            )],
            &["checkpoints"],
        ),
    );
    s.insert(
        "ForkSandboxRequest".into(),
        obj_schema(
            vec![
                ("name", str_s()),
                ("labels", str_map_s()),
                ("prewarm_hot_pages", bool_s()),
                ("network", nullable_ref("NetworkConfig")),
                ("workspace", nullable_ref("WorkspaceConfig")),
                ("disk", nullable_ref("PersistentDiskConfig")),
            ],
            &[],
        ),
    );
    s.insert(
        "ForkSandboxResponse".into(),
        obj_schema(
            vec![("sandbox", ref_s("SandboxInfo")), ("fork_us", int_s())],
            &["sandbox", "fork_us"],
        ),
    );
    s.insert(
        "RemoveCheckpointResponse".into(),
        obj_schema(
            vec![
                ("removed", bool_s()),
                ("removed_checkpoint_ids", str_arr_s()),
            ],
            &["removed", "removed_checkpoint_ids"],
        ),
    );

    s.insert(
        "UpdateNetworkRequest".into(),
        obj_schema(
            vec![("network", nullable_ref("NetworkConfig"))],
            &["network"],
        ),
    );
    s.insert(
        "UpdateNetworkResponse".into(),
        obj_schema(
            vec![
                ("sandbox", ref_s("SandboxInfo")),
                ("network", nullable_ref("SandboxNetworkInfo")),
            ],
            &["sandbox", "network"],
        ),
    );
    s.insert(
        "ReloadSecretsRequest".into(),
        obj_schema(
            vec![(
                "secrets",
                json!({"type": "array", "items": ref_s("SecretPlaceholderConfig")}),
            )],
            &[],
        ),
    );
    s.insert(
        "ReloadSecretsResponse".into(),
        obj_schema(
            vec![
                ("sandbox", ref_s("SandboxInfo")),
                ("network", nullable_ref("SandboxNetworkInfo")),
                ("reloaded_secret_names", str_arr_s()),
            ],
            &["sandbox", "network", "reloaded_secret_names"],
        ),
    );

    s.insert(
        "CommandExit".into(),
        obj_schema(
            vec![
                ("exit_code", int_s()),
                ("signal", int_s()),
                ("status", ref_s("CommandExitStatus")),
                ("duration_ms", int_s()),
                ("error_message", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "PtySessionInfo".into(),
        obj_schema(
            vec![
                ("session_id", str_s()),
                ("sandbox_id", str_s()),
                ("state", ref_s("PtySessionState")),
                ("argv", str_arr_s()),
                ("cols", int_s()),
                ("rows", int_s()),
                ("term", str_s()),
                ("created_at_unix_ms", int_s()),
                ("last_attached_unix_ms", int_s()),
                ("buffered_bytes", int_s()),
                ("exit", nullable_ref("CommandExit")),
                ("detach_on_disconnect", bool_s()),
            ],
            &["session_id", "sandbox_id", "state"],
        ),
    );
    s.insert(
        "ListPtySessionsResponse".into(),
        obj_schema(
            vec![(
                "sessions",
                json!({"type": "array", "items": ref_s("PtySessionInfo")}),
            )],
            &["sessions"],
        ),
    );
    s.insert(
        "ClosePtySessionResponse".into(),
        obj_schema(
            vec![
                ("sandbox_id", str_s()),
                ("session_id", str_s()),
                ("closed", bool_s()),
            ],
            &["sandbox_id", "session_id", "closed"],
        ),
    );

    s.insert(
        "DiskInfo".into(),
        obj_schema(
            vec![
                ("id", str_s()),
                ("logical_bytes", int_s()),
                ("allocated_bytes", int_s()),
                ("created_at_unix_ms", int_s()),
                ("label", str_s()),
                ("attached_sandbox_id", str_s()),
                ("snapshots", str_arr_s()),
            ],
            &["id"],
        ),
    );
    s.insert(
        "ListDisksResponse".into(),
        obj_schema(
            vec![(
                "disks",
                json!({"type": "array", "items": ref_s("DiskInfo")}),
            )],
            &["disks"],
        ),
    );
    s.insert(
        "DiskEnvelope".into(),
        obj_schema(vec![("disk", ref_s("DiskInfo"))], &["disk"]),
    );
    s.insert(
        "CreateDiskRequest".into(),
        obj_schema(
            vec![("id", str_s()), ("size_bytes", int_s()), ("label", str_s())],
            &[],
        ),
    );
    s.insert(
        "SnapshotDiskRequest".into(),
        obj_schema(vec![("snapshot_id", str_s())], &[]),
    );
    s.insert(
        "SnapshotDiskResponse".into(),
        obj_schema(
            vec![
                ("disk", ref_s("DiskInfo")),
                ("snapshot_id", str_s()),
                ("clone_method", ref_s("DiskCloneMethod")),
            ],
            &["disk", "snapshot_id", "clone_method"],
        ),
    );
    s.insert(
        "CloneDiskRequest".into(),
        obj_schema(
            vec![("source_snapshot_id", str_s()), ("new_disk_id", str_s())],
            &[],
        ),
    );
    s.insert(
        "DiskCloneResponse".into(),
        obj_schema(
            vec![
                ("disk", ref_s("DiskInfo")),
                ("clone_method", ref_s("DiskCloneMethod")),
            ],
            &["disk", "clone_method"],
        ),
    );
    s.insert(
        "RollbackDiskRequest".into(),
        obj_schema(vec![("snapshot_id", str_s())], &["snapshot_id"]),
    );
    s.insert(
        "CacheBaseInfo".into(),
        obj_schema(
            vec![
                ("key", str_s()),
                ("digest_sha256", str_s()),
                ("logical_bytes", int_s()),
                ("allocated_bytes", int_s()),
                ("block_size", int_s()),
            ],
            &[
                "key",
                "digest_sha256",
                "logical_bytes",
                "allocated_bytes",
                "block_size",
            ],
        ),
    );
    s.insert(
        "ListCacheBasesResponse".into(),
        obj_schema(
            vec![(
                "caches",
                json!({"type": "array", "items": ref_s("CacheBaseInfo")}),
            )],
            &["caches"],
        ),
    );
    s.insert(
        "CacheBaseEnvelope".into(),
        obj_schema(vec![("cache", ref_s("CacheBaseInfo"))], &["cache"]),
    );
    s.insert(
        "PromoteCacheBaseRequest".into(),
        obj_schema(
            vec![("source_disk_id", str_s()), ("cache_key", str_s())],
            &["source_disk_id", "cache_key"],
        ),
    );
    s.insert(
        "DeleteCacheBaseResponse".into(),
        obj_schema(
            vec![("cache_key", str_s()), ("deleted", bool_s())],
            &["cache_key", "deleted"],
        ),
    );
    s.insert(
        "HydrateCacheResponse".into(),
        obj_schema(
            vec![
                ("cache_key", str_s()),
                ("status", str_s()),
                ("cache", nullable_ref("CacheBaseInfo")),
            ],
            &["cache_key", "status"],
        ),
    );
    s.insert(
        "PublishCacheResponse".into(),
        obj_schema(
            vec![
                ("cache_key", str_s()),
                ("sha256", str_s()),
                ("logical_bytes", int_s()),
                ("compressed_bytes", int_s()),
                ("updated_at_ms", int_s()),
            ],
            &[
                "cache_key",
                "sha256",
                "logical_bytes",
                "compressed_bytes",
                "updated_at_ms",
            ],
        ),
    );

    s.insert(
        "WorkspaceCommitInfo".into(),
        obj_schema(
            vec![
                ("commit_id", str_s()),
                ("tree_id", str_s()),
                ("parents", str_arr_s()),
                ("message", str_s()),
                ("author", str_s()),
                ("created_at_unix_ms", int_s()),
                ("metadata", str_map_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "WorkspaceBranchInfo".into(),
        obj_schema(
            vec![
                ("name", str_s()),
                ("head_commit_id", str_s()),
                ("tree_id", str_s()),
                ("message", str_s()),
                ("created_at_unix_ms", int_s()),
                ("metadata", str_map_s()),
            ],
            &["name"],
        ),
    );
    s.insert(
        "WorkspaceDiffEntry".into(),
        obj_schema(
            vec![
                ("path", str_s()),
                ("kind", ref_s("WorkspaceDiffKind")),
                ("old_kind", str_s()),
                ("new_kind", str_s()),
                ("old_size", int_s()),
                ("new_size", int_s()),
                ("old_digest", str_s()),
                ("new_digest", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "WorkspaceDiffStats".into(),
        obj_schema(
            vec![
                ("added", int_s()),
                ("deleted", int_s()),
                ("modified", int_s()),
                ("bytes_added", int_s()),
                ("bytes_deleted", int_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "WorkspaceDriftEntry".into(),
        obj_schema(vec![("path", str_s()), ("reason", str_s())], &[]),
    );
    s.insert(
        "ListWorkspaceBranchesResponse".into(),
        obj_schema(
            vec![(
                "branches",
                json!({"type": "array", "items": ref_s("WorkspaceBranchInfo")}),
            )],
            &["branches"],
        ),
    );
    s.insert(
        "SnapshotWorkspaceRequest".into(),
        obj_schema(
            vec![
                ("host_path", str_s()),
                ("branch", str_s()),
                ("message", str_s()),
                ("author", str_s()),
                ("git_repo", bool_s()),
            ],
            &["host_path", "branch"],
        ),
    );
    s.insert(
        "SnapshotWorkspaceResponse".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                ("commit", nullable_ref("WorkspaceCommitInfo")),
                ("file_count", int_s()),
                ("total_bytes", int_s()),
                ("new_blobs", int_s()),
                ("reused_blobs", int_s()),
                ("git_head_oid", str_s()),
                ("git_branch", str_s()),
                ("git_is_clean", bool_s()),
            ],
            &["branch"],
        ),
    );
    s.insert(
        "ForkWorkspaceBranchRequest".into(),
        obj_schema(
            vec![("source_branch", str_s()), ("new_branch", str_s())],
            &["source_branch", "new_branch"],
        ),
    );
    s.insert(
        "ForkWorkspaceBranchResponse".into(),
        obj_schema(
            vec![("branch", nullable_ref("WorkspaceBranchInfo"))],
            &["branch"],
        ),
    );
    s.insert(
        "DiffWorkspaceRequest".into(),
        obj_schema(
            vec![
                ("base_ref", str_s()),
                ("target_ref", str_s()),
                ("include_patch", bool_s()),
                ("context_lines", int_s()),
            ],
            &["base_ref", "target_ref"],
        ),
    );
    s.insert(
        "DiffWorkspaceResponse".into(),
        obj_schema(
            vec![
                ("base_tree", str_s()),
                ("target_tree", str_s()),
                (
                    "entries",
                    json!({"type": "array", "items": ref_s("WorkspaceDiffEntry")}),
                ),
                ("stats", ref_s("WorkspaceDiffStats")),
                ("unified_patch", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SyncWorkspaceToRequest".into(),
        obj_schema(
            vec![
                ("sandbox_id", str_s()),
                ("branch", str_s()),
                ("guest_path", str_s()),
                ("full_sync", bool_s()),
            ],
            &["sandbox_id", "branch"],
        ),
    );
    s.insert(
        "SyncWorkspaceToResponse".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                ("commit_id", str_s()),
                ("tree_id", str_s()),
                ("guest_path", str_s()),
                ("incremental", bool_s()),
                ("written_entries", int_s()),
                ("deleted_entries", int_s()),
                ("unchanged_entries", int_s()),
                ("bytes_transferred", int_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SyncWorkspaceFromRequest".into(),
        obj_schema(
            vec![
                ("sandbox_id", str_s()),
                ("branch", str_s()),
                ("guest_path", str_s()),
                ("message", str_s()),
                ("author", str_s()),
            ],
            &["sandbox_id", "branch"],
        ),
    );
    s.insert(
        "SyncWorkspaceFromResponse".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                ("commit", nullable_ref("WorkspaceCommitInfo")),
                ("parent_commit_id", str_s()),
                ("file_count", int_s()),
                ("total_bytes", int_s()),
                ("new_blobs", int_s()),
                ("reused_blobs", int_s()),
                ("diff_from_parent", nullable_ref("WorkspaceDiffStats")),
            ],
            &[],
        ),
    );
    s.insert(
        "MergeSecurityWarning".into(),
        obj_schema(
            vec![("path", str_s()), ("reason", str_s())],
            &["path", "reason"],
        ),
    );
    s.insert(
        "MergeBackWorkspaceRequest".into(),
        obj_schema(
            vec![
                ("base_ref", str_s()),
                ("target_ref", str_s()),
                ("host_dir", str_s()),
                ("dry_run", bool_s()),
                ("drift_policy", ref_s("WorkspaceDriftPolicy")),
                ("git_mode", ref_s("WorkspaceGitMergeMode")),
                ("git_branch", str_s()),
                ("git_base_rev", str_s()),
                ("git_allow_dirty", bool_s()),
                ("commit_message", str_s()),
                ("author_name", str_s()),
                ("author_email", str_s()),
                ("allow_high_risk_paths", bool_s()),
            ],
            &["base_ref", "target_ref", "host_dir"],
        ),
    );
    s.insert(
        "MergeBackWorkspaceResponse".into(),
        obj_schema(
            vec![
                ("applied", bool_s()),
                ("dry_run", bool_s()),
                ("base_tree", str_s()),
                ("target_tree", str_s()),
                ("stats", ref_s("WorkspaceDiffStats")),
                ("unified_patch", str_s()),
                (
                    "conflicting_drift",
                    json!({"type": "array", "items": ref_s("WorkspaceDriftEntry")}),
                ),
                (
                    "non_conflicting_drift",
                    json!({"type": "array", "items": ref_s("WorkspaceDriftEntry")}),
                ),
                ("git_branch", str_s()),
                ("git_commit_oid", str_s()),
                (
                    "security_warnings",
                    json!({"type": "array", "items": ref_s("MergeSecurityWarning")}),
                ),
            ],
            &[],
        ),
    );
    s.insert(
        "RunCommandStreamOutputEvent".into(),
        obj_schema(
            vec![
                ("type", enum_s(&["stdout", "stderr"])),
                ("data_b64", str_s()),
                ("data", str_s()),
            ],
            &["type", "data_b64", "data"],
        ),
    );
    s.insert(
        "RunCommandStreamExitEvent".into(),
        obj_schema(
            vec![
                ("type", enum_s(&["exit"])),
                ("exit_code", int_s()),
                ("signal", int_s()),
                ("status", ref_s("CommandExitStatus")),
                ("timed_out", bool_s()),
                ("cancelled", bool_s()),
                ("error_message", str_s()),
                ("duration_ms", int_s()),
            ],
            &[
                "type",
                "exit_code",
                "signal",
                "status",
                "timed_out",
                "cancelled",
                "error_message",
                "duration_ms",
            ],
        ),
    );
    s.insert(
        "RunCommandStreamErrorEvent".into(),
        obj_schema(
            vec![
                ("type", enum_s(&["error"])),
                ("code", str_s()),
                ("message", str_s()),
            ],
            &["type", "code", "message"],
        ),
    );
    s.insert(
        "RunCommandStreamEvent".into(),
        json!({
            "oneOf": [
                ref_s("RunCommandStreamOutputEvent"),
                ref_s("RunCommandStreamExitEvent"),
                ref_s("RunCommandStreamErrorEvent"),
            ]
        }),
    );
    s.insert(
        "CopyToSandboxResponse".into(),
        obj_schema(
            vec![
                ("bytes_transferred", int_s()),
                ("files_transferred", int_s()),
                ("bytes_written", int_s()),
                ("sha256", str_s()),
            ],
            &[
                "bytes_transferred",
                "files_transferred",
                "bytes_written",
                "sha256",
            ],
        ),
    );
    s.insert(
        "MintAgentTokenRequest".into(),
        obj_schema(
            vec![
                ("sandbox_id", json!({"type": ["string", "null"]})),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("ttl_secs", json!({"type": ["integer", "null"]})),
            ],
            &[],
        ),
    );
    s.insert(
        "MintAgentTokenResponse".into(),
        obj_schema(
            vec![
                ("token_id", str_s()),
                ("token", str_s()),
                ("sandbox_id", json!({"type": ["string", "null"]})),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("created_at_unix_ms", int_s()),
                ("expires_at_unix_ms", json!({"type": ["integer", "null"]})),
            ],
            &["token_id", "token", "created_at_unix_ms"],
        ),
    );
    s.insert(
        "AgentTokenInfo".into(),
        obj_schema(
            vec![
                ("token_id", str_s()),
                ("sandbox_id", json!({"type": ["string", "null"]})),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("created_at_unix_ms", int_s()),
                ("expires_at_unix_ms", json!({"type": ["integer", "null"]})),
                ("expired", bool_s()),
            ],
            &["token_id", "created_at_unix_ms", "expired"],
        ),
    );
    s.insert(
        "ListAgentTokensResponse".into(),
        obj_schema(
            vec![(
                "tokens",
                json!({"type": "array", "items": ref_s("AgentTokenInfo")}),
            )],
            &["tokens"],
        ),
    );
    s.insert(
        "CasMissingBlobsRequest".into(),
        obj_schema(vec![("digests", str_arr_s())], &["digests"]),
    );
    s.insert(
        "CasMissingBlobsResponse".into(),
        obj_schema(vec![("missing", str_arr_s())], &["missing"]),
    );
    s.insert(
        "CasPutBlobResponse".into(),
        obj_schema(
            vec![("digest", str_s()), ("size", int_s())],
            &["digest", "size"],
        ),
    );
    s.insert(
        "CasFlatEntry".into(),
        obj_schema(
            vec![
                ("kind", enum_s(&["file", "symlink", "dir"])),
                ("digest", str_s()),
                ("size", int_s()),
                ("mode", int_s()),
                ("target", str_s()),
            ],
            &["kind"],
        ),
    );
    s.insert(
        "CasCommitRequest".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                (
                    "entries",
                    json!({"type": "object", "additionalProperties": ref_s("CasFlatEntry")}),
                ),
                ("message", str_s()),
                ("author", str_s()),
            ],
            &["branch", "entries"],
        ),
    );
    s.insert(
        "CasCommitResponse".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                ("commit_id", str_s()),
                ("tree_id", str_s()),
                ("file_count", int_s()),
                ("dir_count", int_s()),
                ("symlink_count", int_s()),
                ("total_bytes", int_s()),
                ("deduplicated_blobs", int_s()),
            ],
            &["branch", "commit_id", "tree_id"],
        ),
    );
    s.insert(
        "CasExportDeltaRequest".into(),
        obj_schema(
            vec![
                ("base_commit", json!({"type": ["string", "null"]})),
                ("base_branch", json!({"type": ["string", "null"]})),
                ("target_branch", str_s()),
            ],
            &["target_branch"],
        ),
    );
    s.insert(
        "CasExportDeltaResponse".into(),
        obj_schema(
            vec![
                ("base_tree", str_s()),
                ("target_tree", str_s()),
                ("target_commit_id", str_s()),
                ("compression", str_s()),
                ("archive_b64", str_s()),
                ("deletes", str_arr_s()),
                ("unchanged_entries", int_s()),
                ("unchanged_bytes", int_s()),
                ("transfer_bytes", int_s()),
            ],
            &[
                "base_tree",
                "target_tree",
                "target_commit_id",
                "compression",
                "archive_b64",
                "deletes",
            ],
        ),
    );
    s.insert(
        "McpJsonRpcRequest".into(),
        obj_schema(
            vec![
                ("jsonrpc", str_s()),
                ("id", json!({})),
                ("method", str_s()),
                ("params", json!({"type": "object"})),
            ],
            &["jsonrpc", "method"],
        ),
    );
    s.insert(
        "McpJsonRpcResponse".into(),
        obj_schema(
            vec![
                ("jsonrpc", str_s()),
                ("id", json!({})),
                ("result", json!({})),
                ("error", json!({"type": "object"})),
            ],
            &["jsonrpc"],
        ),
    );
    s.insert(
        "WarmCheckpointSummary".into(),
        obj_schema(
            vec![("checkpoint_id", str_s()), ("warm_spec_hash", str_s())],
            &["checkpoint_id", "warm_spec_hash"],
        ),
    );
    s.insert(
        "NodeStatusResponse".into(),
        obj_schema(
            vec![
                ("node_id", str_s()),
                ("daemon_version", str_s()),
                ("arch", str_s()),
                ("labels", str_map_s()),
                ("kvm_available", bool_s()),
                ("assets_valid", bool_s()),
                ("rootfs_fs_mode", str_s()),
                ("ficlone_supported", bool_s()),
                ("mem_total_mib", int_s()),
                ("mem_available_mib", int_s()),
                ("mem_reserve_mib", int_s()),
                ("active_sandboxes", int_s()),
                ("max_sandboxes", int_s()),
                ("spare_pool_warm", int_s()),
                ("artifact_store_configured", bool_s()),
                (
                    "warm_checkpoints",
                    json!({ "type": "array", "items": ref_s("WarmCheckpointSummary") }),
                ),
                ("cache_keys", str_arr_s()),
            ],
            &[
                "node_id",
                "daemon_version",
                "arch",
                "labels",
                "kvm_available",
                "assets_valid",
                "rootfs_fs_mode",
                "ficlone_supported",
                "mem_total_mib",
                "mem_available_mib",
                "mem_reserve_mib",
                "active_sandboxes",
                "max_sandboxes",
                "spare_pool_warm",
                "artifact_store_configured",
                "warm_checkpoints",
                "cache_keys",
            ],
        ),
    );
    s.insert(
        "MintLeaseTokenRequest".into(),
        obj_schema(
            vec![
                ("lease_id", str_s()),
                ("sandbox_id", str_s()),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("allow_exec", bool_s()),
                ("allow_rollback", bool_s()),
                ("allow_cas_sync", bool_s()),
                ("allow_mcp", bool_s()),
                ("ttl_secs", int_s()),
            ],
            &["lease_id", "sandbox_id"],
        ),
    );
    s.insert(
        "MintLeaseTokenResponse".into(),
        obj_schema(
            vec![
                ("token_id", str_s()),
                ("lease_id", str_s()),
                ("token", str_s()),
                ("sandbox_id", str_s()),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("allow_exec", bool_s()),
                ("allow_rollback", bool_s()),
                ("allow_cas_sync", bool_s()),
                ("allow_mcp", bool_s()),
                ("created_at_unix_ms", int_s()),
                ("expires_at_unix_ms", int_s()),
            ],
            &[
                "token_id",
                "lease_id",
                "token",
                "sandbox_id",
                "allow_exec",
                "allow_rollback",
                "allow_cas_sync",
                "allow_mcp",
                "created_at_unix_ms",
                "expires_at_unix_ms",
            ],
        ),
    );
    s.insert(
        "LeaseTokenInfo".into(),
        obj_schema(
            vec![
                ("token_id", str_s()),
                ("lease_id", str_s()),
                ("sandbox_id", str_s()),
                ("workspace_branch", json!({"type": ["string", "null"]})),
                ("allow_exec", bool_s()),
                ("allow_rollback", bool_s()),
                ("allow_cas_sync", bool_s()),
                ("allow_mcp", bool_s()),
                ("created_at_unix_ms", int_s()),
                ("expires_at_unix_ms", int_s()),
            ],
            &[
                "token_id",
                "lease_id",
                "sandbox_id",
                "allow_exec",
                "allow_rollback",
                "allow_cas_sync",
                "allow_mcp",
                "created_at_unix_ms",
                "expires_at_unix_ms",
            ],
        ),
    );
    s.insert(
        "ListLeaseTokensResponse".into(),
        obj_schema(
            vec![(
                "tokens",
                json!({ "type": "array", "items": ref_s("LeaseTokenInfo") }),
            )],
            &["tokens"],
        ),
    );
}

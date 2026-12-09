use serde_json::{Value, json};

use super::{HARD_MAX_AGENT_EXEC_OUTPUT_BYTES, HARD_MAX_AGENT_READ_FILE_BYTES};

#[must_use]
fn mcp_tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false,
    });
    if !required.is_empty()
        && let Some(obj) = schema.as_object_mut()
    {
        obj.insert("required".to_string(), json!(required));
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
    })
}

/// Return all MCP tool definitions exposed by `pumice mcp`.
pub fn tool_definitions() -> Value {
    let s = || json!({ "type": "string" });
    let b = || json!({ "type": "boolean" });
    let smap = || json!({ "type": "object", "additionalProperties": { "type": "string" } });
    let int_min = |min: u64| json!({ "type": "integer", "minimum": min });
    Value::Array(vec![
        mcp_tool(
            "sandbox_capabilities",
            "Query daemon capabilities, host KVM status, and offline asset readiness.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "sandbox_create",
            "Boot a fresh isolated microVM sandbox from the offline base image.",
            json!({
                "name": s(),
                "vcpus": int_min(1),
                "mem_mib": int_min(64),
                "cold": b(),
                "assets_dir": s(),
                "env": smap(),
                "labels": smap(),
                "boot_timeout_ms": int_min(1),
                "network": network_schema(),
                "workspace": workspace_schema(),
                "disk": disk_schema(),
            }),
            &[],
        ),
        mcp_tool(
            "sandbox_list",
            "List active and recently failed sandboxes.",
            json!({ "parent_checkpoint_id": s(), "labels": smap() }),
            &[],
        ),
        mcp_tool(
            "sandbox_get",
            "Inspect detailed metadata and state for a single sandbox.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_run",
            "Execute a non-interactive command inside a sandbox with bounded stdout/stderr capture and timeout/cancel propagation.",
            json!({
                "sandbox_id": s(),
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "cwd": s(),
                "env": smap(),
                "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000 },
                "max_output_bytes": int_min(0),
            }),
            &["sandbox_id", "argv"],
        ),
        mcp_tool(
            "sandbox_copy_to",
            "Copy a local host file or directory (as tar.gz) into a sandbox.",
            json!({ "sandbox_id": s(), "host_path": s(), "guest_path": s() }),
            &["sandbox_id", "host_path", "guest_path"],
        ),
        mcp_tool(
            "sandbox_copy_from",
            "Copy a single file or directory archive from a sandbox back to the host safely.",
            json!({
                "sandbox_id": s(),
                "guest_path": s(),
                "host_path": s(),
                "max_bytes": int_min(1),
                "max_files": int_min(1),
            }),
            &["sandbox_id", "guest_path", "host_path"],
        ),
        mcp_tool(
            "sandbox_remove",
            "Stop and remove a sandbox, releasing its VMM process and RAM.",
            json!({ "sandbox_id": s(), "force": b() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "checkpoint_create",
            "Capture a named warm baseline checkpoint (C0) from a READY sandbox.",
            json!({ "sandbox_id": s(), "name": s(), "labels": smap() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "checkpoint_list",
            "List stored checkpoints, optionally filtered by sandbox, labels, direct parent, or ancestor subtree.",
            json!({
                "sandbox_id": s(),
                "parent_checkpoint_id": s(),
                "ancestor_checkpoint_id": s(),
                "labels": smap(),
                "tree": b(),
            }),
            &[],
        ),
        mcp_tool(
            "checkpoint_remove",
            "Remove a stored checkpoint (or recursively remove an entire unreferenced subtree).",
            json!({ "checkpoint_id": s(), "force": b(), "recursive": b() }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "sandbox_fork",
            "Fork a new isolated sandbox from a warm baseline checkpoint (C0).",
            json!({
                "checkpoint_id": s(),
                "name": s(),
                "labels": smap(),
                "prewarm_hot_pages": b(),
                "network": network_schema(),
                "workspace": workspace_schema(),
                "disk": disk_schema(),
            }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "sandbox_rollback",
            "Roll back a forked sandbox in place to its parent warm baseline checkpoint.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_update_network",
            "Hot-update network egress allowlist, TLS/MITM policy, secret placeholders, or disable networking on a running sandbox.",
            json!({ "sandbox_id": s(), "network": network_schema() }),
            &["sandbox_id", "network"],
        ),
        mcp_tool(
            "sandbox_reload_secrets",
            "Hot-reload host-side secret values in place or replace secret placeholder bindings for a running networked sandbox.",
            json!({
                "sandbox_id": s(),
                "secrets": { "type": "array", "items": secret_placeholder_schema() },
            }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "workspace_snapshot",
            "Snapshot a host directory or Git worktree into a host-side CAS workspace branch.",
            json!({
                "host_path": s(),
                "branch": s(),
                "message": s(),
                "author": s(),
                "git_repo": b(),
            }),
            &["host_path", "branch"],
        ),
        mcp_tool(
            "workspace_branches",
            "List branches stored in the host-side CAS workspace store.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "workspace_fork",
            "Zero-copy fork an existing CAS workspace branch.",
            json!({ "source_branch": s(), "new_branch": s() }),
            &["source_branch", "new_branch"],
        ),
        mcp_tool(
            "workspace_remove",
            "Delete a CAS workspace branch reference.",
            json!({ "branch": s() }),
            &["branch"],
        ),
        mcp_tool(
            "workspace_diff",
            "Compute structured diff and bounded unified patch between two workspace refs.",
            json!({
                "base_ref": s(),
                "target_ref": s(),
                "include_patch": b(),
                "context_lines": int_min(0),
                "max_output_bytes": int_min(0),
            }),
            &["base_ref", "target_ref"],
        ),
        mcp_tool(
            "workspace_push",
            "Incrementally sync a CAS workspace branch into a READY sandbox.",
            json!({
                "sandbox_id": s(),
                "branch": s(),
                "guest_path": s(),
                "full_sync": b(),
            }),
            &["sandbox_id", "branch"],
        ),
        mcp_tool(
            "workspace_pull",
            "Pull a workspace directory from a READY sandbox and commit it to a CAS branch.",
            json!({
                "sandbox_id": s(),
                "branch": s(),
                "guest_path": s(),
                "message": s(),
                "author": s(),
            }),
            &["sandbox_id", "branch"],
        ),
        mcp_tool(
            "workspace_merge_back",
            "Drift-checked merge-back from a CAS workspace branch to a host directory or Git repo.",
            json!({
                "base_ref": s(),
                "target_ref": s(),
                "host_dir": s(),
                "dry_run": b(),
                "drift_policy": {
                    "type": "string",
                    "enum": ["fail_on_conflict", "fail_on_any_drift", "force_overwrite"],
                },
                "git_mode": {
                    "type": "string",
                    "enum": ["none", "working_tree", "new_branch"],
                },
                "git_branch": s(),
                "git_base_rev": s(),
                "git_allow_dirty": b(),
                "commit_message": s(),
                "author_name": s(),
                "author_email": s(),
                "max_output_bytes": int_min(0),
            }),
            &["target_ref", "host_dir"],
        ),
        mcp_tool(
            "pumice_disk_create",
            "Create a new sparse CoW persistent workspace disk (`pumice-disk`).",
            json!({ "id": s(), "size_bytes": int_min(1), "label": s() }),
            &["id", "size_bytes"],
        ),
        mcp_tool(
            "pumice_disk_get",
            "Inspect metadata and snapshots for a persistent CoW disk.",
            json!({ "disk_id": s() }),
            &["disk_id"],
        ),
        mcp_tool(
            "pumice_disk_list",
            "List all managed persistent CoW disks.",
            json!({}),
            &[],
        ),
        mcp_tool(
            "pumice_disk_delete",
            "Delete an unattached persistent CoW disk and all of its snapshots.",
            json!({ "disk_id": s() }),
            &["disk_id"],
        ),
        mcp_tool(
            "pumice_disk_snapshot",
            "Capture a CoW snapshot (FICLONE reflink or sparse-copy fallback) of a persistent disk.",
            json!({ "disk_id": s(), "snapshot_id": s() }),
            &["disk_id", "snapshot_id"],
        ),
        mcp_tool(
            "pumice_disk_clone",
            "Clone a persistent disk (optionally from a named snapshot) into a new persistent disk.",
            json!({ "source_disk_id": s(), "new_disk_id": s(), "source_snapshot_id": s() }),
            &["source_disk_id", "new_disk_id"],
        ),
        mcp_tool(
            "pumice_disk_rollback",
            "Roll back a persistent disk in place to one of its snapshots.",
            json!({ "disk_id": s(), "snapshot_id": s() }),
            &["disk_id", "snapshot_id"],
        ),
        mcp_tool(
            "pumice_image_list",
            "List locally imported offline images and their multi-image CAS deduplication stats.",
            json!({ "images_dir": s() }),
            &[],
        ),
        mcp_tool(
            "pumice_image_inspect",
            "Inspect metadata, digests, and CAS deduplication summary for an imported offline image.",
            json!({ "name": s(), "images_dir": s() }),
            &["name"],
        ),
        mcp_tool(
            "pumice_image_rm",
            "Remove a locally imported image directory and its CAS manifest while keeping shared blobs intact.",
            json!({ "name": s(), "images_dir": s() }),
            &["name"],
        ),
        mcp_tool(
            "pumice_image_gc",
            "Reclaim unreferenced 4 KiB chunk blobs from the host multi-image CAS store.",
            json!({ "images_dir": s() }),
            &[],
        ),
        mcp_tool(
            "pumice_pty_session_list",
            "List named persistent PTY sessions inside a sandbox.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "pumice_pty_session_close",
            "Close (terminate and remove) a named persistent PTY session inside a sandbox.",
            json!({ "sandbox_id": s(), "session_id": s(), "signal": int_min(0) }),
            &["sandbox_id", "session_id"],
        ),
    ])
}

/// Return the slim 7-tool policy-safe MCP tool definitions (`--profile agent`).
#[must_use]
pub fn agent_tool_definitions() -> Value {
    let s = || json!({ "type": "string" });
    let b = || json!({ "type": "boolean" });
    let smap = || json!({ "type": "object", "additionalProperties": { "type": "string" } });
    let int_min = |min: u64| json!({ "type": "integer", "minimum": min });
    Value::Array(vec![
        mcp_tool(
            "sandbox_exec",
            "Execute a command inside a microVM sandbox with bounded output capture.",
            json!({
                "sandbox_id": s(),
                "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                "cwd": s(),
                "env": smap(),
                "timeout_ms": int_min(1),
                "max_output_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": HARD_MAX_AGENT_EXEC_OUTPUT_BYTES,
                },
            }),
            &["sandbox_id", "argv"],
        ),
        mcp_tool(
            "sandbox_read_file",
            "Read a file inside a sandbox without referencing host filesystem paths.",
            json!({
                "sandbox_id": s(),
                "path": s(),
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": HARD_MAX_AGENT_READ_FILE_BYTES,
                },
            }),
            &["sandbox_id", "path"],
        ),
        mcp_tool(
            "sandbox_write_file",
            "Write UTF-8 text content to a file inside a sandbox without referencing host filesystem paths.",
            json!({
                "sandbox_id": s(),
                "path": s(),
                "content": s(),
            }),
            &["sandbox_id", "path", "content"],
        ),
        mcp_tool(
            "sandbox_checkpoint",
            "Capture a snapshot checkpoint of a READY sandbox.",
            json!({ "sandbox_id": s(), "name": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_rollback",
            "Roll a forked sandbox back in-place to its parent checkpoint.",
            json!({ "sandbox_id": s() }),
            &["sandbox_id"],
        ),
        mcp_tool(
            "sandbox_fork",
            "Fork a new sandbox from an existing checkpoint.",
            json!({ "checkpoint_id": s(), "name": s() }),
            &["checkpoint_id"],
        ),
        mcp_tool(
            "workspace_diff",
            "Compute a read-only diff (and optional unified patch) between two CAS workspace branches.",
            json!({
                "base_branch": s(),
                "target_branch": s(),
                "include_patch": b(),
            }),
            &["base_branch", "target_branch"],
        ),
    ])
}

fn secret_placeholder_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": { "type": "string" },
            "allowed_hosts": { "type": "array", "items": { "type": "string" } },
            "host_env_var": { "type": "string" },
            "host_file_path": { "type": "string" },
            "placeholder": { "type": "string" },
            "inject_query": { "type": "boolean" },
            "inject_body": { "type": "boolean" }
        },
        "required": ["name", "allowed_hosts"],
        "additionalProperties": false
    })
}

fn network_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "allowed_hosts": { "type": "array", "items": { "type": "string" } },
            "deny_connect": { "type": "boolean" },
            "upstream_tls_mode": {
                "type": "string",
                "enum": ["none", "all", "matched"]
            },
            "upstream_tls_hosts": { "type": "array", "items": { "type": "string" } },
            "enable_mitm": { "type": "boolean" },
            "mitm_hosts": { "type": "array", "items": { "type": "string" } },
            "mitm_ca_guest_path": { "type": "string" },
            "secrets": {
                "type": "array",
                "items": secret_placeholder_schema()
            }
        },
        "additionalProperties": false
    })
}

fn workspace_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "branch": { "type": "string" },
            "host_repo_path": { "type": "string" },
            "mount_path": { "type": "string" },
            "read_only_anchor": { "type": "boolean" },
            "git_repo": { "type": "boolean" }
        },
        "additionalProperties": false
    })
}

fn disk_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "disk_id": { "type": "string" },
            "mount_path": { "type": "string" },
            "read_only": { "type": "boolean" }
        },
        "required": ["disk_id"],
        "additionalProperties": false
    })
}

//! MCP tool schemas, dispatch, and bounded stream output truncation.

mod agent;
mod capture;
mod parse;
mod resources;
mod schemas;
#[cfg(test)]
mod tests;

pub use agent::dispatch_agent_tool_call;
pub use capture::BoundedCapture;
pub use schemas::{agent_tool_definitions, tool_definitions};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use pumice_proto::v1::{
    CheckpointInfo, CommandExit, CommandExitStatus, CreateCheckpointRequest, CreateSandboxRequest,
    ForkSandboxRequest, GetCapabilitiesRequest, GetSandboxRequest, ListCheckpointsRequest,
    ListSandboxesRequest, RemoveCheckpointRequest, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, run_command_event,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio_stream::StreamExt;

use crate::archive::{
    DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits, copy_from_sandbox,
    copy_to_sandbox,
};
use crate::client::connect_uds;
use crate::output::{
    CapabilitiesView, CheckpointView, CopyView, CreateCheckpointView, CreateSandboxView,
    ForkSandboxView, RollbackSandboxView, SandboxNetworkView, SandboxView, exit_status_name,
};

use parse::{
    opt_string, opt_string_map, opt_string_strict, opt_u32, opt_u64, parse_disk_config,
    parse_network_config, parse_reload_secrets_request, parse_update_sandbox_network_request,
    parse_workspace_config, req_string, req_string_vec,
};
use resources::{
    dispatch_disk_tool, dispatch_image_tool, dispatch_pty_tool, dispatch_workspace_tool,
};

/// Default per-stream capture limit in bytes (64 KiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Default command timeout in milliseconds (60 seconds).
pub const DEFAULT_MCP_TIMEOUT_MS: u64 = 60_000;

/// Maximum permitted command timeout in milliseconds (600 seconds).
pub const MAX_MCP_TIMEOUT_MS: u64 = 600_000;

pub(super) const HARD_MAX_AGENT_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

pub(super) const HARD_MAX_AGENT_READ_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Canonical 7-tool policy-safe surface exposed by `--profile agent` and remote `POST /mcp`.
pub const AGENT_TOOL_NAMES: &[&str] = &[
    "sandbox_exec",
    "sandbox_read_file",
    "sandbox_write_file",
    "sandbox_checkpoint",
    "sandbox_rollback",
    "sandbox_fork",
    "workspace_diff",
];

/// Return `true` if `name` is one of the 7 policy-safe agent-profile tools.
#[must_use]
pub fn is_agent_tool(name: &str) -> bool {
    AGENT_TOOL_NAMES.contains(&name)
}

/// Dispatch a single MCP `tools/call` invocation to `pumiced` (or local image store).
pub async fn dispatch_tool_call(
    socket_path: &Path,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    if matches!(
        name,
        "pumice_image_list" | "pumice_image_inspect" | "pumice_image_rm" | "pumice_image_gc"
    ) {
        return dispatch_image_tool(name, args).await;
    }

    if name == "sandbox_update_network" {
        let req = parse_update_sandbox_network_request(&args)?;
        let mut client = connect_uds(socket_path).await?;
        let resp = client
            .update_sandbox_network(req)
            .await
            .context("UpdateSandboxNetwork RPC failed")?
            .into_inner();
        return Ok(json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
        }));
    }

    if name == "sandbox_reload_secrets" {
        let req = parse_reload_secrets_request(&args)?;
        let mut client = connect_uds(socket_path).await?;
        let resp = client
            .reload_secrets(req)
            .await
            .context("ReloadSecrets RPC failed")?
            .into_inner();
        return Ok(json!({
            "sandbox": resp.sandbox.as_ref().map(SandboxView::from),
            "network": resp.network.as_ref().map(SandboxNetworkView::from),
            "reloaded_secret_names": resp.reloaded_secret_names,
        }));
    }

    let mut client = connect_uds(socket_path).await?;

    match name {
        "sandbox_capabilities" => {
            let resp = client
                .get_capabilities(GetCapabilitiesRequest {})
                .await
                .context("GetCapabilities RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CapabilitiesView::from(&resp))?)
        }
        "sandbox_create" => {
            let env = opt_string_map(&args, "env")?;
            let network = parse_network_config(&args, Some(&env))?;
            let workspace = parse_workspace_config(&args)?;
            let disk = parse_disk_config(&args)?;
            let resp = client
                .create_sandbox(CreateSandboxRequest {
                    name: opt_string(&args, "name").unwrap_or_default(),
                    vcpu_count: opt_u32(&args, "vcpus")?.unwrap_or(0),
                    mem_size_mib: opt_u32(&args, "mem_mib")?.unwrap_or(0),
                    env,
                    labels: opt_string_map(&args, "labels")?,
                    assets_dir: opt_string(&args, "assets_dir").unwrap_or_default(),
                    boot_timeout_ms: opt_u64(&args, "boot_timeout_ms")?.unwrap_or(0),
                    network,
                    workspace,
                    disk,
                })
                .await
                .context("CreateSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateSandboxView::from(&resp))?)
        }
        "sandbox_list" => {
            let resp = client
                .list_sandboxes(ListSandboxesRequest {
                    states: Vec::new(),
                    label_selector: opt_string_map(&args, "labels")?,
                    parent_checkpoint_id: opt_string(&args, "parent_checkpoint_id")
                        .unwrap_or_default(),
                })
                .await
                .context("ListSandboxes RPC failed")?
                .into_inner();
            let views: Vec<SandboxView> = resp.sandboxes.iter().map(SandboxView::from).collect();
            Ok(json!({ "sandboxes": views }))
        }
        "sandbox_get" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .get_sandbox(GetSandboxRequest { sandbox_id })
                .await
                .context("GetSandbox RPC failed")?
                .into_inner();
            let sb = resp
                .sandbox
                .context("daemon returned empty GetSandboxResponse")?;
            Ok(serde_json::to_value(SandboxView::from(&sb))?)
        }
        "sandbox_run" => {
            run_tool_sandbox_run(&mut client, args, default_max_output_bytes, cancel_rx).await
        }
        "sandbox_copy_to" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let host_path = PathBuf::from(req_string(&args, "host_path")?);
            let guest_path = req_string(&args, "guest_path")?;
            let resp = copy_to_sandbox(&mut client, &sandbox_id, &host_path, &guest_path).await?;
            Ok(serde_json::to_value(CopyView::from_upload(
                &sandbox_id,
                &guest_path,
                &host_path.display().to_string(),
                &resp,
            ))?)
        }
        "sandbox_copy_from" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let guest_path = req_string(&args, "guest_path")?;
            let host_path = PathBuf::from(req_string(&args, "host_path")?);
            let limits = ExtractLimits {
                max_bytes: opt_u64(&args, "max_bytes")?.unwrap_or(DEFAULT_MAX_COPY_BYTES),
                max_files: opt_u32(&args, "max_files")?.unwrap_or(DEFAULT_MAX_COPY_FILES),
            };
            let res = copy_from_sandbox(&mut client, &sandbox_id, &guest_path, &host_path, limits)
                .await?;
            Ok(serde_json::to_value(CopyView::from_download(
                &sandbox_id,
                &guest_path,
                &res,
            ))?)
        }
        "sandbox_remove" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let resp = client
                .remove_sandbox(RemoveSandboxRequest { sandbox_id, force })
                .await
                .context("RemoveSandbox RPC failed")?
                .into_inner();
            Ok(json!({ "sandbox_id": resp.sandbox_id, "removed": true }))
        }
        "checkpoint_create" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .create_checkpoint(CreateCheckpointRequest {
                    sandbox_id,
                    name: opt_string(&args, "name").unwrap_or_default(),
                    labels: opt_string_map(&args, "labels")?,
                })
                .await
                .context("CreateCheckpoint RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateCheckpointView::from(&resp))?)
        }
        "checkpoint_list" => {
            let filter_sb = opt_string(&args, "sandbox_id");
            let include_tree = args.get("tree").and_then(Value::as_bool).unwrap_or(false);
            let mut resp = client
                .list_checkpoints(ListCheckpointsRequest {
                    label_selector: opt_string_map(&args, "labels")?,
                    parent_checkpoint_id: opt_string(&args, "parent_checkpoint_id")
                        .unwrap_or_default(),
                    ancestor_checkpoint_id: opt_string(&args, "ancestor_checkpoint_id")
                        .unwrap_or_default(),
                })
                .await
                .context("ListCheckpoints RPC failed")?
                .into_inner();
            if let Some(ref sb) = filter_sb {
                resp.checkpoints.retain(|cp| cp.source_sandbox_id == *sb);
            }
            let views: Vec<CheckpointView> =
                resp.checkpoints.iter().map(CheckpointView::from).collect();
            if include_tree {
                let tree = build_checkpoint_tree_json(&resp.checkpoints);
                Ok(json!({ "checkpoints": views, "tree": tree }))
            } else {
                Ok(json!({ "checkpoints": views }))
            }
        }
        "checkpoint_remove" => {
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let recursive = args
                .get("recursive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resp = client
                .remove_checkpoint(RemoveCheckpointRequest {
                    checkpoint_id,
                    force,
                    recursive,
                })
                .await
                .context("RemoveCheckpoint RPC failed")?
                .into_inner();
            let removed_ids = if resp.removed_checkpoint_ids.is_empty() {
                vec![resp.checkpoint_id.clone()]
            } else {
                resp.removed_checkpoint_ids
            };
            Ok(json!({
                "checkpoint_id": resp.checkpoint_id,
                "removed": true,
                "removed_checkpoint_ids": removed_ids,
            }))
        }
        "sandbox_fork" => {
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let prewarm = args
                .get("prewarm_hot_pages")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let network = parse_network_config(&args, None)?;
            let workspace = parse_workspace_config(&args)?;
            let disk = parse_disk_config(&args)?;
            let resp = client
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id,
                    name: opt_string(&args, "name").unwrap_or_default(),
                    labels: opt_string_map(&args, "labels")?,
                    prewarm_hot_pages: prewarm,
                    network,
                    workspace,
                    disk,
                })
                .await
                .context("ForkSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(ForkSandboxView::from(&resp))?)
        }
        "sandbox_rollback" => {
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .rollback_sandbox(RollbackSandboxRequest { sandbox_id })
                .await
                .context("RollbackSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackSandboxView::from(&resp))?)
        }
        "workspace_snapshot"
        | "workspace_branches"
        | "workspace_fork"
        | "workspace_remove"
        | "workspace_diff"
        | "workspace_push"
        | "workspace_pull"
        | "workspace_merge_back" => {
            dispatch_workspace_tool(&mut client, name, args, default_max_output_bytes).await
        }
        "pumice_disk_create"
        | "pumice_disk_get"
        | "pumice_disk_list"
        | "pumice_disk_delete"
        | "pumice_disk_snapshot"
        | "pumice_disk_clone"
        | "pumice_disk_rollback" => dispatch_disk_tool(&mut client, name, args).await,
        "pumice_pty_session_list" | "pumice_pty_session_close" => {
            dispatch_pty_tool(&mut client, name, args).await
        }
        other => bail!("unknown MCP tool: {other}"),
    }
}

pub(super) async fn run_tool_sandbox_run(
    client: &mut crate::client::RpcClient,
    args: Value,
    default_max_output_bytes: usize,
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    let sandbox_id = req_string(&args, "sandbox_id")?;
    let argv = req_string_vec(&args, "argv")?;
    if argv.is_empty() {
        bail!("`argv` must contain at least one element");
    }

    let timeout_ms = match opt_u64(&args, "timeout_ms")? {
        Some(0) => bail!("`timeout_ms` must be >= 1"),
        Some(v) => v.min(MAX_MCP_TIMEOUT_MS),
        None => DEFAULT_MCP_TIMEOUT_MS,
    };
    let max_output_bytes = match opt_u64(&args, "max_output_bytes")? {
        Some(v) => usize::try_from(v).unwrap_or(usize::MAX),
        None => default_max_output_bytes,
    };

    let req = RunCommandRequest {
        sandbox_id,
        argv,
        env: opt_string_map(&args, "env")?,
        cwd: opt_string_strict(&args, "cwd")?.unwrap_or_default(),
        timeout_ms,
        pty: None,
    };

    let mut stream = client
        .run_command(req)
        .await
        .context("RunCommand RPC failed")?
        .into_inner();

    let mut stdout_cap = BoundedCapture::new(max_output_bytes);
    let mut stderr_cap = BoundedCapture::new(max_output_bytes);
    let mut final_exit: Option<CommandExit> = None;

    let deadline = tokio::time::sleep(Duration::from_millis(timeout_ms));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                drop(stream);
                final_exit = Some(CommandExit {
                    exit_code: 130,
                    signal: libc::SIGINT,
                    status: CommandExitStatus::Cancelled as i32,
                    duration_ms: 0,
                    error_message: "cancelled by MCP client".to_string(),
                });
                break;
            }
            () = &mut deadline => {
                drop(stream);
                final_exit = Some(CommandExit {
                    exit_code: 124,
                    signal: libc::SIGKILL,
                    status: CommandExitStatus::TimedOut as i32,
                    duration_ms: timeout_ms,
                    error_message: format!("command timed out after {timeout_ms} ms"),
                });
                break;
            }
            item = stream.next() => {
                match item {
                    Some(Ok(ev)) => match ev.event {
                        Some(run_command_event::Event::Stdout(b)) => stdout_cap.push(&b),
                        Some(run_command_event::Event::Stderr(b)) => stderr_cap.push(&b),
                        Some(run_command_event::Event::Exit(e)) => {
                            final_exit = Some(e);
                            break;
                        }
                        None => {}
                    },
                    Some(Err(status)) => {
                        return Err(anyhow!("RunCommand stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    let exit = final_exit.context("RunCommand stream closed without CommandExit event")?;
    let stdout_truncated = stdout_cap.is_truncated();
    let stderr_truncated = stderr_cap.is_truncated();
    let stdout_total_bytes = stdout_cap.total_bytes();
    let stderr_total_bytes = stderr_cap.total_bytes();

    Ok(json!({
        "exit_code": exit.exit_code,
        "signal": exit.signal,
        "status": exit_status_name(exit.status),
        "duration_ms": exit.duration_ms,
        "error_message": exit.error_message,
        "stdout": stdout_cap.into_string_lossy(),
        "stdout_total_bytes": stdout_total_bytes,
        "stdout_truncated": stdout_truncated,
        "stderr": stderr_cap.into_string_lossy(),
        "stderr_total_bytes": stderr_total_bytes,
        "stderr_truncated": stderr_truncated,
        "truncated": stdout_truncated || stderr_truncated
    }))
}

#[derive(Debug, Serialize)]
pub(super) struct CheckpointTreeNodeView {
    checkpoint: CheckpointView,
    children: Vec<CheckpointTreeNodeView>,
}

pub(super) fn build_checkpoint_tree_json(
    checkpoints: &[CheckpointInfo],
) -> Vec<CheckpointTreeNodeView> {
    let ids: HashSet<&str> = checkpoints.iter().map(|cp| cp.id.as_str()).collect();
    let mut children: HashMap<&str, Vec<&CheckpointInfo>> = HashMap::new();
    let mut roots: Vec<&CheckpointInfo> = Vec::new();

    for cp in checkpoints {
        if !cp.parent_checkpoint_id.is_empty()
            && cp.parent_checkpoint_id != cp.id
            && ids.contains(cp.parent_checkpoint_id.as_str())
        {
            children
                .entry(cp.parent_checkpoint_id.as_str())
                .or_default()
                .push(cp);
        } else {
            roots.push(cp);
        }
    }

    let sort_nodes = |list: &mut Vec<&CheckpointInfo>| {
        list.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
    };
    sort_nodes(&mut roots);
    for kids in children.values_mut() {
        sort_nodes(kids);
    }

    fn build_node<'a>(
        cp: &'a CheckpointInfo,
        children: &HashMap<&'a str, Vec<&'a CheckpointInfo>>,
        visited: &mut HashSet<&'a str>,
    ) -> CheckpointTreeNodeView {
        let mut kids = Vec::new();
        if let Some(list) = children.get(cp.id.as_str()) {
            for kid in list {
                if visited.insert(kid.id.as_str()) {
                    kids.push(build_node(kid, children, visited));
                }
            }
        }
        CheckpointTreeNodeView {
            checkpoint: CheckpointView::from(cp),
            children: kids,
        }
    }

    let mut visited = HashSet::new();
    let mut forest = Vec::new();
    for root in roots {
        if visited.insert(root.id.as_str()) {
            forest.push(build_node(root, &children, &mut visited));
        }
    }

    let mut remaining: Vec<&CheckpointInfo> = checkpoints
        .iter()
        .filter(|cp| !visited.contains(cp.id.as_str()))
        .collect();
    sort_nodes(&mut remaining);
    for node in remaining {
        if visited.insert(node.id.as_str()) {
            forest.push(build_node(node, &children, &mut visited));
        }
    }
    forest
}

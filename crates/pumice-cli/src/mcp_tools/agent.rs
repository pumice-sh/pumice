use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use pumice_proto::v1::{
    CopyFormat, CopyFromSandboxRequest, CopyToSandboxHeader, CopyToSandboxRequest,
    CreateCheckpointRequest, DiffWorkspaceRequest, ForkSandboxRequest, RollbackSandboxRequest,
    copy_from_sandbox_response, copy_to_sandbox_request,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use crate::archive::{COPY_CHUNK_BYTES, DEFAULT_MAX_COPY_BYTES};
use crate::client::connect_uds;
use crate::output::{
    CreateCheckpointView, ForkSandboxView, RollbackSandboxView, WorkspaceDiffStatsView,
};

use super::capture::{bound_diff_entries, bound_text};
use super::parse::{opt_bool, opt_string_strict, opt_u64, req_string, validate_object_args};
use super::{
    HARD_MAX_AGENT_EXEC_OUTPUT_BYTES, HARD_MAX_AGENT_READ_FILE_BYTES, is_agent_tool,
    run_tool_sandbox_run,
};

const DEFAULT_AGENT_READ_FILE_BYTES: u64 = 1024 * 1024;

/// Dispatch a single agent-profile MCP `tools/call` invocation (strictly 7 policy-safe tools).
///
/// # Errors
/// Returns an error if `name` is outside the 7-tool agent allowlist, arguments are invalid, or
/// the daemon RPC fails.
pub async fn dispatch_agent_tool_call(
    socket_path: &Path,
    name: &str,
    args: Value,
    default_max_output_bytes: usize,
    cancel_rx: oneshot::Receiver<()>,
) -> Result<Value> {
    if !is_agent_tool(name) {
        bail!("unknown or disallowed tool for agent profile: {name}");
    }

    let mut client = connect_uds(socket_path).await?;

    match name {
        "sandbox_exec" => {
            validate_object_args(
                &args,
                &[
                    "sandbox_id",
                    "argv",
                    "cwd",
                    "env",
                    "timeout_ms",
                    "max_output_bytes",
                ],
            )?;
            let mut capped_args = args;
            if let Some(raw_max) = opt_u64(&capped_args, "max_output_bytes")? {
                if raw_max == 0 {
                    bail!("`max_output_bytes` must be >= 1");
                }
                let clamped = usize::try_from(raw_max)
                    .unwrap_or(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES)
                    .min(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES);
                if let Some(obj) = capped_args.as_object_mut() {
                    obj.insert("max_output_bytes".to_owned(), json!(clamped));
                }
            }
            let effective_default = default_max_output_bytes.min(HARD_MAX_AGENT_EXEC_OUTPUT_BYTES);
            run_tool_sandbox_run(&mut client, capped_args, effective_default, cancel_rx).await
        }
        "sandbox_read_file" => run_agent_sandbox_read_file(&mut client, &args).await,
        "sandbox_write_file" => run_agent_sandbox_write_file(&mut client, &args).await,
        "sandbox_checkpoint" => {
            validate_object_args(&args, &["sandbox_id", "name"])?;
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let name = opt_string_strict(&args, "name")?.unwrap_or_default();
            let resp = client
                .create_checkpoint(CreateCheckpointRequest {
                    sandbox_id,
                    name,
                    labels: HashMap::new(),
                })
                .await
                .context("CreateCheckpoint RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(CreateCheckpointView::from(&resp))?)
        }
        "sandbox_rollback" => {
            validate_object_args(&args, &["sandbox_id"])?;
            let sandbox_id = req_string(&args, "sandbox_id")?;
            let resp = client
                .rollback_sandbox(RollbackSandboxRequest { sandbox_id })
                .await
                .context("RollbackSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(RollbackSandboxView::from(&resp))?)
        }
        "sandbox_fork" => {
            validate_object_args(&args, &["checkpoint_id", "name"])?;
            let checkpoint_id = req_string(&args, "checkpoint_id")?;
            let name = opt_string_strict(&args, "name")?.unwrap_or_default();
            let resp = client
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id,
                    name,
                    ..Default::default()
                })
                .await
                .context("ForkSandbox RPC failed")?
                .into_inner();
            Ok(serde_json::to_value(ForkSandboxView::from(&resp))?)
        }
        "workspace_diff" => {
            validate_object_args(&args, &["base_branch", "target_branch", "include_patch"])?;
            let base_ref = req_string(&args, "base_branch")?;
            let target_ref = req_string(&args, "target_branch")?;
            let include_patch = opt_bool(&args, "include_patch", false)?;
            let resp = client
                .diff_workspace(DiffWorkspaceRequest {
                    base_ref,
                    target_ref,
                    include_patch,
                    context_lines: 0,
                })
                .await
                .context("DiffWorkspace RPC failed")?
                .into_inner();
            let entries_total = resp.entries.len();
            let (entries, entries_truncated) =
                bound_diff_entries(&resp.entries, default_max_output_bytes);
            let (unified_patch, patch_total_bytes, patch_truncated) =
                bound_text(&resp.unified_patch, default_max_output_bytes);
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
        other => bail!("unknown or disallowed tool for agent profile: {other}"),
    }
}

async fn run_agent_sandbox_read_file(
    client: &mut crate::client::RpcClient,
    args: &Value,
) -> Result<Value> {
    validate_object_args(args, &["sandbox_id", "path", "max_bytes"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    let path = req_string(args, "path")?;
    validate_agent_guest_path(&path)?;
    let max_bytes = match opt_u64(args, "max_bytes")? {
        Some(0) => bail!("`max_bytes` must be >= 1"),
        Some(n) => n.min(HARD_MAX_AGENT_READ_FILE_BYTES),
        None => DEFAULT_AGENT_READ_FILE_BYTES,
    };

    let mut stream = client
        .copy_from_sandbox(CopyFromSandboxRequest {
            sandbox_id,
            guest_path: path.clone(),
            format: CopyFormat::SingleFile as i32,
            max_bytes,
            max_files: 1,
        })
        .await
        .context("CopyFromSandbox RPC failed")?
        .into_inner();

    let mut header = None;
    let mut data = Vec::new();
    let mut received_bytes: u64 = 0;

    while let Some(msg) = stream
        .next()
        .await
        .transpose()
        .context("CopyFromSandbox stream error")?
    {
        match msg.payload {
            Some(copy_from_sandbox_response::Payload::Header(h)) => {
                if header.is_some() {
                    bail!("protocol error: duplicate CopyFromSandbox header");
                }
                header = Some(h);
            }
            Some(copy_from_sandbox_response::Payload::Chunk(chunk)) => {
                if header.is_none() {
                    bail!("protocol error: received CopyFromSandbox chunk before header");
                }
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                received_bytes = received_bytes.saturating_add(chunk_len);
                if received_bytes > max_bytes {
                    bail!("file exceeded max_bytes limit ({max_bytes})");
                }
                data.extend_from_slice(&chunk);
            }
            Some(copy_from_sandbox_response::Payload::Trailer(_)) | None => {}
        }
    }

    let hdr = header.context("protocol error: CopyFromSandbox stream ended without header")?;
    let format = CopyFormat::try_from(hdr.format).unwrap_or(CopyFormat::Unspecified);
    if format != CopyFormat::SingleFile {
        bail!("guest path `{path}` is not a regular file");
    }

    let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let (encoding, content) = match String::from_utf8(data) {
        Ok(text) => ("utf-8", text),
        Err(err) => (
            "base64",
            base64::engine::general_purpose::STANDARD.encode(err.as_bytes()),
        ),
    };

    Ok(json!({
        "path": path,
        "size_bytes": size_bytes,
        "mode": hdr.mode,
        "encoding": encoding,
        "content": content,
    }))
}

async fn run_agent_sandbox_write_file(
    client: &mut crate::client::RpcClient,
    args: &Value,
) -> Result<Value> {
    validate_object_args(args, &["sandbox_id", "path", "content"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    let path = req_string(args, "path")?;
    validate_agent_guest_path(&path)?;
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required string argument `content`"))?;

    let raw = content.as_bytes().to_vec();
    let total_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if total_bytes > DEFAULT_MAX_COPY_BYTES {
        bail!("`content` size {total_bytes} exceeds {DEFAULT_MAX_COPY_BYTES} byte limit");
    }
    let sha256 = hex_lower(&Sha256::digest(&raw));

    let header = CopyToSandboxHeader {
        sandbox_id,
        guest_path: path.clone(),
        format: CopyFormat::SingleFile as i32,
        mode: 0o644,
        total_bytes,
    };

    let (tx, rx) = mpsc::channel::<CopyToSandboxRequest>(16);
    let send_task = tokio::spawn(async move {
        if tx
            .send(CopyToSandboxRequest {
                payload: Some(copy_to_sandbox_request::Payload::Header(header)),
            })
            .await
            .is_err()
        {
            return;
        }
        for chunk in raw.chunks(COPY_CHUNK_BYTES.max(1)) {
            if tx
                .send(CopyToSandboxRequest {
                    payload: Some(copy_to_sandbox_request::Payload::Chunk(chunk.to_vec())),
                })
                .await
                .is_err()
            {
                return;
            }
        }
    });

    let resp = client
        .copy_to_sandbox(ReceiverStream::new(rx))
        .await
        .context("CopyToSandbox RPC failed")?
        .into_inner();
    let _ = send_task.await;

    Ok(json!({
        "path": path,
        "bytes_written": total_bytes.max(resp.bytes_transferred),
        "sha256": sha256,
    }))
}

fn validate_agent_guest_path(path: &str) -> Result<()> {
    if path.is_empty() || path.contains('\0') {
        bail!("guest `path` must be non-empty and must not contain NUL bytes");
    }
    if !path.starts_with('/') {
        bail!("guest `path` `{path}` must be an absolute path starting with '/'");
    }
    if path.split('/').any(|seg| seg == "..") {
        bail!("guest `path` `{path}` must not contain '..' traversal segments");
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

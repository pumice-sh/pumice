//! Canonical slim Streamable HTTP MCP JSON-RPC 2.0 endpoint (`POST /mcp`).
//!
//! Exposes strictly the 7 policy-safe, zero-`host_path` agent tools and enforces
//! [`super::auth::AgentTokenScope`] confinement (`-32003` on sandbox or workspace branch scope
//! mismatch).

use std::collections::HashMap;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    CommandExit, CommandExitStatus, CopyFormat as ProtoCopyFormat, CreateCheckpointRequest,
    DiffWorkspaceRequest, ForkSandboxRequest, RollbackSandboxRequest, RunCommandRequest,
    run_command_event,
};
use pumice_proto::wire::CopyFormat as WireCopyFormat;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tonic::Request as TonicRequest;

use crate::archive::{ExtractLimits, validate_guest_path};
use crate::console_client::COPY_CHUNK_SIZE;

use super::GatewayState;
use super::auth::AuthPrincipal;
use super::convert::command_exit_status_from_i32;
use super::handlers_io::MAX_FILE_COPY_UPLOAD_BYTES;
use super::types::{
    CreateCheckpointResponseJson, ForkSandboxResponseJson, RollbackResponseJson,
    RunCommandResponseJson, encode_base64,
};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const DEFAULT_EXEC_MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const HARD_MAX_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_READ_FILE_MAX_BYTES: u64 = 1024 * 1024;
const HARD_MAX_READ_FILE_BYTES: u64 = 16 * 1024 * 1024;

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;
const JSONRPC_SCOPE_MISMATCH: i64 = -32003;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn invalid_params(msg: impl Into<String>) -> Self {
        Self {
            code: JSONRPC_INVALID_PARAMS,
            message: msg.into(),
        }
    }

    fn method_not_found(msg: impl Into<String>) -> Self {
        Self {
            code: JSONRPC_METHOD_NOT_FOUND,
            message: msg.into(),
        }
    }

    fn scope_mismatch(msg: impl Into<String>) -> Self {
        Self {
            code: JSONRPC_SCOPE_MISMATCH,
            message: msg.into(),
        }
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Response {
    let payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    json_http_response(StatusCode::OK, payload)
}

fn jsonrpc_err(status: StatusCode, id: Value, code: i64, message: impl Into<String>) -> Response {
    let payload = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        },
    }))
    .unwrap_or_else(|_| b"{}".to_vec());
    json_http_response(status, payload)
}

fn json_http_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn mcp_tool_ok(value: &impl Serialize) -> Value {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

fn mcp_tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

fn resolve_sandbox_id(
    principal: &AuthPrincipal,
    provided: Option<String>,
) -> Result<String, RpcError> {
    match principal {
        AuthPrincipal::Agent(scope) => {
            if let Some(ref bound) = scope.sandbox_id {
                match provided {
                    Some(id) if id != *bound => Err(RpcError::scope_mismatch(format!(
                        "sandbox scope mismatch: token is bound to `{bound}`, got `{id}`"
                    ))),
                    Some(id) => Ok(id),
                    None => Ok(bound.clone()),
                }
            } else {
                provided
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("`sandbox_id` is required"))
            }
        }
        AuthPrincipal::Lease(scope) => match provided {
            Some(id) if id != scope.sandbox_id => Err(RpcError::scope_mismatch(format!(
                "sandbox scope mismatch: lease token is bound to `{}`, got `{id}`",
                scope.sandbox_id
            ))),
            Some(id) => Ok(id),
            None => Ok(scope.sandbox_id.clone()),
        },
        AuthPrincipal::Operator => provided
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RpcError::invalid_params("`sandbox_id` is required")),
    }
}

fn resolve_workspace_branch(
    principal: &AuthPrincipal,
    provided: Option<String>,
) -> Result<String, RpcError> {
    match principal {
        AuthPrincipal::Agent(scope) => {
            if let Some(ref bound) = scope.workspace_branch {
                match provided {
                    Some(branch) if branch != *bound => Err(RpcError::scope_mismatch(format!(
                        "workspace branch scope mismatch: token is bound to `{bound}`, got `{branch}`"
                    ))),
                    Some(branch) => Ok(branch),
                    None => Ok(bound.clone()),
                }
            } else {
                provided
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| RpcError::invalid_params("`target_branch` is required"))
            }
        }
        AuthPrincipal::Lease(scope) => {
            let Some(ref bound) = scope.workspace_branch else {
                return Err(RpcError::scope_mismatch(
                    "lease token is not bound to a workspace branch",
                ));
            };
            match provided {
                Some(branch) if branch != *bound => Err(RpcError::scope_mismatch(format!(
                    "workspace branch scope mismatch: lease token is bound to `{bound}`, got `{branch}`"
                ))),
                Some(branch) => Ok(branch),
                None => Ok(bound.clone()),
            }
        }
        AuthPrincipal::Operator => provided
            .filter(|s| !s.is_empty())
            .ok_or_else(|| RpcError::invalid_params("`target_branch` is required")),
    }
}

#[derive(Debug, Deserialize)]
struct InitializeParams {
    #[serde(default, rename = "protocolVersion")]
    protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ToolsCallParams {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxExecArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
    argv: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: Option<HashMap<String, String>>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxReadFileArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
    path: String,
    #[serde(default)]
    max_bytes: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxWriteFileArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
    path: String,
    content: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxCheckpointArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxRollbackArgs {
    #[serde(default)]
    sandbox_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SandboxForkArgs {
    checkpoint_id: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkspaceDiffArgs {
    base_branch: String,
    #[serde(default)]
    target_branch: Option<String>,
    #[serde(default)]
    include_patch: Option<bool>,
}

#[derive(Debug, Serialize)]
struct McpExecOutput {
    #[serde(flatten)]
    run: RunCommandResponseJson,
    truncated: bool,
}

#[derive(Debug, Serialize)]
struct McpReadFileOutput {
    path: String,
    size_bytes: u64,
    mode: u32,
    encoding: &'static str,
    content: String,
}

#[derive(Debug, Serialize)]
struct McpWriteFileOutput {
    path: String,
    bytes_written: u64,
    sha256: String,
}

pub(super) async fn handle_mcp(
    State(state): State<GatewayState>,
    Extension(principal): Extension<AuthPrincipal>,
    body: Bytes,
) -> Response {
    let raw_val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            return jsonrpc_err(
                StatusCode::BAD_REQUEST,
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("parse error: {err}"),
            );
        }
    };

    let Some(raw_obj) = raw_val.as_object() else {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC request: payload must be a JSON object",
        );
    };
    let explicit_id = raw_obj.get("id").cloned();

    let req: JsonRpcRequest = match serde_json::from_value(raw_val.clone()) {
        Ok(r) => r,
        Err(err) => {
            let id = explicit_id
                .filter(|v| v.is_null() || v.is_string() || v.is_number())
                .unwrap_or(Value::Null);
            return jsonrpc_err(
                StatusCode::BAD_REQUEST,
                id,
                JSONRPC_INVALID_REQUEST,
                format!("invalid JSON-RPC request: {err}"),
            );
        }
    };

    if let Some(ref id_val) = explicit_id
        && !(id_val.is_null() || id_val.is_string() || id_val.is_number())
    {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC request: `id` must be a string, number, or null",
        );
    }

    if req.jsonrpc != "2.0" {
        return jsonrpc_err(
            StatusCode::BAD_REQUEST,
            explicit_id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "jsonrpc version must be \"2.0\"",
        );
    }

    let Some(id) = explicit_id else {
        // JSON-RPC notification (no `id` member, such as `notifications/initialized`):
        // acknowledge with 202 Accepted and empty body.
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::ACCEPTED;
        return resp;
    };

    let res = match req.method.as_str() {
        "initialize" => handle_initialize(req.params),
        "notifications/initialized" | "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => handle_tools_call(&state, &principal, req.params).await,
        other => Err(RpcError::method_not_found(format!(
            "method not found: {other}"
        ))),
    };

    match res {
        Ok(result) => jsonrpc_ok(id, result),
        Err(err) => jsonrpc_err(StatusCode::OK, id, err.code, err.message),
    }
}

fn handle_initialize(params: Option<Value>) -> Result<Value, RpcError> {
    let requested = params
        .map(serde_json::from_value::<InitializeParams>)
        .transpose()
        .map_err(|err| RpcError::invalid_params(format!("invalid initialize params: {err}")))?
        .and_then(|p| p.protocol_version);

    let negotiated = match requested.as_deref() {
        Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
        _ => DEFAULT_PROTOCOL_VERSION,
    };

    Ok(json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "pumice-mcp",
            "version": env!("CARGO_PKG_VERSION")
        }
    }))
}

async fn handle_tools_call(
    state: &GatewayState,
    principal: &AuthPrincipal,
    params: Option<Value>,
) -> Result<Value, RpcError> {
    let call_params: ToolsCallParams = params
        .ok_or_else(|| RpcError::invalid_params("tools/call requires params"))
        .and_then(|v| {
            serde_json::from_value(v).map_err(|err| {
                RpcError::invalid_params(format!("invalid tools/call params: {err}"))
            })
        })?;

    let args = if call_params.arguments.is_null() {
        json!({})
    } else {
        call_params.arguments
    };

    match principal {
        AuthPrincipal::Lease(scope) => match call_params.name.as_str() {
            "sandbox_exec" | "sandbox_read_file" | "sandbox_write_file" if !scope.allow_exec => {
                return Err(RpcError::scope_mismatch(
                    "lease token lacks allow_exec capability",
                ));
            }
            "sandbox_rollback" if !scope.allow_rollback => {
                return Err(RpcError::scope_mismatch(
                    "lease token lacks allow_rollback capability",
                ));
            }
            "workspace_diff" if !scope.allow_cas_sync => {
                return Err(RpcError::scope_mismatch(
                    "lease token lacks allow_cas_sync capability",
                ));
            }
            "sandbox_fork" | "sandbox_checkpoint" => {
                return Err(RpcError::scope_mismatch(
                    "lease tokens cannot fork new sandboxes or create checkpoints",
                ));
            }
            _ => {}
        },
        AuthPrincipal::Agent(scope) if scope.sandbox_id.is_some() => {
            if matches!(
                call_params.name.as_str(),
                "sandbox_fork" | "sandbox_checkpoint"
            ) {
                return Err(RpcError::scope_mismatch(
                    "scope mismatch: sandbox-scoped agent tokens cannot fork new sandboxes or create checkpoints",
                ));
            }
        }
        AuthPrincipal::Operator | AuthPrincipal::Agent(_) => {}
    }

    match call_params.name.as_str() {
        "sandbox_exec" => call_sandbox_exec(state, principal, args).await,
        "sandbox_read_file" => call_sandbox_read_file(state, principal, args).await,
        "sandbox_write_file" => call_sandbox_write_file(state, principal, args).await,
        "sandbox_checkpoint" => call_sandbox_checkpoint(state, principal, args).await,
        "sandbox_rollback" => call_sandbox_rollback(state, principal, args).await,
        "sandbox_fork" => call_sandbox_fork(state, args).await,
        "workspace_diff" => call_workspace_diff(state, principal, args).await,
        unknown => Err(RpcError::method_not_found(format!(
            "unknown tool: {unknown}"
        ))),
    }
}

fn parse_tool_args<T: for<'de> Deserialize<'de>>(args: Value) -> Result<T, RpcError> {
    serde_json::from_value(args)
        .map_err(|err| RpcError::invalid_params(format!("invalid tool arguments: {err}")))
}

async fn call_sandbox_exec(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: SandboxExecArgs = parse_tool_args(args_val)?;
    let sandbox_id = resolve_sandbox_id(principal, args.sandbox_id)?;
    if args.argv.is_empty() || args.argv[0].is_empty() {
        return Err(RpcError::invalid_params(
            "`argv` must be a non-empty array of command arguments",
        ));
    }
    let max_output = match args.max_output_bytes {
        Some(0) => {
            return Err(RpcError::invalid_params(
                "`max_output_bytes` must be greater than 0",
            ));
        }
        Some(n) => n.min(HARD_MAX_EXEC_OUTPUT_BYTES),
        None => DEFAULT_EXEC_MAX_OUTPUT_BYTES,
    };

    let mut stream = match state
        .service
        .run_command(TonicRequest::new(RunCommandRequest {
            sandbox_id,
            argv: args.argv,
            env: args.env.unwrap_or_default(),
            cwd: args.cwd.unwrap_or_default(),
            timeout_ms: args.timeout_ms.unwrap_or(0),
            pty: None,
        }))
        .await
    {
        Ok(resp) => resp.into_inner(),
        Err(status) => return Ok(mcp_tool_err(status.message())),
    };

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut exit: Option<CommandExit> = None;
    let mut truncated = false;

    while let Some(item) = stream.next().await {
        let ev = match item {
            Ok(ev) => ev,
            Err(status) => return Ok(mcp_tool_err(status.message())),
        };
        match ev.event {
            Some(run_command_event::Event::Stdout(chunk)) => {
                append_bounded(
                    &mut stdout_bytes,
                    stderr_bytes.len(),
                    &chunk,
                    max_output,
                    &mut truncated,
                );
            }
            Some(run_command_event::Event::Stderr(chunk)) => {
                append_bounded(
                    &mut stderr_bytes,
                    stdout_bytes.len(),
                    &chunk,
                    max_output,
                    &mut truncated,
                );
            }
            Some(run_command_event::Event::Exit(ex)) => exit = Some(ex),
            None => {}
        }
    }

    let Some(exit) = exit else {
        return Ok(mcp_tool_err("command stream ended without exit status"));
    };

    let status = command_exit_status_from_i32(exit.status);
    let timed_out = exit.status == CommandExitStatus::TimedOut as i32;
    let cancelled = exit.status == CommandExitStatus::Cancelled as i32;

    let payload = McpExecOutput {
        run: RunCommandResponseJson {
            exit_code: exit.exit_code,
            signal: exit.signal,
            status,
            timed_out,
            cancelled,
            error_message: exit.error_message,
            duration_ms: exit.duration_ms,
            stdout_b64: encode_base64(&stdout_bytes),
            stderr_b64: encode_base64(&stderr_bytes),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        },
        truncated,
    };

    Ok(mcp_tool_ok(&payload))
}

fn append_bounded(
    target: &mut Vec<u8>,
    other_len: usize,
    chunk: &[u8],
    max_total: usize,
    truncated: &mut bool,
) {
    let used = target.len().saturating_add(other_len);
    let remaining = max_total.saturating_sub(used);
    if remaining == 0 {
        if !chunk.is_empty() {
            *truncated = true;
        }
        return;
    }
    if chunk.len() > remaining {
        target.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    } else {
        target.extend_from_slice(chunk);
    }
}

async fn call_sandbox_read_file(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: SandboxReadFileArgs = parse_tool_args(args_val)?;
    let sandbox_id = resolve_sandbox_id(principal, args.sandbox_id)?;
    if args.path.is_empty() {
        return Err(RpcError::invalid_params("`path` must not be empty"));
    }
    validate_guest_path(&args.path).map_err(|err| RpcError::invalid_params(err.to_string()))?;
    let max_bytes = match args.max_bytes {
        Some(0) => return Err(RpcError::invalid_params("`max_bytes` must be > 0")),
        Some(n) => n.min(HARD_MAX_READ_FILE_BYTES),
        None => DEFAULT_READ_FILE_MAX_BYTES,
    };

    let limits = ExtractLimits {
        max_bytes,
        ..ExtractLimits::default()
    };
    let outcome = match state
        .manager
        .copy_from_sandbox(
            &sandbox_id,
            args.path.clone(),
            ProtoCopyFormat::SingleFile,
            limits,
        )
        .await
    {
        Ok(ok) => ok,
        Err(err) => return Ok(mcp_tool_err(err.to_string())),
    };

    let size_bytes = u64::try_from(outcome.bytes.len()).unwrap_or(outcome.total_bytes);
    let (encoding, content) = match String::from_utf8(outcome.bytes) {
        Ok(text) => ("utf-8", text),
        Err(err) => ("base64", encode_base64(err.as_bytes())),
    };

    Ok(mcp_tool_ok(&McpReadFileOutput {
        path: args.path,
        size_bytes,
        mode: outcome.mode,
        encoding,
        content,
    }))
}

async fn call_sandbox_write_file(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: SandboxWriteFileArgs = parse_tool_args(args_val)?;
    let sandbox_id = resolve_sandbox_id(principal, args.sandbox_id)?;
    if args.path.is_empty() {
        return Err(RpcError::invalid_params("`path` must not be empty"));
    }
    validate_guest_path(&args.path).map_err(|err| RpcError::invalid_params(err.to_string()))?;

    let raw = args.content.into_bytes();
    if raw.len() > MAX_FILE_COPY_UPLOAD_BYTES {
        return Err(RpcError::invalid_params(format!(
            "`content` size {} exceeds {MAX_FILE_COPY_UPLOAD_BYTES} byte limit",
            raw.len()
        )));
    }
    let total_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    let sha256 = encode_hex(&digest);

    let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
    tokio::spawn(async move {
        for chunk in raw.chunks(COPY_CHUNK_SIZE.max(1)) {
            if tx.send(chunk.to_vec()).await.is_err() {
                break;
            }
        }
    });

    let done = match state
        .manager
        .copy_to_sandbox(
            &sandbox_id,
            args.path.clone(),
            WireCopyFormat::SingleFile,
            0o644,
            total_bytes,
            rx,
        )
        .await
    {
        Ok(done) => done,
        Err(err) => return Ok(mcp_tool_err(err.to_string())),
    };

    Ok(mcp_tool_ok(&McpWriteFileOutput {
        path: args.path,
        bytes_written: total_bytes.max(done.bytes_transferred),
        sha256,
    }))
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

async fn call_sandbox_checkpoint(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: SandboxCheckpointArgs = parse_tool_args(args_val)?;
    let sandbox_id = resolve_sandbox_id(principal, args.sandbox_id)?;

    let resp = match state
        .service
        .create_checkpoint(TonicRequest::new(CreateCheckpointRequest {
            sandbox_id,
            name: args.name.unwrap_or_default(),
            labels: HashMap::new(),
        }))
        .await
    {
        Ok(r) => r.into_inner(),
        Err(status) => return Ok(mcp_tool_err(status.message())),
    };

    let Some(cp) = resp.checkpoint else {
        return Ok(mcp_tool_err(
            "CreateCheckpoint response omitted checkpoint metadata",
        ));
    };

    Ok(mcp_tool_ok(&CreateCheckpointResponseJson {
        checkpoint: cp.into(),
        capture_us: resp.checkpoint_us,
    }))
}

async fn call_sandbox_rollback(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: SandboxRollbackArgs = parse_tool_args(args_val)?;
    let sandbox_id = resolve_sandbox_id(principal, args.sandbox_id)?;

    let resp = match state
        .service
        .rollback_sandbox(TonicRequest::new(RollbackSandboxRequest { sandbox_id }))
        .await
    {
        Ok(r) => r.into_inner(),
        Err(status) => return Ok(mcp_tool_err(status.message())),
    };

    let Some(sb) = resp.sandbox else {
        return Ok(mcp_tool_err(
            "RollbackSandbox response omitted sandbox metadata",
        ));
    };

    Ok(mcp_tool_ok(&RollbackResponseJson {
        sandbox: sb.into(),
        epoch_id: resp.epoch_id,
        dirty_pages_discarded: resp.dirty_pages_discarded,
        rollback_us: resp.rollback_us,
    }))
}

async fn call_sandbox_fork(state: &GatewayState, args_val: Value) -> Result<Value, RpcError> {
    let args: SandboxForkArgs = parse_tool_args(args_val)?;
    if args.checkpoint_id.is_empty() {
        return Err(RpcError::invalid_params(
            "`checkpoint_id` must not be empty",
        ));
    }

    let resp = match state
        .service
        .fork_sandbox(TonicRequest::new(ForkSandboxRequest {
            checkpoint_id: args.checkpoint_id,
            name: args.name.unwrap_or_default(),
            ..Default::default()
        }))
        .await
    {
        Ok(r) => r.into_inner(),
        Err(status) => return Ok(mcp_tool_err(status.message())),
    };

    let Some(sb) = resp.sandbox else {
        return Ok(mcp_tool_err(
            "ForkSandbox response omitted sandbox metadata",
        ));
    };

    Ok(mcp_tool_ok(&ForkSandboxResponseJson {
        sandbox: sb.into(),
        fork_us: resp.fork_us,
    }))
}

async fn call_workspace_diff(
    state: &GatewayState,
    principal: &AuthPrincipal,
    args_val: Value,
) -> Result<Value, RpcError> {
    let args: WorkspaceDiffArgs = parse_tool_args(args_val)?;
    let target_branch = resolve_workspace_branch(principal, args.target_branch)?;
    if args.base_branch.is_empty() {
        return Err(RpcError::invalid_params("`base_branch` must not be empty"));
    }
    let branch_confined = match principal {
        AuthPrincipal::Lease(_) => true,
        AuthPrincipal::Agent(scope) => scope.workspace_branch.is_some(),
        AuthPrincipal::Operator => false,
    };
    if branch_confined && args.base_branch != target_branch {
        return Err(RpcError::scope_mismatch(
            "scope mismatch: branch-scoped token cannot diff against a different base_branch",
        ));
    }

    let detailed = match state
        .manager
        .workspaces()
        .diff_workspace_detailed(DiffWorkspaceRequest {
            base_ref: args.base_branch,
            target_ref: target_branch,
            include_patch: args.include_patch.unwrap_or(false),
            context_lines: 0,
        })
        .await
    {
        Ok(r) => r,
        Err(err) => return Ok(mcp_tool_err(err.to_string())),
    };

    let json_resp = super::convert::diff_detailed_to_json(detailed);
    Ok(mcp_tool_ok(&json_resp))
}

/// Canonical list of the 7 slim agent-safe MCP tools exposed on `POST /mcp`.
#[must_use]
pub fn mcp_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "sandbox_exec",
            "description": "Execute a command inside a microVM sandbox with bounded output capture.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string", "description": "Target sandbox ID (optional if bound to agent token)" },
                    "argv": { "type": "array", "items": { "type": "string" }, "minItems": 1 },
                    "cwd": { "type": "string" },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "timeout_ms": { "type": "integer", "minimum": 1 },
                    "max_output_bytes": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_EXEC_OUTPUT_BYTES }
                },
                "required": ["argv"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_read_file",
            "description": "Read a file inside a sandbox without referencing host filesystem paths.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string", "description": "Target sandbox ID (optional if bound to agent token)" },
                    "path": { "type": "string", "description": "Guest file path inside the sandbox" },
                    "max_bytes": { "type": "integer", "minimum": 1, "maximum": HARD_MAX_READ_FILE_BYTES }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_write_file",
            "description": "Write UTF-8 text content to a file inside a sandbox without referencing host filesystem paths.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string", "description": "Target sandbox ID (optional if bound to agent token)" },
                    "path": { "type": "string", "description": "Guest file path inside the sandbox" },
                    "content": { "type": "string", "description": "UTF-8 file content to write" }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_checkpoint",
            "description": "Capture a snapshot checkpoint of a READY sandbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string", "description": "Target sandbox ID (optional if bound to agent token)" },
                    "name": { "type": "string" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_rollback",
            "description": "Roll a forked sandbox back in-place to its parent checkpoint.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "sandbox_id": { "type": "string", "description": "Target sandbox ID (optional if bound to agent token)" }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "sandbox_fork",
            "description": "Fork a new sandbox from an existing checkpoint.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "checkpoint_id": { "type": "string" },
                    "name": { "type": "string" }
                },
                "required": ["checkpoint_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "workspace_diff",
            "description": "Compute a read-only diff (and optional unified patch) between two CAS workspace branches.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base_branch": { "type": "string" },
                    "target_branch": { "type": "string", "description": "Target CAS branch (optional if bound to agent token)" },
                    "include_patch": { "type": "boolean" }
                },
                "required": ["base_branch"],
                "additionalProperties": false
            }
        }),
    ]
}

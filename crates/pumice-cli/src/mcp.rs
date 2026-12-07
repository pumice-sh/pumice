//! Strict stdio JSON-RPC 2.0 MCP server (`pumice mcp`).
//!
//! Stdout hygiene invariant: ZERO logs, warnings, or banners may ever be written to `stdout`.
//! Every line emitted on `stdout` is a single valid JSON-RPC 2.0 frame; all diagnostics go
//! exclusively to `stderr`.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use clap::{Args, Subcommand, ValueEnum};
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use crate::commands::CommandContext;
use crate::commands::daemon::ensure_daemon_running;
use crate::commands::parse_key_val;
use crate::commands::token::parse_ttl_secs;
use crate::mcp_hub::HubMcpOptions;
use crate::mcp_tools::{
    DEFAULT_MAX_OUTPUT_BYTES, agent_tool_definitions, dispatch_agent_tool_call, dispatch_tool_call,
    is_agent_tool, tool_definitions,
};
use crate::output::print_json;
use crate::profile::{
    ca_cert_value_parser, ignore_empty_env_path, ignore_empty_env_str, require_remote_connection,
    resolve_remote_connection,
};
use crate::project_config::load_project_config;
use crate::remote_http::{
    DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient, extract_gateway_error_detail,
    normalize_bearer_token, validate_remote_url,
};

const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// MCP tool exposure profile for local UDS mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpProfile {
    /// Full 36-tool host operator surface (default).
    #[default]
    Full,
    /// Policy-safe 7-tool agent surface (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`,
    /// `sandbox_checkpoint`, `sandbox_rollback`, `sandbox_fork`, `workspace_diff`).
    Agent,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub action: Option<McpAction>,

    /// Automatically start `pumiced` if it is not yet running (local UDS mode only).
    #[arg(long)]
    pub auto_start_daemon: bool,

    /// Default per-stream output capture cap in bytes for `sandbox_run` / `sandbox_exec`.
    #[arg(long, default_value_t = DEFAULT_MAX_OUTPUT_BYTES)]
    pub max_output_bytes: usize,

    /// Remote `pumiced` HTTP/HTTPS gateway URL for stdio-to-HTTP MCP bridging (e.g. `https://kvm-host:8443`).
    #[arg(long, env = "PUMICE_REMOTE_URL", global = true)]
    pub remote_url: Option<String>,

    /// Bearer token for remote `/mcp` authentication (Agent or Operator token). Never logged.
    #[arg(long, env = "PUMICE_AGENT_TOKEN", global = true)]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--remote-url` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH", global = true, value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Tool surface profile in local UDS mode (`full` or `agent`).
    #[arg(long, value_enum, default_value_t = McpProfile::Full)]
    pub profile: McpProfile,

    /// Named remote profile from `pumice remote` config (or `PUMICE_PROFILE`) for remote MCP bridging.
    #[arg(long, env = "PUMICE_PROFILE", global = true)]
    pub remote_profile: Option<String>,

    /// `pumice-hub` fleet control-plane URL for fleet-leased MCP bridging (`POST /v1/fleet/leases/{id}/proxy/mcp`).
    #[arg(long, env = "PUMICE_HUB_URL", global = true)]
    pub hub: Option<String>,

    /// Fleet bearer token for `--hub` authentication (never logged).
    #[arg(long, env = "PUMICE_HUB_TOKEN", global = true)]
    pub hub_token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` `--hub` TLS verification.
    #[arg(long, env = "PUMICE_HUB_CA_CERT", value_name = "PATH", global = true, value_parser = ca_cert_value_parser())]
    pub hub_ca_cert: Option<PathBuf>,

    /// Named hub profile from `pumice remote` config (or `PUMICE_HUB_PROFILE`).
    #[arg(long, env = "PUMICE_HUB_PROFILE", global = true)]
    pub hub_profile: Option<String>,

    /// Attach to an existing running Hub lease ID (with `allow_mcp = true`) instead of creating a new lease.
    #[arg(long, global = true)]
    pub lease_id: Option<String>,

    /// Host selector labels for ephemeral `--hub` lease creation (`KEY=VALUE`, repeatable).
    #[arg(long = "label", value_name = "KEY=VALUE", global = true, value_parser = parse_key_val)]
    pub labels: Vec<(String, String)>,

    /// CAS workspace branch for ephemeral `--hub` lease creation.
    #[arg(long, global = true)]
    pub branch: Option<String>,

    /// Optional immutable cache base key for ephemeral `--hub` lease creation.
    #[arg(long, global = true)]
    pub cache_key: Option<String>,

    /// Guest mount path for `--cache-key` during ephemeral `--hub` lease creation.
    #[arg(long, global = true)]
    pub cache_mount: Option<String>,

    /// MicroVM vCPU count override for ephemeral `--hub` lease creation.
    #[arg(long, global = true)]
    pub vcpu: Option<u32>,

    /// MicroVM memory MiB override for ephemeral `--hub` lease creation.
    #[arg(long, global = true)]
    pub mem_mib: Option<u64>,

    /// Ephemeral `--hub` lease TTL (`3600`, `30m`, `1h`).
    #[arg(long, value_name = "SECS|DURATION", global = true, value_parser = parse_ttl_secs)]
    pub ttl: Option<u64>,

    /// Do not delete an auto-created ephemeral `--hub` lease when the MCP client disconnects.
    #[arg(long, global = true)]
    pub keep_lease: bool,
}

#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// Generate ready-to-paste MCP client configuration snippets (`claude-code`, `cursor`, `codex`, `generic`).
    Config(McpConfigArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum McpClientKind {
    /// Claude Code `.mcp.json` (`mcpServers.pumice`).
    #[default]
    ClaudeCode,
    /// Cursor `mcp.json` (`mcpServers.pumice`).
    Cursor,
    /// OpenAI Codex CLI `config.toml` (`[mcp_servers.pumice]`).
    Codex,
    /// Generic JSON MCP client (`mcpServers.pumice`).
    Generic,
}

#[derive(Debug, Args)]
pub struct McpConfigArgs {
    /// Target MCP client format.
    #[arg(long, value_enum, default_value_t = McpClientKind::ClaudeCode)]
    pub client: McpClientKind,

    /// Inline the plaintext token instead of referencing `${PUMICE_AGENT_TOKEN}` (insecure; not recommended).
    #[arg(long)]
    pub inline_token: bool,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Default)]
struct CancelRegistry {
    inflight: Mutex<HashMap<String, oneshot::Sender<()>>>,
}

impl CancelRegistry {
    fn register(&self, id: &Value) -> oneshot::Receiver<()> {
        let (tx, rx) = oneshot::channel();
        let key = id_key(id);
        if let Ok(mut map) = self.inflight.lock() {
            map.insert(key, tx);
        }
        rx
    }

    fn remove(&self, id: &Value) {
        let key = id_key(id);
        if let Ok(mut map) = self.inflight.lock() {
            map.remove(&key);
        }
    }

    fn cancel(&self, id: &Value) {
        let key = id_key(id);
        let sender = self
            .inflight
            .lock()
            .ok()
            .and_then(|mut map| map.remove(&key));
        if let Some(tx) = sender {
            let _ = tx.send(());
        }
    }

    fn cancel_all(&self) {
        let senders: Vec<_> = self
            .inflight
            .lock()
            .map(|mut map| map.drain().map(|(_, tx)| tx).collect())
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(());
        }
    }
}

fn id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_default()
}

pub async fn execute(ctx: &CommandContext, args: McpArgs) -> Result<ExitCode> {
    let remote_url = ignore_empty_env_str(args.remote_url, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(args.token, "PUMICE_AGENT_TOKEN");
    let ca_cert = ignore_empty_env_path(args.ca_cert, "PUMICE_CA_CERT");
    let explicit_profile = ignore_empty_env_str(args.remote_profile, "PUMICE_PROFILE");

    let hub_url = ignore_empty_env_str(args.hub, "PUMICE_HUB_URL");
    let hub_token = ignore_empty_env_str(args.hub_token, "PUMICE_HUB_TOKEN");
    let hub_ca_cert = ignore_empty_env_path(args.hub_ca_cert, "PUMICE_HUB_CA_CERT");
    let hub_profile = ignore_empty_env_str(args.hub_profile, "PUMICE_HUB_PROFILE");
    let hub_mode = hub_url.is_some() || hub_profile.is_some() || args.lease_id.is_some();

    if hub_mode && (remote_url.is_some() || explicit_profile.is_some()) {
        bail!(
            "--hub/--hub-profile/--lease-id cannot be combined with --remote-url/--remote-profile"
        );
    }

    if hub_mode {
        let mut labels = BTreeMap::new();
        for (k, v) in args.labels {
            labels.insert(k, v);
        }
        let hub_opts = HubMcpOptions {
            hub_url,
            hub_token,
            hub_ca_cert,
            hub_profile,
            lease_id: args.lease_id,
            labels,
            branch: args.branch,
            cache_key: args.cache_key,
            cache_mount: args.cache_mount,
            vcpu: args.vcpu,
            mem_mib: args.mem_mib,
            ttl_secs: args.ttl,
            keep_lease: args.keep_lease,
        };
        if let Some(McpAction::Config(cfg)) = args.action {
            return crate::mcp_hub::execute_hub_mcp_config(ctx, &cfg, &hub_opts);
        }
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        return crate::mcp_hub::execute_hub_mcp(hub_opts, stdin, stdout).await;
    }

    let remote_profile =
        resolve_default_remote_profile_from_project(remote_url.as_deref(), explicit_profile)?;

    if let Some(McpAction::Config(cfg)) = args.action {
        return execute_config(ctx, &cfg, remote_url, token, ca_cert, remote_profile);
    }

    if let Some(conn) =
        resolve_remote_connection(remote_url, token, ca_cert, remote_profile, false)?
    {
        let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
        if !client.is_loopback() && !client.has_token() {
            bail!(
                "refusing unauthenticated remote MCP bridge to non-loopback host `{}`: pass --token or set PUMICE_AGENT_TOKEN",
                client.authority()
            );
        }
        let stdin = BufReader::new(tokio::io::stdin());
        let stdout = tokio::io::stdout();
        serve_remote_io(&client, stdin, stdout).await?;
        return Ok(ExitCode::SUCCESS);
    }

    if args.auto_start_daemon
        && let Err(err) = ensure_daemon_running(&ctx.socket_path, None, None).await
    {
        eprintln!("pumice mcp: failed to auto-start pumiced: {err:#}");
    }

    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io_with_profile(
        &ctx.socket_path,
        args.max_output_bytes,
        args.profile,
        stdin,
        stdout,
    )
    .await?;
    Ok(ExitCode::SUCCESS)
}

/// Run the JSON-RPC 2.0 MCP server loop over arbitrary async `reader` and `writer` streams
/// using [`McpProfile::Full`].
pub async fn serve_io<R, W>(
    socket_path: &Path,
    default_max_output_bytes: usize,
    reader: R,
    writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_io_with_profile(
        socket_path,
        default_max_output_bytes,
        McpProfile::Full,
        reader,
        writer,
    )
    .await
}

/// Run the JSON-RPC 2.0 MCP server loop over arbitrary async `reader` and `writer` streams with
/// an explicit [`McpProfile`].
pub async fn serve_io_with_profile<R, W>(
    socket_path: &Path,
    default_max_output_bytes: usize,
    profile: McpProfile,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let mut encoded = serde_json::to_vec(&msg)?;
            encoded.push(b'\n');
            writer.write_all(&encoded).await?;
            writer.flush().await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let cancels = Arc::new(CancelRegistry::default());
    let socket_owned: PathBuf = socket_path.to_path_buf();
    let mut handles = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .context("failed reading JSON-RPC frame from stdin")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let _ = out_tx.send(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
                continue;
            }
        };

        if let Some(ref ver) = req.jsonrpc
            && ver != "2.0"
        {
            if let Some(id) = req.id {
                let _ = out_tx.send(jsonrpc_error(
                    id,
                    -32600,
                    format!("invalid jsonrpc version: {ver}"),
                ));
            }
            continue;
        }

        // Notifications have no `id` and MUST NOT produce a JSON-RPC response.
        let Some(id) = req.id else {
            handle_notification(&req.method, &req.params, &cancels);
            continue;
        };

        match req.method.as_str() {
            "initialize" => {
                let negotiated = req
                    .params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .unwrap_or(DEFAULT_PROTOCOL_VERSION);
                let result = json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "pumice",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                let _ = out_tx.send(jsonrpc_result(id, result));
            }
            "ping" => {
                let _ = out_tx.send(jsonrpc_result(id, json!({})));
            }
            "tools/list" => {
                let tools = match profile {
                    McpProfile::Full => tool_definitions(),
                    McpProfile::Agent => agent_tool_definitions(),
                };
                let result = json!({ "tools": tools });
                let _ = out_tx.send(jsonrpc_result(id, result));
            }
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let arguments = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if tool_name.is_empty() {
                    let _ = out_tx.send(jsonrpc_error(
                        id,
                        -32602,
                        "tools/call missing required `name` parameter".to_string(),
                    ));
                    continue;
                }

                if profile == McpProfile::Agent && !is_agent_tool(&tool_name) {
                    let _ = out_tx.send(jsonrpc_error(
                        id,
                        -32601,
                        format!("unknown or disallowed tool for agent profile: {tool_name}"),
                    ));
                    continue;
                }

                let cancel_rx = cancels.register(&id);
                let cancels_clone = Arc::clone(&cancels);
                let out_clone = out_tx.clone();
                let sock = socket_owned.clone();

                let handle = tokio::spawn(async move {
                    let payload = match profile {
                        McpProfile::Full => {
                            dispatch_tool_call(
                                &sock,
                                &tool_name,
                                arguments,
                                default_max_output_bytes,
                                cancel_rx,
                            )
                            .await
                        }
                        McpProfile::Agent => {
                            dispatch_agent_tool_call(
                                &sock,
                                &tool_name,
                                arguments,
                                default_max_output_bytes,
                                cancel_rx,
                            )
                            .await
                        }
                    };
                    cancels_clone.remove(&id);

                    let response = match payload {
                        Ok(value) => {
                            let text =
                                serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
                            jsonrpc_result(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "structuredContent": value,
                                    "isError": false
                                }),
                            )
                        }
                        Err(err) => {
                            let err_obj = json!({ "error": format!("{err:#}") });
                            let text = serde_json::to_string(&err_obj)
                                .unwrap_or_else(|_| "{\"error\":\"internal error\"}".to_string());
                            jsonrpc_result(
                                id,
                                json!({
                                    "content": [{ "type": "text", "text": text }],
                                    "structuredContent": err_obj,
                                    "isError": true
                                }),
                            )
                        }
                    };
                    let _ = out_clone.send(response);
                });
                handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
                handles.push(handle);
            }
            other => {
                let _ = out_tx.send(jsonrpc_error(
                    id,
                    -32601,
                    format!("method not found: {other}"),
                ));
            }
        }
    }

    // Client closed stdin: cancel all in-flight RPCs so sandboxes return to READY cleanly.
    cancels.cancel_all();
    for handle in handles {
        let _ = handle.await;
    }

    drop(out_tx);
    writer_task.await.context("MCP stdout writer panicked")??;
    Ok(())
}

/// Forward newline-delimited JSON-RPC 2.0 frames from `reader` to a remote `POST /mcp`
/// endpoint and emit responses to `writer`, preserving strict stdout hygiene.
///
/// # Errors
/// Returns an error if the remote MCP endpoint URI cannot be built or `reader`/`writer` I/O fails.
pub async fn serve_remote_io<R, W>(
    client: &RemoteHttpClient,
    mut reader: R,
    mut writer: W,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mcp_uri = client.resolve_mcp_endpoint()?;
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    let writer_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let mut encoded = serde_json::to_vec(&msg)?;
            encoded.push(b'\n');
            writer.write_all(&encoded).await?;
            writer.flush().await?;
        }
        Ok::<(), anyhow::Error>(())
    });

    let mut handles = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .await
            .context("failed reading JSON-RPC frame from stdin")?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let raw_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let _ = out_tx.send(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
                continue;
            }
        };

        let req_id = match raw_val.as_object() {
            Some(obj) => obj.get("id").cloned(),
            None => Some(Value::Null),
        };

        let payload_bytes = Bytes::from(trimmed.as_bytes().to_vec());
        let client_clone = client.clone();
        let uri_clone = mcp_uri.clone();
        let out_clone = out_tx.clone();

        let handle = tokio::spawn(async move {
            let resp = client_clone
                .send_raw(
                    Method::POST,
                    uri_clone,
                    Some("application/json"),
                    Some(payload_bytes),
                    DEFAULT_MAX_RESPONSE_BYTES,
                )
                .await;

            match resp {
                Ok(http_resp) if http_resp.status == StatusCode::ACCEPTED => {
                    // JSON-RPC notifications receive 202 Accepted and MUST emit nothing to stdout.
                    // If a request with an `id` unexpectedly received 202, emit an error so the caller does not hang.
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            "remote MCP returned HTTP 202 Accepted for request expecting a response"
                                .to_owned(),
                        ));
                    }
                }
                Ok(http_resp)
                    if http_resp.status.is_success()
                        || (http_resp.status == StatusCode::BAD_REQUEST
                            && serde_json::from_slice::<Value>(&http_resp.body)
                                .ok()
                                .and_then(|v| v.get("jsonrpc").cloned())
                                .is_some()) =>
                {
                    match serde_json::from_slice::<Value>(&http_resp.body) {
                        Ok(json_msg) => {
                            if req_id.is_some() {
                                let _ = out_clone.send(json_msg);
                            } else {
                                eprintln!(
                                    "pumice mcp: ignoring unexpected body on notification response"
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "pumice mcp: remote gateway returned invalid JSON (HTTP {}): {err}",
                                http_resp.status
                            );
                            if let Some(id) = req_id {
                                let _ = out_clone.send(jsonrpc_error(
                                    id,
                                    -32603,
                                    format!("remote MCP returned invalid JSON: {err}"),
                                ));
                            }
                        }
                    }
                }
                Ok(http_resp)
                    if matches!(
                        http_resp.status,
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                    ) =>
                {
                    let detail = extract_gateway_error_detail(&http_resp.body);
                    eprintln!(
                        "pumice mcp: remote authentication/authorization failed (HTTP {}): {detail}",
                        http_resp.status
                    );
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32001,
                            format!(
                                "remote MCP authentication/authorization failed (HTTP {}): {detail}",
                                http_resp.status
                            ),
                        ));
                    }
                }
                Ok(http_resp) => {
                    let detail = extract_gateway_error_detail(&http_resp.body);
                    eprintln!(
                        "pumice mcp: remote gateway error (HTTP {}): {detail}",
                        http_resp.status
                    );
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            format!(
                                "remote MCP gateway error (HTTP {}): {detail}",
                                http_resp.status
                            ),
                        ));
                    }
                }
                Err(err) => {
                    eprintln!("pumice mcp: remote request failed: {err:#}");
                    if let Some(id) = req_id {
                        let _ = out_clone.send(jsonrpc_error(
                            id,
                            -32603,
                            format!("remote MCP request failed: {err:#}"),
                        ));
                    }
                }
            }
        });
        handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
        handles.push(handle);
    }

    for handle in handles {
        let _ = handle.await;
    }

    drop(out_tx);
    writer_task.await.context("MCP stdout writer panicked")??;
    Ok(())
}

fn handle_notification(method: &str, params: &Value, cancels: &CancelRegistry) {
    match method {
        "notifications/initialized" => {}
        "notifications/cancelled" => {
            if let Some(req_id) = params.get("requestId") {
                cancels.cancel(req_id);
            }
        }
        other => {
            eprintln!("pumice mcp: ignoring unknown notification '{other}'");
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[derive(Debug, Serialize)]
pub(crate) struct McpServerEntry {
    pub(crate) command: &'static str,
    pub(crate) args: Vec<String>,
    pub(crate) env: BTreeMap<&'static str, String>,
}

fn execute_config(
    ctx: &CommandContext,
    args: &McpConfigArgs,
    remote_url: Option<String>,
    token: Option<String>,
    ca_cert: Option<PathBuf>,
    remote_profile: Option<String>,
) -> Result<ExitCode> {
    let conn = require_remote_connection(remote_url, token, ca_cert, remote_profile)?;
    let url = conn.url.trim().to_owned();
    validate_remote_url(&url)?;

    let token_value = if args.inline_token {
        let raw = normalize_bearer_token(conn.token)?.ok_or_else(|| {
            anyhow::anyhow!(
                "--inline-token requires a bearer token (pass --token, set PUMICE_AGENT_TOKEN, or store a token in the remote profile)"
            )
        })?;
        eprintln!(
            "warning: --inline-token embedded a plaintext bearer token in generated MCP config; prefer env var reference `${{PUMICE_AGENT_TOKEN}}` instead"
        );
        raw
    } else {
        "${PUMICE_AGENT_TOKEN}".to_owned()
    };

    let mut mcp_args = vec!["mcp".to_owned(), "--remote-url".to_owned(), url];
    if let Some(ca_cert) = conn.ca_cert {
        mcp_args.push("--ca-cert".to_owned());
        mcp_args.push(ca_cert.display().to_string());
    }

    let mut env = BTreeMap::new();
    env.insert("PUMICE_AGENT_TOKEN", token_value);

    let entry = McpServerEntry {
        command: "pumice",
        args: mcp_args,
        env,
    };

    emit_mcp_config(ctx, args, &entry)
}

pub(crate) fn emit_mcp_config(
    ctx: &CommandContext,
    args: &McpConfigArgs,
    entry: &McpServerEntry,
) -> Result<ExitCode> {
    match args.client {
        McpClientKind::ClaudeCode | McpClientKind::Cursor | McpClientKind::Generic => {
            let payload = json!({
                "mcpServers": {
                    "pumice": entry,
                }
            });
            print_json(&payload)?;
        }
        McpClientKind::Codex => {
            let toml = render_codex_toml(entry);
            if ctx.json {
                let payload = json!({
                    "client": "codex",
                    "format": "toml",
                    "toml": toml,
                    "mcp_servers": {
                        "pumice": entry,
                    }
                });
                print_json(&payload)?;
            } else {
                print!("{toml}");
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn render_codex_toml(entry: &McpServerEntry) -> String {
    let args_list: Vec<String> = entry.args.iter().map(|a| toml_basic_string(a)).collect();
    let mut out = String::new();
    out.push_str("[mcp_servers.pumice]\n");
    out.push_str(&format!("command = {}\n", toml_basic_string(entry.command)));
    out.push_str(&format!("args = [{}]\n", args_list.join(", ")));
    out.push('\n');
    out.push_str("[mcp_servers.pumice.env]\n");
    for (k, v) in &entry.env {
        out.push_str(&format!("{k} = {}\n", toml_basic_string(v)));
    }
    out
}

fn toml_basic_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn resolve_default_remote_profile_from_project(
    remote_url: Option<&str>,
    remote_profile: Option<String>,
) -> Result<Option<String>> {
    if remote_url.is_some() || remote_profile.is_some() {
        return Ok(remote_profile);
    }
    Ok(load_project_config(None, false)?.and_then(|loaded| loaded.config.remote.profile))
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory, Parser};

    use super::*;
    use crate::commands::{Cli, Command};

    #[test]
    fn clap_tree_has_no_flag_conflicts() {
        Cli::command().debug_assert();
    }

    #[test]
    fn mcp_existing_flags_and_subcommand_parse_without_collision() {
        let local_agent =
            Cli::try_parse_from(["pumice", "mcp", "--profile", "agent", "--auto-start-daemon"])
                .unwrap();
        match local_agent.command {
            Command::Mcp(m) => {
                assert!(m.action.is_none());
                assert_eq!(m.profile, McpProfile::Agent);
                assert!(m.auto_start_daemon);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let remote_bridge = Cli::try_parse_from([
            "pumice",
            "mcp",
            "--remote-url",
            "https://kvm-host:8443",
            "--token",
            "tok",
            "--remote-profile",
            "home",
        ])
        .unwrap();
        match remote_bridge.command {
            Command::Mcp(m) => {
                assert!(m.action.is_none());
                assert_eq!(m.remote_url.as_deref(), Some("https://kvm-host:8443"));
                assert_eq!(m.token.as_deref(), Some("tok"));
                assert_eq!(m.remote_profile.as_deref(), Some("home"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let config_cmd = Cli::try_parse_from([
            "pumice",
            "mcp",
            "config",
            "--client",
            "codex",
            "--remote-url",
            "https://kvm-host:8443",
            "--ca-cert",
            "/etc/pumice/ca.pem",
            "--remote-profile",
            "home",
            "--inline-token",
        ])
        .unwrap();
        match config_cmd.command {
            Command::Mcp(m) => {
                assert_eq!(m.remote_url.as_deref(), Some("https://kvm-host:8443"));
                assert_eq!(m.ca_cert, Some(PathBuf::from("/etc/pumice/ca.pem")));
                assert_eq!(m.remote_profile.as_deref(), Some("home"));
                match m.action {
                    Some(McpAction::Config(c)) => {
                        assert_eq!(c.client, McpClientKind::Codex);
                        assert!(c.inline_token);
                    }
                    other => panic!("unexpected mcp action: {other:?}"),
                }
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Flag before `config` also parses identically, and `--profile` stays local to `mcp`
        // (never colliding on `mcp config`).
        let before_subcmd = Cli::try_parse_from([
            "pumice",
            "mcp",
            "--remote-url",
            "https://before.example:8443",
            "config",
            "--client",
            "cursor",
        ])
        .unwrap();
        match before_subcmd.command {
            Command::Mcp(m) => {
                assert_eq!(m.remote_url.as_deref(), Some("https://before.example:8443"));
                assert!(matches!(
                    m.action,
                    Some(McpAction::Config(McpConfigArgs {
                        client: McpClientKind::Cursor,
                        inline_token: false
                    }))
                ));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        assert!(
            Cli::try_parse_from(["pumice", "mcp", "config", "--profile", "agent"]).is_err(),
            "`--profile` must not leak into `mcp config`"
        );
    }

    #[test]
    fn renders_codex_toml_with_proper_escaping() {
        let mut env = std::collections::BTreeMap::new();
        env.insert("PUMICE_AGENT_TOKEN", "${PUMICE_AGENT_TOKEN}".to_owned());
        let entry = McpServerEntry {
            command: "pumice",
            args: vec![
                "mcp".to_owned(),
                "--remote-url".to_owned(),
                "https://kvm-host:8443".to_owned(),
                "--ca-cert".to_owned(),
                r#"C:\certs\"ca".pem"#.to_owned(),
            ],
            env,
        };
        let toml = render_codex_toml(&entry);
        assert!(toml.contains("[mcp_servers.pumice]\n"));
        assert!(toml.contains("command = \"pumice\"\n"));
        assert!(toml.contains(r#""C:\\certs\\\"ca\".pem""#));
        assert!(toml.contains("[mcp_servers.pumice.env]\n"));
        assert!(toml.contains("PUMICE_AGENT_TOKEN = \"${PUMICE_AGENT_TOKEN}\"\n"));
    }

    #[test]
    fn remote_url_or_explicit_profile_skips_project_config_fallback() {
        assert_eq!(
            resolve_default_remote_profile_from_project(Some("https://h:8443"), None).unwrap(),
            None
        );
        assert_eq!(
            resolve_default_remote_profile_from_project(None, Some("explicit".to_string()))
                .unwrap()
                .as_deref(),
            Some("explicit")
        );
    }

    #[test]
    fn mcp_hub_flags_and_config_subcommand_parse() {
        let parsed = Cli::try_parse_from([
            "pumice",
            "mcp",
            "--hub",
            "https://hub.example:8444",
            "--hub-token",
            "tok",
            "--label",
            "tier=dev",
            "--branch",
            "pr/1",
            "--ttl",
            "30m",
        ])
        .unwrap();
        match parsed.command {
            Command::Mcp(m) => {
                assert!(m.action.is_none());
                assert_eq!(m.hub.as_deref(), Some("https://hub.example:8444"));
                assert_eq!(m.hub_token.as_deref(), Some("tok"));
                assert_eq!(m.labels, vec![("tier".to_owned(), "dev".to_owned())]);
                assert_eq!(m.branch.as_deref(), Some("pr/1"));
                assert_eq!(m.ttl, Some(1800));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cfg_parsed = Cli::try_parse_from([
            "pumice",
            "mcp",
            "config",
            "--client",
            "codex",
            "--hub",
            "https://hub.example:8444",
            "--label",
            "tier=dev",
        ])
        .unwrap();
        match cfg_parsed.command {
            Command::Mcp(m) => {
                assert_eq!(m.hub.as_deref(), Some("https://hub.example:8444"));
                assert_eq!(m.labels, vec![("tier".to_owned(), "dev".to_owned())]);
                match m.action {
                    Some(McpAction::Config(c)) => assert_eq!(c.client, McpClientKind::Codex),
                    other => panic!("unexpected action: {other:?}"),
                }
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}

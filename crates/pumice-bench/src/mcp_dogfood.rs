//! Gate 6: Real `pumice mcp` stdio JSON-RPC 2.0 dogfood workflow with strict stdout hygiene check.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

#[derive(Debug, Serialize)]
pub(crate) struct Gate6Result {
    pub jsonrpc_stdout_lines: usize,
    pub non_json_stdout_lines: usize,
    pub steps_completed: usize,
    pub copied_out_verified: bool,
    pub passed: bool,
}

struct McpSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    jsonrpc_lines: usize,
    non_json_lines: usize,
}

impl McpSession {
    fn spawn(pumice_bin: &Path, socket_path: &Path) -> Result<Self> {
        let mut child = Command::new(pumice_bin)
            .args([
                "--socket",
                socket_path.to_str().context("non-UTF8 socket path")?,
                "mcp",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("failed to spawn {} mcp", pumice_bin.display()))?;

        let stdin = child.stdin.take().context("missing MCP stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("missing MCP stdout")?);
        Ok(Self {
            child,
            stdin,
            stdout,
            next_id: 1,
            jsonrpc_lines: 0,
            non_json_lines: 0,
        })
    }

    async fn send_notification(&mut self, method: &str, params: Value) -> Result<()> {
        let msg = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let mut bytes = serde_json::to_vec(&msg)?;
        bytes.push(b'\n');
        self.stdin.write_all(&bytes).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut bytes = serde_json::to_vec(&msg)?;
        bytes.push(b'\n');
        self.stdin.write_all(&bytes).await?;
        self.stdin.flush().await?;

        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(30), self.stdout.read_line(&mut line))
            .await
            .with_context(|| format!("timed out waiting for MCP response to {method}"))??;
        if n == 0 {
            bail!("pumice mcp closed stdout unexpectedly during {method}");
        }
        let parsed: Value = match serde_json::from_str::<Value>(line.trim_end()) {
            Ok(v) => {
                if v.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                    self.non_json_lines += 1;
                    bail!("stdout line missing jsonrpc=2.0: {line:?}");
                }
                self.jsonrpc_lines += 1;
                v
            }
            Err(err) => {
                self.non_json_lines += 1;
                bail!("non-JSON output on pumice mcp stdout ({err}): {line:?}");
            }
        };
        if parsed.get("id").and_then(Value::as_u64) != Some(id) {
            bail!("MCP response id mismatch: expected {id}, got {parsed}");
        }
        if let Some(err) = parsed.get("error") {
            bail!("MCP JSON-RPC error for {method}: {err}");
        }
        parsed
            .get("result")
            .cloned()
            .context("MCP response missing result")
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let result = self
            .request(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            bail!("MCP tool `{name}` returned isError=true: {result}");
        }
        result
            .get("structuredContent")
            .cloned()
            .context("MCP tool response missing structuredContent")
    }

    async fn finish(mut self) -> Result<(usize, usize)> {
        drop(self.stdin);
        let mut extra = String::new();
        while self.stdout.read_line(&mut extra).await? > 0 {
            let trimmed = extra.trim();
            if !trimmed.is_empty() {
                if serde_json::from_str::<Value>(trimmed).is_ok() {
                    self.jsonrpc_lines += 1;
                } else {
                    self.non_json_lines += 1;
                }
            }
            extra.clear();
        }
        let status = tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .context("timed out waiting for pumice mcp exit")??;
        if !status.success() {
            bail!("pumice mcp exited non-zero: {status}");
        }
        Ok((self.jsonrpc_lines, self.non_json_lines))
    }
}

/// Drive the full real `pumice mcp` dogfood loop:
/// `create -> cp in -> checkpoint -> fork -> run -> rollback -> retry -> cp out -> rm`.
pub(crate) async fn run_gate6_mcp_dogfood(
    pumice_bin: &Path,
    socket_path: &Path,
    work_root: &Path,
) -> Result<Gate6Result> {
    let mut mcp = McpSession::spawn(pumice_bin, socket_path)?;
    let mut steps = 0usize;

    let init = mcp
        .request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "pumice-bench", "version": "0.1.0" }
            }),
        )
        .await?;
    if init["serverInfo"]["name"] != "pumice" {
        bail!("unexpected MCP serverInfo: {init}");
    }
    mcp.send_notification("notifications/initialized", json!({}))
        .await?;
    let tools = mcp.request("tools/list", json!({})).await?;
    let tool_count = tools["tools"].as_array().map_or(0, Vec::len);
    if tool_count < 10 {
        bail!("expected >=10 MCP tools, got {tool_count}");
    }
    steps += 1;

    let created = mcp
        .call_tool(
            "sandbox_create",
            json!({
                "name": "mcp-base",
                "vcpus": 1,
                "mem_mib": 256,
                "labels": { "pumice.cold": "true" }
            }),
        )
        .await?;
    let base_id = created["sandbox"]["id"]
        .as_str()
        .context("missing base sandbox id")?
        .to_string();
    steps += 1;

    let host_in = work_root.join("mcp-input.txt");
    std::fs::write(&host_in, "mcp-baseline-v1\n")?;
    mcp.call_tool(
        "sandbox_copy_to",
        json!({
            "sandbox_id": base_id,
            "host_path": host_in.to_str().context("non-UTF8 host_in")?,
            "guest_path": "/workspace/input.txt"
        }),
    )
    .await?;
    steps += 1;

    let cp = mcp
        .call_tool(
            "checkpoint_create",
            json!({
                "sandbox_id": base_id,
                "name": "mcp-c0"
            }),
        )
        .await?;
    let cp_id = cp["checkpoint"]["id"]
        .as_str()
        .context("missing checkpoint id")?
        .to_string();
    steps += 1;

    let forked = mcp
        .call_tool(
            "sandbox_fork",
            json!({
                "checkpoint_id": cp_id,
                "name": "mcp-trial"
            }),
        )
        .await?;
    let trial_id = forked["sandbox"]["id"]
        .as_str()
        .context("missing forked sandbox id")?
        .to_string();
    steps += 1;

    let run1 = mcp
        .call_tool(
            "sandbox_run",
            json!({
                "sandbox_id": trial_id,
                "argv": ["/bin/sh", "-c", "cat /workspace/input.txt && printf 'corrupted\\n' > /workspace/input.txt && touch /tmp/bad-attempt"]
            }),
        )
        .await?;
    if run1["exit_code"].as_i64() != Some(0)
        || !run1["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("mcp-baseline-v1")
    {
        bail!("unexpected MCP trial run1: {run1}");
    }
    steps += 1;

    let rb = mcp
        .call_tool("sandbox_rollback", json!({ "sandbox_id": trial_id }))
        .await?;
    if rb["epoch_id"].as_u64().unwrap_or(0) == 0 {
        bail!("expected bumped epoch_id after MCP rollback: {rb}");
    }
    steps += 1;

    let run2 = mcp
        .call_tool(
            "sandbox_run",
            json!({
                "sandbox_id": trial_id,
                "argv": ["/bin/sh", "-c", "test ! -e /tmp/bad-attempt && grep -qx 'mcp-baseline-v1' /workspace/input.txt && printf 'mcp-verified-artifact\\n' > /workspace/output.txt && echo retry-ok"]
            }),
        )
        .await?;
    if run2["exit_code"].as_i64() != Some(0)
        || !run2["stdout"].as_str().unwrap_or("").contains("retry-ok")
    {
        bail!("unexpected MCP retry run2: {run2}");
    }
    steps += 1;

    let host_out = work_root.join("mcp-output.txt");
    mcp.call_tool(
        "sandbox_copy_from",
        json!({
            "sandbox_id": trial_id,
            "guest_path": "/workspace/output.txt",
            "host_path": host_out.to_str().context("non-UTF8 host_out")?
        }),
    )
    .await?;
    let copied_contents = std::fs::read_to_string(&host_out)?;
    let copied_out_verified = copied_contents.trim() == "mcp-verified-artifact";
    if !copied_out_verified {
        bail!("MCP cp-out content mismatch: {copied_contents:?}");
    }
    steps += 1;

    mcp.call_tool("sandbox_remove", json!({ "sandbox_id": trial_id }))
        .await?;
    mcp.call_tool("sandbox_remove", json!({ "sandbox_id": base_id }))
        .await?;
    mcp.call_tool("checkpoint_remove", json!({ "checkpoint_id": cp_id }))
        .await?;
    steps += 1;

    let (jsonrpc_stdout_lines, non_json_stdout_lines) = mcp.finish().await?;
    let passed = non_json_stdout_lines == 0 && copied_out_verified && steps == 10;

    Ok(Gate6Result {
        jsonrpc_stdout_lines,
        non_json_stdout_lines,
        steps_completed: steps,
        copied_out_verified,
        passed,
    })
}

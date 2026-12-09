#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use clap::Parser;
use common::MockServer;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::server::DaemonServer;
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyStart, ExecExit, ExecExitStatus, ExecStart, FLAG_EOF,
    FLAG_NONE, Frame, MsgType,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

struct McpHarness {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_lines: tokio::io::Lines<BufReader<ChildStdout>>,
    stderr: tokio::process::ChildStderr,
}

impl McpHarness {
    fn spawn(socket: &Path) -> Self {
        Self::spawn_with_env(socket, &[])
    }

    fn spawn_with_env(socket: &Path, envs: &[(&str, &Path)]) -> Self {
        let mut cmd = Command::new(pumice_bin());
        cmd.arg("--socket")
            .arg(socket)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn pumice mcp");

        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();

        Self {
            child,
            stdin: Some(stdin),
            stdout_lines: BufReader::new(stdout).lines(),
            stderr,
        }
    }

    async fn send(&mut self, msg: &Value) {
        let mut line = serde_json::to_string(msg).unwrap();
        line.push('\n');
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(line.as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let raw = self
            .stdout_lines
            .next_line()
            .await
            .expect("read stdout line")
            .expect("unexpected EOF on MCP stdout");
        let parsed: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("MCP stdout contamination! non-JSON line `{raw}`: {e}"));
        assert_eq!(
            parsed["jsonrpc"], "2.0",
            "every stdout line must be a JSON-RPC 2.0 frame: {raw}"
        );
        parsed
    }

    async fn call_tool(&mut self, id: u64, name: &str, arguments: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .await;
        let resp = self.recv().await;
        assert_eq!(resp["id"], id);
        assert!(resp.get("error").is_none(), "unexpected RPC error: {resp}");
        assert_eq!(
            resp["result"]["isError"], false,
            "tool `{name}` returned isError=true: {resp}"
        );
        resp["result"]["structuredContent"].clone()
    }

    async fn finish_and_check_clean(mut self) -> String {
        self.stdin.take();
        assert!(
            self.stdout_lines.next_line().await.unwrap().is_none(),
            "unexpected extra stdout output after closing stdin"
        );
        let status = self.child.wait().await.expect("wait pumice mcp");
        assert!(status.success(), "pumice mcp exited non-zero: {status}");
        let mut stderr_buf = String::new();
        self.stderr.read_to_string(&mut stderr_buf).await.unwrap();
        stderr_buf
    }
}

#[tokio::test]
async fn mcp_handshake_tools_list_and_strict_stdout_hygiene() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-harness", "version": "1.0" }
        }
    }))
    .await;
    let init = mcp.recv().await;
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "pumice");

    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .await;
    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/unknown_test_notice" }))
        .await;

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .await;
    let ping = mcp.recv().await;
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    assert_eq!(listed["id"], 3);
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "sandbox_capabilities",
        "sandbox_create",
        "sandbox_list",
        "sandbox_get",
        "sandbox_run",
        "sandbox_copy_to",
        "sandbox_copy_from",
        "sandbox_remove",
        "checkpoint_create",
        "checkpoint_list",
        "checkpoint_remove",
        "sandbox_fork",
        "sandbox_rollback",
        "workspace_snapshot",
        "workspace_branches",
        "workspace_fork",
        "workspace_remove",
        "workspace_diff",
        "workspace_push",
        "workspace_pull",
        "workspace_merge_back",
    ] {
        assert!(names.contains(expected), "missing MCP tool `{expected}`");
    }

    let caps = mcp.call_tool(4, "sandbox_capabilities", json!({})).await;
    assert_eq!(caps["daemon_version"], "0.1.0-mock");
    assert_eq!(caps["capabilities"]["in_place_rollback"], true);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 5, "method": "no/such/method" }))
        .await;
    let err_resp = mcp.recv().await;
    assert_eq!(err_resp["id"], 5);
    assert_eq!(err_resp["error"]["code"], -32601);

    let stderr = mcp.finish_and_check_clean().await;
    assert!(
        stderr.contains("unknown_test_notice"),
        "expected diagnostic on stderr, got: {stderr}"
    );
}

#[tokio::test]
async fn mcp_truncation_timeout_and_cancellation_propagation() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    let created = mcp
        .call_tool(1, "sandbox_create", json!({ "name": "limits-test" }))
        .await;
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

    let big = mcp
        .call_tool(
            2,
            "sandbox_run",
            json!({
                "sandbox_id": sb_id,
                "argv": ["big-output", "81920"]
            }),
        )
        .await;
    assert_eq!(big["exit_code"], 0);
    assert_eq!(big["truncated"], true);
    assert_eq!(big["stdout_truncated"], true);
    assert_eq!(big["stderr_truncated"], true);
    assert_eq!(big["stdout_total_bytes"], 81_920);
    assert_eq!(big["stderr_total_bytes"], 81_920);
    let stdout_str = big["stdout"].as_str().unwrap();
    assert!(stdout_str.starts_with("HEADOUT:"));
    assert!(stdout_str.ends_with(":TAILOUT"));
    assert!(stdout_str.contains("truncated"));

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {
            "name": "sandbox_run",
            "arguments": {
                "sandbox_id": sb_id,
                "argv": ["echo", "nope"],
                "timeout_ms": 0
            }
        }
    }))
    .await;
    let zero_timeout_resp = mcp.recv().await;
    assert_eq!(zero_timeout_resp["id"], 30);
    assert_eq!(zero_timeout_resp["result"]["isError"], true);
    assert!(
        zero_timeout_resp["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("timeout_ms")
    );

    let timed = mcp
        .call_tool(
            3,
            "sandbox_run",
            json!({
                "sandbox_id": sb_id,
                "argv": ["sleep", "10000"],
                "timeout_ms": 120
            }),
        )
        .await;
    assert_eq!(timed["status"], "TIMED_OUT");
    assert_eq!(timed["exit_code"], 124);
    server.state.wait_for_cancelled().await;
    let cancels_after_timeout = server.state.cancelled_runs.load(Ordering::SeqCst);
    assert!(cancels_after_timeout >= 1);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "sandbox_run",
            "arguments": {
                "sandbox_id": sb_id,
                "argv": ["sleep", "15000"],
                "timeout_ms": 30000
            }
        }
    }))
    .await;

    server.state.wait_for_active_run().await;
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 4, "reason": "user aborted" }
    }))
    .await;

    let cancelled_resp = mcp.recv().await;
    assert_eq!(cancelled_resp["id"], 4);
    let cancel_sc = &cancelled_resp["result"]["structuredContent"];
    assert_eq!(cancel_sc["status"], "CANCELLED");
    assert_eq!(cancel_sc["exit_code"], 130);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while server.state.cancelled_runs.load(Ordering::SeqCst) <= cancels_after_timeout {
        assert!(
            tokio::time::Instant::now() < deadline,
            "mock server did not observe cancellation from notifications/cancelled"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let _ = mcp.finish_and_check_clean().await;
}

#[tokio::test]
async fn mcp_full_dogfood_workflow_end_to_end() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let mut mcp = McpHarness::spawn(&server.socket_path);

    let base = mcp
        .call_tool(
            1,
            "sandbox_create",
            json!({ "name": "dogfood-base", "vcpus": 2, "mem_mib": 256, "cold": true }),
        )
        .await;
    let base_id = base["sandbox"]["id"].as_str().unwrap().to_string();

    let seed_host = tmp.path().join("seed.txt");
    fs::write(&seed_host, b"baseline-v1").unwrap();
    let up = mcp
        .call_tool(
            2,
            "sandbox_copy_to",
            json!({
                "sandbox_id": base_id,
                "host_path": seed_host.to_str().unwrap(),
                "guest_path": "/workspace/seed.txt"
            }),
        )
        .await;
    assert_eq!(up["bytes_transferred"], 11);

    let ckpt = mcp
        .call_tool(
            3,
            "checkpoint_create",
            json!({ "sandbox_id": base_id, "name": "baseline-c0" }),
        )
        .await;
    let ckpt_id = ckpt["checkpoint"]["id"].as_str().unwrap().to_string();

    let ckpt_list = mcp
        .call_tool(4, "checkpoint_list", json!({ "sandbox_id": base_id }))
        .await;
    assert_eq!(ckpt_list["checkpoints"].as_array().unwrap().len(), 1);

    let forked = mcp
        .call_tool(
            5,
            "sandbox_fork",
            json!({ "checkpoint_id": ckpt_id, "name": "worker-fork" }),
        )
        .await;
    let fork_id = forked["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(forked["sandbox"]["epoch_id"], 1);

    let sb_list = mcp
        .call_tool(
            6,
            "sandbox_list",
            json!({ "parent_checkpoint_id": ckpt_id }),
        )
        .await;
    assert_eq!(sb_list["sandboxes"].as_array().unwrap().len(), 1);
    let sb_get = mcp
        .call_tool(7, "sandbox_get", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(sb_get["id"], fork_id);

    let mutate = mcp
        .call_tool(
            8,
            "sandbox_run",
            json!({
                "sandbox_id": fork_id,
                "argv": ["write-file", "/workspace/dirty.txt", "bad-attempt"]
            }),
        )
        .await;
    assert_eq!(mutate["exit_code"], 0);

    let check_dirty = mcp
        .call_tool(
            9,
            "sandbox_run",
            json!({ "sandbox_id": fork_id, "argv": ["read-file", "/workspace/dirty.txt"] }),
        )
        .await;
    assert_eq!(check_dirty["exit_code"], 0);
    assert_eq!(check_dirty["stdout"], "bad-attempt");

    let rb = mcp
        .call_tool(10, "sandbox_rollback", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(rb["epoch_id"], 2);
    assert_eq!(rb["dirty_pages_discarded"], 128);

    let verify_wiped = mcp
        .call_tool(
            11,
            "sandbox_run",
            json!({ "sandbox_id": fork_id, "argv": ["read-file", "/workspace/dirty.txt"] }),
        )
        .await;
    assert_eq!(verify_wiped["exit_code"], 1);

    let write_good = mcp
        .call_tool(
            12,
            "sandbox_run",
            json!({
                "sandbox_id": fork_id,
                "argv": ["write-file", "/workspace/result.txt", "retry-succeeded"]
            }),
        )
        .await;
    assert_eq!(write_good["exit_code"], 0);

    let out_result = tmp.path().join("result.txt");
    let dl = mcp
        .call_tool(
            13,
            "sandbox_copy_from",
            json!({
                "sandbox_id": fork_id,
                "guest_path": "/workspace/result.txt",
                "host_path": out_result.to_str().unwrap()
            }),
        )
        .await;
    assert_eq!(dl["direction"], "from_sandbox");
    assert_eq!(fs::read_to_string(&out_result).unwrap(), "retry-succeeded");

    let out_seed = tmp.path().join("seed_out.txt");
    let _ = mcp
        .call_tool(
            14,
            "sandbox_copy_from",
            json!({
                "sandbox_id": fork_id,
                "guest_path": "/workspace/seed.txt",
                "host_path": out_seed.to_str().unwrap()
            }),
        )
        .await;
    assert_eq!(fs::read_to_string(&out_seed).unwrap(), "baseline-v1");

    let rm_fork = mcp
        .call_tool(15, "sandbox_remove", json!({ "sandbox_id": fork_id }))
        .await;
    assert_eq!(rm_fork["removed"], true);

    let rm_ckpt = mcp
        .call_tool(16, "checkpoint_remove", json!({ "checkpoint_id": ckpt_id }))
        .await;
    assert_eq!(rm_ckpt["removed"], true);

    let rm_base = mcp
        .call_tool(
            17,
            "sandbox_remove",
            json!({ "sandbox_id": base_id, "force": true }),
        )
        .await;
    assert_eq!(rm_base["removed"], true);

    let _ = mcp.finish_and_check_clean().await;
}

#[tokio::test]
async fn mcp_checkpoint_tree_recursive_remove_and_path_b_sandbox_options() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "sandbox_create",
            "arguments": {
                "env": { "OPENAI_API_KEY": "sk-must-never-pass" },
                "network": {
                    "enabled": true,
                    "secrets": [{
                        "name": "OPENAI_API_KEY",
                        "allowed_hosts": ["api.openai.com"],
                        "host_env_var": "HOST_OPENAI"
                    }]
                }
            }
        }
    }))
    .await;
    let bad_resp = mcp.recv().await;
    assert_eq!(bad_resp["result"]["isError"], true);

    let base = mcp
        .call_tool(
            2,
            "sandbox_create",
            json!({
                "name": "tree-base",
                "network": {
                    "enabled": true,
                    "allowed_hosts": ["api.openai.com:443"],
                    "deny_connect": true,
                    "secrets": [{
                        "name": "OPENAI_API_KEY",
                        "allowed_hosts": ["api.openai.com"],
                        "host_env_var": "HOST_OPENAI"
                    }]
                },
                "workspace": {
                    "branch": "main",
                    "mount_path": "/workspace"
                }
            }),
        )
        .await;
    let sb0 = base["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(base["sandbox"]["network"]["enabled"], true);
    assert_eq!(base["sandbox"]["workspace"]["branch"], "main");

    let c0 = mcp
        .call_tool(
            3,
            "checkpoint_create",
            json!({ "sandbox_id": sb0, "name": "c0" }),
        )
        .await["checkpoint"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sb1 = mcp
        .call_tool(
            4,
            "sandbox_fork",
            json!({
                "checkpoint_id": c0,
                "name": "fork-1",
                "network": { "enabled": true, "allowed_hosts": ["pypi.org:443"] }
            }),
        )
        .await["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c1 = mcp
        .call_tool(
            5,
            "checkpoint_create",
            json!({ "sandbox_id": sb1, "name": "c1" }),
        )
        .await["checkpoint"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sb2 = mcp
        .call_tool(
            6,
            "sandbox_fork",
            json!({ "checkpoint_id": c1, "name": "fork-2" }),
        )
        .await["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let c2 = mcp
        .call_tool(
            7,
            "checkpoint_create",
            json!({ "sandbox_id": sb2, "name": "c2" }),
        )
        .await["checkpoint"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sb3 = mcp
        .call_tool(
            8,
            "sandbox_fork",
            json!({ "checkpoint_id": c2, "name": "fork-3" }),
        )
        .await["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let listed = mcp
        .call_tool(
            9,
            "checkpoint_list",
            json!({ "ancestor_checkpoint_id": c0, "tree": true }),
        )
        .await;
    assert_eq!(listed["checkpoints"].as_array().unwrap().len(), 3);
    assert_eq!(listed["tree"][0]["checkpoint"]["id"], c0);
    assert_eq!(listed["tree"][0]["children"][0]["checkpoint"]["id"], c1);
    assert_eq!(
        listed["tree"][0]["children"][0]["children"][0]["checkpoint"]["id"],
        c2
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "checkpoint_remove",
            "arguments": { "checkpoint_id": c0, "recursive": true }
        }
    }))
    .await;
    let blocked = mcp.recv().await;
    assert_eq!(blocked["result"]["isError"], true);

    for sb in [&sb3, &sb2, &sb1, &sb0] {
        let _ = mcp
            .call_tool(
                11,
                "sandbox_remove",
                json!({ "sandbox_id": sb, "force": true }),
            )
            .await;
    }

    let removed = mcp
        .call_tool(
            12,
            "checkpoint_remove",
            json!({ "checkpoint_id": c0, "recursive": true }),
        )
        .await;
    assert_eq!(removed["removed"], true);
    assert_eq!(removed["removed_checkpoint_ids"], json!([c2, c1, c0]));

    let _ = mcp.finish_and_check_clean().await;
}

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some((frame, consumed)) = Frame::decode_stream(buf).unwrap() {
            buf.drain(..consumed);
            return Some(frame);
        }
        let n = conn.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_wire_frame(conn: &mut UnixStream, frame: Frame) {
    conn.write_all(&frame.encode().unwrap()).await.unwrap();
}

fn pack_dir_tar_gz(dir: &Path) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut enc);
        tar.append_dir_all(".", dir).unwrap();
        tar.finish().unwrap();
    }
    enc.finish().unwrap()
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
async fn mcp_workspace_end_to_end_real_daemon_and_64k_bounding() {
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--assets-dir",
        assets.to_str().unwrap(),
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ]);
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();
    let mgr = Arc::clone(&spawned.manager);

    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    run_git(&repo_dir, &["init", "-b", "main"]);
    run_git(&repo_dir, &["config", "user.name", "MCP Tester"]);
    run_git(&repo_dir, &["config", "user.email", "mcp@example.com"]);
    fs::write(
        repo_dir.join("main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    run_git(&repo_dir, &["add", "."]);
    run_git(&repo_dir, &["commit", "-m", "init"]);

    let ctrl_sock = tmp.path().join("mcp-guest.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();
    let guest_root = tmp.path().join("guest-ws");
    fs::create_dir_all(&guest_root).unwrap();
    let guest_root_task = guest_root.clone();
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut copy_buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::CopyStart => {
                    let start = CopyStart::decode(&frame.payload).unwrap();
                    match start.direction {
                        CopyDirection::HostToGuest => {
                            copy_buf.clear();
                            let ack = CopyAck {
                                initial_credit: 1024 * 1024,
                                accepted_size: 0,
                                mode: 0o755,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        CopyDirection::GuestToHost => {
                            let payload = pack_dir_tar_gz(&guest_root_task);
                            let ack = CopyAck {
                                initial_credit: 1024 * 1024,
                                accepted_size: payload.len() as u64,
                                mode: 0o755,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                            write_wire_frame(
                                &mut conn,
                                Frame::new(
                                    MsgType::CopyChunk,
                                    FLAG_EOF,
                                    ep,
                                    req_id,
                                    payload.clone(),
                                )
                                .unwrap(),
                            )
                            .await;
                            let done = CopyDone {
                                bytes_transferred: payload.len() as u64,
                                files_transferred: 1,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                    }
                }
                MsgType::CopyChunk => {
                    copy_buf.extend_from_slice(&frame.payload);
                    if frame.header.is_eof() {
                        let dec = GzDecoder::new(copy_buf.as_slice());
                        let mut archive = tar::Archive::new(dec);
                        archive.unpack(&guest_root_task).unwrap();
                        let done = CopyDone {
                            bytes_transferred: copy_buf.len() as u64,
                            files_transferred: 1,
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                .unwrap(),
                        )
                        .await;
                    }
                }
                MsgType::ExecStart => {
                    let _ = ExecStart::decode(&frame.payload).unwrap();
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
                    )
                    .await;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStderr, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
                    )
                    .await;
                    let exit = ExecExit {
                        exit_code: 0,
                        signal: 0,
                        status: ExecExitStatus::Exited,
                        duration_ms: 1,
                        error_message: String::new(),
                    };
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecExit,
                            FLAG_NONE,
                            ep,
                            req_id,
                            exit.encode().unwrap(),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-mcp-ws".into(), String::new(), None, Some(console))
        .unwrap();

    let mut mcp = McpHarness::spawn(&sock);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 100,
        "method": "tools/call",
        "params": {
            "name": "workspace_snapshot",
            "arguments": { "host_path": "", "branch": "empty-bad" }
        }
    }))
    .await;
    let bad_snap = mcp.recv().await;
    assert_eq!(bad_snap["result"]["isError"], true);

    let snap = mcp
        .call_tool(
            1,
            "workspace_snapshot",
            json!({
                "host_path": repo_dir.to_str().unwrap(),
                "branch": "main",
                "message": "init",
                "git_repo": true
            }),
        )
        .await;
    assert_eq!(snap["branch"], "main");
    assert_eq!(snap["file_count"], 1);
    assert_eq!(snap["git_branch"], "main");

    let forked = mcp
        .call_tool(
            2,
            "workspace_fork",
            json!({ "source_branch": "main", "new_branch": "agent-mcp" }),
        )
        .await;
    assert_eq!(forked["branch"]["name"], "agent-mcp");

    let branches = mcp.call_tool(3, "workspace_branches", json!({})).await;
    assert_eq!(branches["branches"].as_array().unwrap().len(), 2);

    let push = mcp
        .call_tool(
            4,
            "workspace_push",
            json!({ "sandbox_id": "sb-mcp-ws", "branch": "agent-mcp" }),
        )
        .await;
    assert_eq!(push["incremental"], false);
    assert_eq!(push["written_entries"], 1);
    assert!(guest_root.join("main.rs").is_file());

    let big_content = "line-of-agent-output\n".repeat(4_500);
    fs::write(guest_root.join("big_output.txt"), &big_content).unwrap();
    fs::write(guest_root.join("lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();

    let pull = mcp
        .call_tool(
            5,
            "workspace_pull",
            json!({
                "sandbox_id": "sb-mcp-ws",
                "branch": "agent-mcp",
                "message": "guest output"
            }),
        )
        .await;
    assert_eq!(pull["file_count"], 3);

    let diff = mcp
        .call_tool(
            6,
            "workspace_diff",
            json!({
                "base_ref": "main",
                "target_ref": "agent-mcp",
                "include_patch": true
            }),
        )
        .await;
    assert_eq!(diff["stats"]["added"], 2);
    assert_eq!(diff["patch_truncated"], true);
    assert_eq!(diff["truncated"], true);
    assert!(diff["patch_total_bytes"].as_u64().unwrap() > 65_536);
    assert!(
        diff["unified_patch"]
            .as_str()
            .unwrap()
            .contains("truncated")
    );

    let diff_zero = mcp
        .call_tool(
            60,
            "workspace_diff",
            json!({
                "base_ref": "main",
                "target_ref": "agent-mcp",
                "include_patch": true,
                "max_output_bytes": 0
            }),
        )
        .await;
    assert_eq!(diff_zero["entries"].as_array().unwrap().len(), 0);
    assert_eq!(diff_zero["entries_total"], 2);
    assert_eq!(diff_zero["entries_truncated"], true);
    assert_eq!(diff_zero["patch_truncated"], true);
    assert_eq!(diff_zero["truncated"], true);

    let dry = mcp
        .call_tool(
            7,
            "workspace_merge_back",
            json!({
                "target_ref": "agent-mcp",
                "host_dir": repo_dir.to_str().unwrap(),
                "dry_run": true
            }),
        )
        .await;
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["patch_truncated"], true);
    assert_eq!(dry["drift_truncated"], false);

    let drift_dir = tmp.path().join("drift-host");
    fs::create_dir_all(&drift_dir).unwrap();
    fs::write(
        drift_dir.join("main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    fs::write(drift_dir.join("untracked_host_edit.txt"), "drift\n").unwrap();
    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "tools/call",
        "params": {
            "name": "workspace_merge_back",
            "arguments": {
                "base_ref": "main",
                "target_ref": "agent-mcp",
                "host_dir": drift_dir.to_str().unwrap(),
                "drift_policy": "fail_on_any_drift"
            }
        }
    }))
    .await;
    let drift_err = mcp.recv().await;
    assert_eq!(drift_err["result"]["isError"], true);

    fs::write(drift_dir.join("lib.rs"), "pub fn ok() -> bool { false }\n").unwrap();
    let drift_dry = mcp
        .call_tool(
            71,
            "workspace_merge_back",
            json!({
                "base_ref": "main",
                "target_ref": "agent-mcp",
                "host_dir": drift_dir.to_str().unwrap(),
                "dry_run": true,
                "drift_policy": "fail_on_conflict",
                "max_output_bytes": 10
            }),
        )
        .await;
    assert_eq!(drift_dry["applied"], false);
    assert_eq!(drift_dry["conflicting_drift_total"], 1);
    assert_eq!(drift_dry["non_conflicting_drift_total"], 1);
    assert_eq!(drift_dry["drift_truncated"], true);
    assert_eq!(drift_dry["truncated"], true);

    let merged = mcp
        .call_tool(
            8,
            "workspace_merge_back",
            json!({
                "base_ref": "main",
                "target_ref": "agent-mcp",
                "host_dir": repo_dir.to_str().unwrap(),
                "git_mode": "new_branch",
                "git_branch": "pumice/mcp-review",
                "commit_message": "merge via mcp"
            }),
        )
        .await;
    assert_eq!(merged["applied"], true);
    assert_eq!(merged["git_branch"], "pumice/mcp-review");
    assert_eq!(
        run_git(&repo_dir, &["show", "pumice/mcp-review:lib.rs"]),
        "pub fn ok() -> bool { true }\n"
    );

    let rm = mcp
        .call_tool(9, "workspace_remove", json!({ "branch": "agent-mcp" }))
        .await;
    assert_eq!(rm["branch"], "agent-mcp");
    assert_eq!(rm["deleted"], true);

    let _ = mcp.finish_and_check_clean().await;
    drop(mgr);
    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
    mock_guest.abort();
}

#[tokio::test]
async fn mcp_wave3_tls_mitm_and_disk_tools_end_to_end() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "pumice_disk_create",
        "pumice_disk_get",
        "pumice_disk_list",
        "pumice_disk_delete",
        "pumice_disk_snapshot",
        "pumice_disk_clone",
        "pumice_disk_rollback",
    ] {
        assert!(names.contains(expected), "missing MCP tool `{expected}`");
    }

    let created_disk = mcp
        .call_tool(
            2,
            "pumice_disk_create",
            json!({
                "id": "mcp-disk-1",
                "size_bytes": 536_870_912_u64,
                "label": "mcp-work"
            }),
        )
        .await;
    assert_eq!(created_disk["disk"]["id"], "mcp-disk-1");
    assert_eq!(created_disk["disk"]["logical_bytes"], 536_870_912_u64);

    let snap = mcp
        .call_tool(
            3,
            "pumice_disk_snapshot",
            json!({ "disk_id": "mcp-disk-1", "snapshot_id": "snap-0" }),
        )
        .await;
    assert_eq!(snap["snapshot_id"], "snap-0");
    assert_eq!(snap["clone_method"], "REFLINK");

    let cloned = mcp
        .call_tool(
            4,
            "pumice_disk_clone",
            json!({
                "source_disk_id": "mcp-disk-1",
                "source_snapshot_id": "snap-0",
                "new_disk_id": "mcp-disk-clone"
            }),
        )
        .await;
    assert_eq!(cloned["disk"]["id"], "mcp-disk-clone");

    let got = mcp
        .call_tool(5, "pumice_disk_get", json!({ "disk_id": "mcp-disk-1" }))
        .await;
    assert_eq!(got["snapshots"], json!(["snap-0"]));

    let listed_disks = mcp.call_tool(6, "pumice_disk_list", json!({})).await;
    assert_eq!(listed_disks["disks"].as_array().unwrap().len(), 2);

    let rolled = mcp
        .call_tool(
            7,
            "pumice_disk_rollback",
            json!({ "disk_id": "mcp-disk-1", "snapshot_id": "snap-0" }),
        )
        .await;
    assert_eq!(rolled["disk"]["id"], "mcp-disk-1");

    let sb = mcp
        .call_tool(
            8,
            "sandbox_create",
            json!({
                "name": "mcp-wave3-sb",
                "network": {
                    "enabled": true,
                    "allowed_hosts": ["api.openai.com:443"],
                    "upstream_tls_mode": "matched",
                    "upstream_tls_hosts": ["api.openai.com"],
                    "enable_mitm": true,
                    "mitm_hosts": ["api.openai.com:443"],
                    "mitm_ca_guest_path": "/etc/ssl/pumice-mitm.crt"
                },
                "disk": {
                    "disk_id": "mcp-disk-1",
                    "mount_path": "/mnt/work",
                    "read_only": false
                }
            }),
        )
        .await;
    let sb_id = sb["sandbox"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        sb["sandbox"]["network"]["upstream_tls_mode"],
        "MATCHED_HOSTS"
    );
    assert_eq!(sb["sandbox"]["network"]["mitm_enabled"], true);
    assert_eq!(
        sb["sandbox"]["network"]["mitm_ca_guest_path"],
        "/etc/ssl/pumice-mitm.crt"
    );
    assert_eq!(sb["sandbox"]["disk"]["disk_id"], "mcp-disk-1");
    assert_eq!(sb["sandbox"]["disk"]["mount_path"], "/mnt/work");
    assert_eq!(sb["sandbox"]["disk"]["read_only"], false);

    let cp = mcp
        .call_tool(9, "checkpoint_create", json!({ "sandbox_id": sb_id }))
        .await;
    let cp_id = cp["checkpoint"]["id"].as_str().unwrap().to_string();

    let forked = mcp
        .call_tool(
            10,
            "sandbox_fork",
            json!({
                "checkpoint_id": cp_id,
                "network": {
                    "enabled": true,
                    "allowed_hosts": ["api.anthropic.com:443"],
                    "upstream_tls_mode": "all"
                },
                "disk": {
                    "disk_id": "mcp-disk-clone",
                    "mount_path": "/mnt/ro",
                    "read_only": true
                }
            }),
        )
        .await;
    assert_eq!(
        forked["sandbox"]["network"]["upstream_tls_mode"],
        "ALL_ALLOWLISTED"
    );
    assert_eq!(forked["sandbox"]["disk"]["disk_id"], "mcp-disk-clone");
    assert_eq!(forked["sandbox"]["disk"]["read_only"], true);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "pumice_disk_delete",
            "arguments": { "disk_id": "mcp-disk-1" }
        }
    }))
    .await;
    let attached_err = mcp.recv().await;
    assert_eq!(attached_err["result"]["isError"], true);

    let _ = mcp
        .call_tool(
            12,
            "sandbox_remove",
            json!({ "sandbox_id": sb_id, "force": true }),
        )
        .await;
    let del = mcp
        .call_tool(13, "pumice_disk_delete", json!({ "disk_id": "mcp-disk-1" }))
        .await;
    assert_eq!(del["deleted"], true);

    let _ = mcp.finish_and_check_clean().await;
}

#[tokio::test]
async fn mcp_v03_image_cas_and_pty_session_tools_end_to_end() {
    use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
    use pumice_proto::v1::{
        PtyConfig, RunCommandRequest, RunInteractiveRequest, run_interactive_request,
    };
    use tokio::sync::mpsc;
    use tokio_stream::StreamExt;
    use tokio_stream::wrappers::ReceiverStream;

    let server = MockServer::start().await;
    let tmp = TempDir::new().unwrap();
    let images_dir = tmp.path().join("images");
    fs::create_dir_all(&images_dir).unwrap();

    let cas_dir = pumice_cli::image_build::resolve_image_cas_dir(&images_dir);
    let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
    let shared = vec![0x11u8; 4096];
    let only_v1 = vec![0x22u8; 4096];
    let only_v2 = vec![0x33u8; 4096];
    for (name, extra) in [("img-v1", &only_v1), ("img-v2", &only_v2)] {
        let dir = images_dir.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("rootfs.erofs"),
            [shared.as_slice(), extra.as_slice()].concat(),
        )
        .unwrap();
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&json!({
                "asset_version": "oci-v1",
                "assets": {
                    "vmlinux": { "filename": "vmlinux", "sha256": "aaa" },
                    "rootfs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 8192, "sha256": "bbb" }
                },
                "image_config": {
                    "name": name,
                    "source_ref": format!("demo/{name}:latest"),
                    "working_dir": "/app"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let tree = tmp.path().join(format!("tree-{name}"));
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("shared.bin"), &shared).unwrap();
        fs::write(tree.join("unique.bin"), extra).unwrap();
        store
            .import_rootfs_dir(name, "erofs", Some(&dir), &tree)
            .unwrap();
    }

    let mut mcp = McpHarness::spawn(&server.socket_path);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let names: HashSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in [
        "pumice_image_list",
        "pumice_image_inspect",
        "pumice_image_rm",
        "pumice_image_gc",
        "pumice_pty_session_list",
        "pumice_pty_session_close",
    ] {
        assert!(names.contains(expected), "missing MCP tool `{expected}`");
    }

    let img_ls = mcp
        .call_tool(2, "pumice_image_list", json!({ "images_dir": images_dir }))
        .await;
    assert_eq!(img_ls["images"].as_array().unwrap().len(), 2);

    let img_inspect = mcp
        .call_tool(
            3,
            "pumice_image_inspect",
            json!({ "name": "img-v2", "images_dir": images_dir }),
        )
        .await;
    assert_eq!(img_inspect["name"], "img-v2");
    assert_eq!(img_inspect["rootfs_fs"], "erofs");
    assert_eq!(img_inspect["cas"]["dedup_bytes_saved"], 4096);

    let img_rm = mcp
        .call_tool(
            4,
            "pumice_image_rm",
            json!({ "name": "img-v1", "images_dir": images_dir }),
        )
        .await;
    assert_eq!(img_rm["removed"], true);

    let img_gc = mcp
        .call_tool(5, "pumice_image_gc", json!({ "images_dir": images_dir }))
        .await;
    assert_eq!(img_gc["removed_blobs"], 1);
    assert_eq!(img_gc["reclaimed_bytes"], 4096);
    assert_eq!(img_gc["remaining_images"], 1);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "pumice_image_inspect",
            "arguments": { "name": "../bad", "images_dir": images_dir }
        }
    }))
    .await;
    let bad_img = mcp.recv().await;
    assert_eq!(bad_img["result"]["isError"], true);

    let sb = mcp
        .call_tool(7, "sandbox_create", json!({ "name": "mcp-pty-sb" }))
        .await;
    let sb_id = sb["sandbox"]["id"].as_str().unwrap().to_string();

    let sock = server.socket_path.clone();
    let endpoint = tonic::transport::Endpoint::try_from("http://[::]:50051").unwrap();
    let channel = endpoint
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let p = sock.clone();
            async move {
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(UnixStream::connect(p).await?))
            }
        }))
        .await
        .unwrap();
    let mut rpc = SandboxServiceClient::new(channel);
    let (tx, rx) = mpsc::channel::<RunInteractiveRequest>(8);
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sb_id.clone(),
            argv: vec!["echo-pty".into()],
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                session_id: "mcp-dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 0,
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut stream = rpc
        .run_interactive(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    let first_ev = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(first_ev.event.is_some());
    drop(stream);
    drop(tx);

    let mut listed_sessions = Value::Null;
    for _ in 0..30 {
        listed_sessions = mcp
            .call_tool(8, "pumice_pty_session_list", json!({ "sandbox_id": sb_id }))
            .await;
        if listed_sessions["sessions"]
            .as_array()
            .is_some_and(|a| !a.is_empty() && a[0]["state"] == "DETACHED")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let arr = listed_sessions["sessions"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["session_id"], "mcp-dev");
    assert_eq!(arr[0]["state"], "DETACHED");

    let closed = mcp
        .call_tool(
            9,
            "pumice_pty_session_close",
            json!({ "sandbox_id": sb_id, "session_id": "mcp-dev", "signal": 15 }),
        )
        .await;
    assert_eq!(closed["sandbox_id"], sb_id);
    assert_eq!(closed["session_id"], "mcp-dev");
    assert_eq!(closed["closed"], true);

    let after_close = mcp
        .call_tool(
            10,
            "pumice_pty_session_list",
            json!({ "sandbox_id": sb_id }),
        )
        .await;
    assert_eq!(after_close["sessions"].as_array().unwrap().len(), 0);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "pumice_image_gc",
            "arguments": { "image_dir": images_dir }
        }
    }))
    .await;
    let bad_prop = mcp.recv().await;
    assert_eq!(bad_prop["result"]["isError"], true);

    let _ = mcp.finish_and_check_clean().await;

    let mut mcp_env = McpHarness::spawn_with_env(
        &server.socket_path,
        &[("PUMICE_IMAGES_DIR", images_dir.as_path())],
    );
    let env_ls = mcp_env.call_tool(1, "pumice_image_list", json!({})).await;
    assert_eq!(env_ls["images_dir"], images_dir.display().to_string());
    let env_imgs = env_ls["images"].as_array().unwrap();
    assert_eq!(env_imgs.len(), 1);
    assert_eq!(env_imgs[0]["name"], "img-v2");

    let env_inspect = mcp_env
        .call_tool(2, "pumice_image_inspect", json!({ "name": "img-v2" }))
        .await;
    assert_eq!(env_inspect["name"], "img-v2");

    let env_rm = mcp_env
        .call_tool(3, "pumice_image_rm", json!({ "name": "img-v2" }))
        .await;
    assert_eq!(env_rm["removed"], true);

    let env_gc = mcp_env.call_tool(4, "pumice_image_gc", json!({})).await;
    assert_eq!(env_gc["remaining_images"], 0);
    assert_eq!(env_gc["remaining_blobs"], 0);

    let _ = mcp_env.finish_and_check_clean().await;
}

#[tokio::test]
async fn mcp_v03_hot_reload_network_and_reload_secrets_end_to_end() {
    let server = MockServer::start().await;
    let mut mcp = McpHarness::spawn(&server.socket_path);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let by_name: std::collections::HashMap<&str, &Value> = tools
        .iter()
        .map(|t| (t["name"].as_str().unwrap(), t))
        .collect();
    for expected in ["sandbox_update_network", "sandbox_reload_secrets"] {
        let tool = by_name
            .get(expected)
            .unwrap_or_else(|| panic!("missing MCP tool `{expected}`"));
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }

    let sb = mcp
        .call_tool(2, "sandbox_create", json!({ "name": "mcp-hot-reload" }))
        .await;
    let sb_id = sb["sandbox"]["id"].as_str().unwrap().to_string();
    assert!(sb["sandbox"].get("network").is_none());

    let enabled = mcp
        .call_tool(
            3,
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": {
                    "enabled": true,
                    "allowed_hosts": ["api.openai.com:443"],
                    "upstream_tls_mode": "matched",
                    "upstream_tls_hosts": ["api.openai.com"],
                    "enable_mitm": true,
                    "mitm_hosts": ["api.openai.com:443"],
                    "mitm_ca_guest_path": "/etc/ssl/pumice-mitm.crt",
                    "secrets": [{
                        "name": "OPENAI_API_KEY",
                        "allowed_hosts": ["api.openai.com"],
                        "host_env_var": "HOST_OPENAI_KEY"
                    }]
                }
            }),
        )
        .await;
    assert_eq!(enabled["network"]["enabled"], true);
    assert_eq!(
        enabled["network"]["allowed_hosts"],
        json!(["api.openai.com:443"])
    );
    assert_eq!(
        enabled["network"]["secret_names"],
        json!(["OPENAI_API_KEY"])
    );
    assert_eq!(enabled["network"]["upstream_tls_mode"], "MATCHED_HOSTS");
    assert_eq!(enabled["network"]["mitm_enabled"], true);
    assert_eq!(enabled["sandbox"]["network"]["enabled"], true);

    let reloaded_inplace = mcp
        .call_tool(4, "sandbox_reload_secrets", json!({ "sandbox_id": sb_id }))
        .await;
    assert_eq!(
        reloaded_inplace["reloaded_secret_names"],
        json!(["OPENAI_API_KEY"])
    );
    assert_eq!(
        reloaded_inplace["network"]["secret_names"],
        json!(["OPENAI_API_KEY"])
    );

    let reloaded_replace = mcp
        .call_tool(
            5,
            "sandbox_reload_secrets",
            json!({
                "sandbox_id": sb_id,
                "secrets": [{
                    "name": "ANTHROPIC_API_KEY",
                    "allowed_hosts": ["api.anthropic.com"],
                    "host_env_var": "HOST_ANTHROPIC_KEY",
                    "inject_body": true
                }]
            }),
        )
        .await;
    assert_eq!(
        reloaded_replace["reloaded_secret_names"],
        json!(["ANTHROPIC_API_KEY"])
    );
    assert_eq!(
        reloaded_replace["network"]["secret_names"],
        json!(["ANTHROPIC_API_KEY"])
    );
    assert!(
        reloaded_replace["network"]["secret_placeholders"]["ANTHROPIC_API_KEY"]
            .as_str()
            .unwrap()
            .starts_with("pumice_secret_")
    );

    let rpcs_before_bad = server
        .state
        .total_rpcs
        .load(std::sync::atomic::Ordering::Relaxed);
    let bad_calls = [
        (
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": { "enabled": false },
                "unexpected_top": true
            }),
        ),
        (
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": { "enabled": true, "unexpected_net_key": 1 }
            }),
        ),
        (
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": {
                    "enabled": true,
                    "secrets": [{
                        "name": "K",
                        "allowed_hosts": ["api.example.com"],
                        "host_env_var": "V",
                        "unexpected_secret_key": 1
                    }]
                }
            }),
        ),
        (
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": { "enabled": false, "allowed_hosts": ["api.openai.com"] }
            }),
        ),
        (
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": { "enabled": true, "upstream_tls_mode": "matched" }
            }),
        ),
        (
            "sandbox_reload_secrets",
            json!({
                "sandbox_id": sb_id,
                "unexpected_top": 1
            }),
        ),
        (
            "sandbox_reload_secrets",
            json!({
                "sandbox_id": sb_id,
                "secrets": [{
                    "name": "K",
                    "allowed_hosts": ["api.example.com"],
                    "host_env_var": "V",
                    "unexpected_secret_key": true
                }]
            }),
        ),
        (
            "sandbox_reload_secrets",
            json!({
                "sandbox_id": sb_id,
                "secrets": [{
                    "name": "HTTP_PROXY",
                    "allowed_hosts": ["api.example.com"],
                    "host_env_var": "V"
                }]
            }),
        ),
        (
            "sandbox_reload_secrets",
            json!({
                "sandbox_id": sb_id,
                "secrets": [
                    { "name": "DUP", "allowed_hosts": ["a.example.com"], "host_env_var": "V1" },
                    { "name": "DUP", "allowed_hosts": ["b.example.com"], "host_env_var": "V2" }
                ]
            }),
        ),
    ];
    for (idx, (tool_name, arguments)) in bad_calls.into_iter().enumerate() {
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": 100 + idx,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments
            }
        }))
        .await;
        let err_resp = mcp.recv().await;
        assert_eq!(
            err_resp["result"]["isError"], true,
            "expected isError=true for {tool_name} case {idx}: {err_resp}"
        );
    }
    assert_eq!(
        server
            .state
            .total_rpcs
            .load(std::sync::atomic::Ordering::Relaxed),
        rpcs_before_bad,
        "client-side MCP validation failures must not issue RPCs"
    );

    let disabled = mcp
        .call_tool(
            200,
            "sandbox_update_network",
            json!({
                "sandbox_id": sb_id,
                "network": { "enabled": false }
            }),
        )
        .await;
    assert!(disabled["network"].is_null());
    assert!(disabled["sandbox"].get("network").is_none());

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 201,
        "method": "tools/call",
        "params": {
            "name": "sandbox_reload_secrets",
            "arguments": { "sandbox_id": sb_id }
        }
    }))
    .await;
    let disabled_reload = mcp.recv().await;
    assert_eq!(disabled_reload["result"]["isError"], true);

    let _ = mcp.finish_and_check_clean().await;
}

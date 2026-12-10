#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use common::MockServer;
use pumice_cas::{BranchName, IngestOptions};
use pumice_cli::remote_http::RemoteHttpClient;
use pumice_cli::remote_sync::{remote_pull, remote_push};
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::server::DaemonServer;
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyStart, ErrorCode, ErrorPayload, ExecExit, ExecExitStatus,
    ExecStart, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider as aws_lc_default_provider;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, oneshot};
use tokio_rustls::TlsAcceptor;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

fn make_daemon_config(tmp: &TempDir) -> DaemonConfig {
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
    DaemonConfig::from_cli(cli)
}

async fn spawn_gateway(
    tmp: &TempDir,
    operator_token: &str,
) -> (
    SocketAddr,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bound = DaemonServer::bind(make_daemon_config(tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(operator_token.to_owned()),
        false,
        None,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        drop(bound);
        server
            .serve_with_shutdown(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, mgr, tx, join)
}

async fn send_gateway_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let payload = body.map(|v| serde_json::to_vec(&v).unwrap());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(ref bytes) = payload {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(ref bytes) = payload {
        stream.write_all(bytes).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).unwrap();
    let status = hdr_str
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body_bytes = &raw[hdr_end + 4..];
    let val = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0u8; 4096];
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

#[derive(Clone)]
struct StoredFile {
    bytes: Vec<u8>,
    mode: u32,
}

async fn spawn_mock_guest_console(sock_path: &Path) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(sock_path).unwrap();
    let files: Arc<Mutex<HashMap<String, StoredFile>>> = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(async move {
        let Ok((mut conn, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut uploads: HashMap<u64, (CopyStart, Vec<u8>)> = HashMap::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let req = ExecStart::decode(&frame.payload).unwrap();
                    let out = format!("exec:{}", req.argv.join(" "));
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStdout, FLAG_NONE, ep, req_id, out.into_bytes())
                            .unwrap(),
                    )
                    .await;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                    )
                    .await;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::ExecStderr, FLAG_EOF, ep, req_id, vec![]).unwrap(),
                    )
                    .await;
                    let exit = ExecExit {
                        exit_code: 0,
                        signal: 0,
                        status: ExecExitStatus::Exited,
                        duration_ms: 4,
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
                MsgType::CopyStart => {
                    let start = CopyStart::decode(&frame.payload).unwrap();
                    match start.direction {
                        CopyDirection::HostToGuest => {
                            let ack = CopyAck {
                                initial_credit: 256 * 1024,
                                accepted_size: 0,
                                mode: 0,
                            };
                            uploads.insert(req_id, (start, Vec::new()));
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        CopyDirection::GuestToHost => {
                            let found = files.lock().await.get(&start.guest_path).cloned();
                            let Some(entry) = found else {
                                let err = ErrorPayload {
                                    code: ErrorCode::NotFound,
                                    message: "not found".to_owned(),
                                };
                                write_wire_frame(
                                    &mut conn,
                                    Frame::new(
                                        MsgType::Error,
                                        FLAG_NONE,
                                        ep,
                                        req_id,
                                        err.encode().unwrap(),
                                    )
                                    .unwrap(),
                                )
                                .await;
                                continue;
                            };
                            let ack = CopyAck {
                                initial_credit: 0,
                                accepted_size: entry.bytes.len() as u64,
                                mode: entry.mode,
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
                                    FLAG_NONE,
                                    ep,
                                    req_id,
                                    entry.bytes.clone(),
                                )
                                .unwrap(),
                            )
                            .await;
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyChunk, FLAG_EOF, ep, req_id, vec![])
                                    .unwrap(),
                            )
                            .await;
                            let done = CopyDone {
                                bytes_transferred: entry.bytes.len() as u64,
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
                    if let Some((_start, data)) = uploads.get_mut(&req_id) {
                        data.extend_from_slice(&frame.payload);
                        if (frame.header.flags & FLAG_EOF) != 0 {
                            let (start, data) = uploads.remove(&req_id).unwrap();
                            let bytes_len = data.len() as u64;
                            files.lock().await.insert(
                                start.guest_path,
                                StoredFile {
                                    bytes: data,
                                    mode: if start.mode == 0 { 0o644 } else { start.mode },
                                },
                            );
                            let done = CopyDone {
                                bytes_transferred: bytes_len,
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
                _ => {}
            }
        }
    })
}

struct McpProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout_lines: tokio::io::Lines<BufReader<ChildStdout>>,
    stderr: tokio::process::ChildStderr,
}

impl McpProcess {
    fn spawn(args: &[&str]) -> Self {
        let mut child = Command::new(pumice_bin())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice mcp");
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
        let line = serde_json::to_string(msg).unwrap();
        self.send_raw_line(&line).await;
    }

    async fn send_raw_line(&mut self, raw: &str) {
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin.write_all(raw.as_bytes()).await.unwrap();
        stdin.write_all(b"\n").await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(10), self.stdout_lines.next_line())
            .await
            .expect("timed out waiting for MCP stdout frame")
            .expect("stdout read failed")
            .expect("unexpected stdout EOF");
        serde_json::from_str(&line)
            .unwrap_or_else(|err| panic!("stdout emitted non-JSON line ({err}): {line}"))
    }

    async fn finish(mut self) -> (i32, String) {
        drop(self.stdin.take());
        let rem = self.stdout_lines.next_line().await.unwrap();
        assert!(rem.is_none(), "unexpected trailing stdout frame: {rem:?}");
        let mut stderr_buf = String::new();
        self.stderr.read_to_string(&mut stderr_buf).await.unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("pumice mcp did not exit after stdin EOF")
            .unwrap();
        (status.code().unwrap_or(-1), stderr_buf)
    }
}

async fn run_pumice_cli(args: &[&str]) -> std::process::Output {
    Command::new(pumice_bin())
        .args(args)
        .output()
        .await
        .expect("spawn pumice CLI")
}

#[tokio::test]
async fn remote_mcp_stdio_bridge_enforces_7_tools_agent_scope_and_stdout_hygiene() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (addr, mgr, shutdown_tx, gw_join) = spawn_gateway(&tmp, op_token).await;

    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("main").unwrap(),
            &ws,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("base"),
        )
        .unwrap();
    fs::write(ws.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("agent/sb-1").unwrap(),
            &ws,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("agent"),
        )
        .unwrap();

    let ctrl_sock = tmp.path().join("ctrl-bridge.sock");
    let _guest = spawn_mock_guest_console(&ctrl_sock).await;
    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-1".into(), String::new(), None, Some(console))
        .unwrap();

    let (mint_status, mint_json) = send_gateway_json(
        addr,
        "POST",
        "/v1/agent-tokens",
        Some(op_token),
        Some(json!({
            "sandbox_id": "sb-1",
            "workspace_branch": "agent/sb-1"
        })),
    )
    .await;
    assert_eq!(mint_status, 201);
    let agent_tok = mint_json["token"].as_str().unwrap().to_owned();

    let remote_url = format!("http://{addr}/mcp/");
    let mut mcp = McpProcess::spawn(&["mcp", "--remote-url", &remote_url, "--token", &agent_tok]);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }))
    .await;
    let init_resp = mcp.recv().await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");

    mcp.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .await;
    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .await;
    let ping_resp = mcp.recv().await;
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }))
        .await;
    let list_resp = mcp.recv().await;
    assert_eq!(list_resp["id"], 3);
    let tool_names: BTreeSet<String> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let expected_7: BTreeSet<String> = [
        "sandbox_exec",
        "sandbox_read_file",
        "sandbox_write_file",
        "sandbox_checkpoint",
        "sandbox_rollback",
        "sandbox_fork",
        "workspace_diff",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(tool_names, expected_7);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "sandbox_write_file",
            "arguments": { "path": "/workspace/hello.txt", "content": "hi remote" }
        }
    }))
    .await;
    let write_resp = mcp.recv().await;
    assert_eq!(write_resp["result"]["isError"], false);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "sandbox_read_file",
            "arguments": { "path": "/workspace/hello.txt" }
        }
    }))
    .await;
    let read_resp = mcp.recv().await;
    assert_eq!(read_resp["result"]["isError"], false);
    let read_body: Value =
        serde_json::from_str(read_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(read_body["content"], "hi remote");

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": { "argv": ["echo", "ok"] }
        }
    }))
    .await;
    let exec_resp = mcp.recv().await;
    assert_eq!(exec_resp["result"]["isError"], false);
    let exec_body: Value =
        serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(exec_body["stdout"], "exec:echo ok");

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "workspace_diff",
            "arguments": { "base_branch": "agent/sb-1", "include_patch": true }
        }
    }))
    .await;
    let diff_resp = mcp.recv().await;
    assert_eq!(diff_resp["result"]["isError"], false);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "tools/call",
        "params": {
            "name": "workspace_diff",
            "arguments": { "base_branch": "main", "include_patch": true }
        }
    }))
    .await;
    let cross_branch_diff = mcp.recv().await;
    assert_eq!(cross_branch_diff["id"], 70);
    assert_eq!(cross_branch_diff["error"]["code"], -32003);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": { "sandbox_id": "sb-other", "argv": ["id"] }
        }
    }))
    .await;
    let bad_sb = mcp.recv().await;
    assert_eq!(bad_sb["id"], 8);
    assert_eq!(bad_sb["error"]["code"], -32003);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "workspace_diff",
            "arguments": { "base_branch": "main", "target_branch": "other-branch" }
        }
    }))
    .await;
    let bad_branch = mcp.recv().await;
    assert_eq!(bad_branch["id"], 9);
    assert_eq!(bad_branch["error"]["code"], -32003);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "sandbox_create", "arguments": {} }
    }))
    .await;
    let disallowed = mcp.recv().await;
    assert_eq!(disallowed["id"], 10);
    assert_eq!(disallowed["error"]["code"], -32601);

    mcp.send_raw_line("{not-valid-json").await;
    let parse_err = mcp.recv().await;
    assert_eq!(parse_err["error"]["code"], -32700);

    let (code, stderr) = mcp.finish().await;
    assert_eq!(code, 0);
    assert!(
        !stderr.contains(&agent_tok) && !stderr.contains(op_token),
        "token leaked to stderr: {stderr}"
    );

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

#[tokio::test]
async fn remote_mcp_stdio_bridge_auth_errors_and_non_loopback_token_guard() {
    let no_tok = run_pumice_cli(&["mcp", "--remote-url", "https://198.51.100.10:8443"]).await;
    assert!(!no_tok.status.success());
    assert!(
        no_tok.stdout.is_empty(),
        "stdout must stay empty on startup failure"
    );
    let err_txt = String::from_utf8_lossy(&no_tok.stderr);
    assert!(
        err_txt.contains("non-loopback") && err_txt.contains("--token"),
        "unexpected stderr: {err_txt}"
    );

    let tmp = TempDir::new().unwrap();
    let (addr, _mgr, shutdown_tx, gw_join) =
        spawn_gateway(&tmp, "expected-operator-token-32-bytes!!").await;
    let bad_tok = "wrong-secret-bearer-token-do-not-leak";
    let url = format!("http://{addr}");
    let mut mcp = McpProcess::spawn(&["mcp", "--remote-url", &url, "--token", bad_tok]);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }))
    .await;
    let resp = mcp.recv().await;
    assert_eq!(resp["id"], 1);
    assert_eq!(resp["error"]["code"], -32001);
    let resp_str = resp.to_string();
    assert!(!resp_str.contains(bad_tok), "token leaked to stdout");

    let (code, stderr) = mcp.finish().await;
    assert_eq!(code, 0);
    assert!(
        !stderr.contains(bad_tok),
        "token leaked to stderr: {stderr}"
    );

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

#[tokio::test]
async fn local_mcp_agent_profile_exposes_only_7_tools_and_rejects_full_tools() {
    let server = MockServer::start().await;
    let sock = server.socket_path.to_str().unwrap().to_owned();
    let mut mcp = McpProcess::spawn(&["--socket", &sock, "mcp", "--profile", "agent"]);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }))
    .await;
    let init = mcp.recv().await;
    assert_eq!(init["id"], 1);

    mcp.send(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .await;
    let listed = mcp.recv().await;
    let names: BTreeSet<String> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    let expected: BTreeSet<String> = [
        "sandbox_exec",
        "sandbox_read_file",
        "sandbox_write_file",
        "sandbox_checkpoint",
        "sandbox_rollback",
        "sandbox_fork",
        "workspace_diff",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(names, expected);

    for (idx, forbidden) in ["sandbox_create", "sandbox_run", "workspace_snapshot"]
        .into_iter()
        .enumerate()
    {
        let id = 10 + i64::try_from(idx).unwrap();
        mcp.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": forbidden, "arguments": {} }
        }))
        .await;
        let err = mcp.recv().await;
        assert_eq!(err["id"], id);
        assert_eq!(err["error"]["code"], -32601);
    }

    let created_out = run_pumice_cli(&[
        "--socket",
        &sock,
        "--json",
        "sandbox",
        "create",
        "--name",
        "agent-prof-sb",
    ])
    .await;
    assert!(created_out.status.success());
    let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
    let sb_id = created["sandbox"]["id"].as_str().unwrap().to_owned();

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "sandbox_write_file",
            "arguments": {
                "sandbox_id": sb_id,
                "path": "/workspace/note.txt",
                "content": "agent-local-ok"
            }
        }
    }))
    .await;
    let wr = mcp.recv().await;
    assert_eq!(wr["result"]["isError"], false);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "sandbox_read_file",
            "arguments": {
                "sandbox_id": sb_id,
                "path": "/workspace/note.txt"
            }
        }
    }))
    .await;
    let rd = mcp.recv().await;
    assert_eq!(rd["result"]["isError"], false);
    assert_eq!(
        rd["result"]["structuredContent"]["content"],
        "agent-local-ok"
    );

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {
            "name": "sandbox_exec",
            "arguments": {
                "sandbox_id": sb_id,
                "argv": ["echo", "hello"]
            }
        }
    }))
    .await;
    let ex = mcp.recv().await;
    assert_eq!(ex["result"]["isError"], false);
    assert_eq!(ex["result"]["structuredContent"]["exit_code"], 0);

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 23,
        "method": "tools/call",
        "params": {
            "name": "sandbox_checkpoint",
            "arguments": { "sandbox_id": sb_id, "name": "cp-agent" }
        }
    }))
    .await;
    let cp = mcp.recv().await;
    assert_eq!(cp["result"]["isError"], false);
    let cp_id = cp["result"]["structuredContent"]["checkpoint"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 24,
        "method": "tools/call",
        "params": {
            "name": "sandbox_fork",
            "arguments": { "checkpoint_id": cp_id, "name": "forked" }
        }
    }))
    .await;
    let fk = mcp.recv().await;
    assert_eq!(fk["result"]["isError"], false);
    let fork_sb_id = fk["result"]["structuredContent"]["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    mcp.send(&json!({
        "jsonrpc": "2.0",
        "id": 25,
        "method": "tools/call",
        "params": {
            "name": "sandbox_rollback",
            "arguments": { "sandbox_id": fork_sb_id }
        }
    }))
    .await;
    let rb = mcp.recv().await;
    assert_eq!(rb["result"]["isError"], false);

    let (code, _) = mcp.finish().await;
    assert_eq!(code, 0);
}

#[tokio::test]
async fn remote_workspace_push_pull_round_trip_and_merge_guard_enforcement() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (addr, mgr, shutdown_tx, gw_join) = spawn_gateway(&tmp, op_token).await;
    let remote_url = format!("http://{addr}");

    let local_dir = tmp.path().join("local_repo");
    fs::create_dir_all(local_dir.join(".git")).unwrap();
    fs::write(local_dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(local_dir.join("src")).unwrap();
    fs::write(local_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(local_dir.join("old.txt"), "remove me\n").unwrap();
    fs::write(local_dir.join("dup_a.txt"), "identical payload\n").unwrap();
    fs::write(local_dir.join("dup_b.txt"), "identical payload\n").unwrap();

    let push_out = run_pumice_cli(&[
        "--json",
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "remote/base",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        push_out.status.success(),
        "remote push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );
    let push_json: Value = serde_json::from_slice(&push_out.stdout).unwrap();
    assert_eq!(push_json["branch"], "remote/base");
    assert_eq!(push_json["file_count"], 4);
    assert_eq!(push_json["uploaded_blobs"], 3);

    let push2_out = run_pumice_cli(&[
        "--json",
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "remote/base2",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(push2_out.status.success());
    let push2_json: Value = serde_json::from_slice(&push2_out.stdout).unwrap();
    assert_eq!(push2_json["missing_blobs"], 0);
    assert_eq!(push2_json["uploaded_blobs"], 0);

    let remote_stage = tmp.path().join("remote_stage");
    fs::create_dir_all(remote_stage.join("src")).unwrap();
    fs::write(
        remote_stage.join("src/main.rs"),
        "fn main() { println!(\"agent\"); }\n",
    )
    .unwrap();
    fs::write(remote_stage.join("src/extra.rs"), "pub fn added() {}\n").unwrap();
    fs::write(remote_stage.join("dup_a.txt"), "identical payload\n").unwrap();
    fs::write(remote_stage.join("dup_b.txt"), "identical payload\n").unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("remote/agent").unwrap(),
            &remote_stage,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("agent edit"),
        )
        .unwrap();

    let pull_dry = run_pumice_cli(&[
        "--json",
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/base",
        "--branch",
        "remote/agent",
        "--dry-run",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        pull_dry.status.success(),
        "remote pull dry-run failed: {}",
        String::from_utf8_lossy(&pull_dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&pull_dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["applied"], false);
    assert_eq!(dry_json["base_matched_local"], true);
    assert_eq!(dry_json["stats"]["added"], 1);
    assert_eq!(dry_json["stats"]["deleted"], 1);
    assert_eq!(dry_json["stats"]["modified"], 1);
    assert!(local_dir.join("old.txt").exists());
    assert!(!local_dir.join("src/extra.rs").exists());

    let pull_real = run_pumice_cli(&[
        "--json",
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/base",
        "--branch",
        "remote/agent",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        pull_real.status.success(),
        "remote pull failed: {}",
        String::from_utf8_lossy(&pull_real.stderr)
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"agent\"); }\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("src/extra.rs")).unwrap(),
        "pub fn added() {}\n"
    );
    assert!(!local_dir.join("old.txt").exists());
    assert_eq!(
        fs::read_to_string(local_dir.join(".git/HEAD")).unwrap(),
        "ref: refs/heads/main\n"
    );

    let risky_stage = tmp.path().join("risky_stage");
    fs::create_dir_all(risky_stage.join("src")).unwrap();
    fs::create_dir_all(risky_stage.join(".vscode")).unwrap();
    fs::write(
        risky_stage.join("src/main.rs"),
        "fn main() { println!(\"agent\"); }\n",
    )
    .unwrap();
    fs::write(risky_stage.join("src/extra.rs"), "pub fn added() {}\n").unwrap();
    fs::write(risky_stage.join("dup_a.txt"), "identical payload\n").unwrap();
    fs::write(risky_stage.join("dup_b.txt"), "identical payload\n").unwrap();
    fs::write(
        risky_stage.join(".vscode/tasks.json"),
        "{\"version\": \"2.0.0\"}\n",
    )
    .unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("remote/risky").unwrap(),
            &risky_stage,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("risky"),
        )
        .unwrap();

    let risky_dry = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--branch",
        "remote/risky",
        "--dry-run",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(risky_dry.status.success());
    let dry_stderr = String::from_utf8_lossy(&risky_dry.stderr);
    let dry_stdout = String::from_utf8_lossy(&risky_dry.stdout);
    assert!(dry_stderr.contains(".vscode/tasks.json"), "{dry_stderr}");
    assert!(dry_stdout.contains(".vscode/tasks.json"), "{dry_stdout}");
    assert!(!local_dir.join(".vscode/tasks.json").exists());

    let risky_blocked = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--branch",
        "remote/risky",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(!risky_blocked.status.success());
    let blocked_err = String::from_utf8_lossy(&risky_blocked.stderr);
    assert!(
        blocked_err.contains(".vscode/tasks.json") && blocked_err.contains("--allow-high-risk"),
        "unexpected blocked stderr: {blocked_err}"
    );
    assert!(!local_dir.join(".vscode/tasks.json").exists());

    let risky_allowed = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--branch",
        "remote/risky",
        "--allow-high-risk",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        risky_allowed.status.success(),
        "risky allow failed: {}",
        String::from_utf8_lossy(&risky_allowed.stderr)
    );
    assert!(String::from_utf8_lossy(&risky_allowed.stderr).contains(".vscode/tasks.json"));
    assert!(local_dir.join(".vscode/tasks.json").exists());

    let git_poison = tmp.path().join("git_poison");
    fs::create_dir_all(git_poison.join(".git/hooks")).unwrap();
    fs::write(
        git_poison.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho pwn\n",
    )
    .unwrap();
    fs::write(git_poison.join("src.txt"), "safe\n").unwrap();
    let allow_git = IngestOptions {
        git_dir_policy: pumice_cas::GitDirPolicy::Allow,
        ..IngestOptions::default()
    };
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("remote/git-poison").unwrap(),
            &git_poison,
            &allow_git,
            pumice_cas::CommitOptions::new("git poison"),
        )
        .unwrap();

    let git_blocked = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--branch",
        "remote/git-poison",
        "--allow-high-risk",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(!git_blocked.status.success());
    let git_err = String::from_utf8_lossy(&git_blocked.stderr);
    assert!(
        git_err.contains(".git"),
        "expected .git block message, got: {git_err}"
    );
    assert!(!local_dir.join(".git/hooks/pre-commit").exists());

    let no_remote_allow = run_pumice_cli(&[
        "workspace",
        "merge-back",
        "--target",
        "remote/risky",
        "--host-dir",
        local_dir.to_str().unwrap(),
        "--allow-high-risk",
    ])
    .await;
    assert!(!no_remote_allow.status.success());
    assert!(String::from_utf8_lossy(&no_remote_allow.stderr).contains("--remote"));

    let merge_host = tmp.path().join("merge_host");
    fs::create_dir_all(merge_host.join("src")).unwrap();
    fs::write(
        merge_host.join("src/main.rs"),
        "fn main() { println!(\"agent\"); }\n",
    )
    .unwrap();
    fs::write(merge_host.join("src/extra.rs"), "pub fn added() {}\n").unwrap();
    fs::write(merge_host.join("dup_a.txt"), "identical payload\n").unwrap();
    fs::write(merge_host.join("dup_b.txt"), "identical payload\n").unwrap();

    let mb_blocked = run_pumice_cli(&[
        "workspace",
        "merge-back",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--target",
        "remote/risky",
        "--host-dir",
        merge_host.to_str().unwrap(),
    ])
    .await;
    assert!(!mb_blocked.status.success());
    assert!(!merge_host.join(".vscode/tasks.json").exists());

    let mb_allowed = run_pumice_cli(&[
        "--json",
        "workspace",
        "merge-back",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "remote/agent",
        "--target",
        "remote/risky",
        "--host-dir",
        merge_host.to_str().unwrap(),
        "--allow-high-risk",
    ])
    .await;
    assert!(
        mb_allowed.status.success(),
        "remote merge-back failed: {}",
        String::from_utf8_lossy(&mb_allowed.stderr)
    );
    let mb_json: Value = serde_json::from_slice(&mb_allowed.stdout).unwrap();
    assert_eq!(mb_json["applied"], true);
    assert!(
        mb_json["security_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["path"] == ".vscode/tasks.json")
    );
    assert!(String::from_utf8_lossy(&mb_allowed.stderr).contains(".vscode/tasks.json"));
    assert!(merge_host.join(".vscode/tasks.json").exists());

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

#[tokio::test]
async fn remote_workspace_push_dry_run_and_pull_drift_detection() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (addr, mgr, shutdown_tx, gw_join) = spawn_gateway(&tmp, op_token).await;
    let remote_url = format!("http://{addr}");

    let missing_dir = tmp.path().join("does_not_exist");
    let missing_out = run_pumice_cli(&[
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "remote/bad",
        missing_dir.to_str().unwrap(),
    ])
    .await;
    assert!(!missing_out.status.success());

    let real_dir = tmp.path().join("real_src");
    fs::create_dir_all(&real_dir).unwrap();
    fs::write(real_dir.join("a.txt"), "base a\n").unwrap();
    let symlink_dir = tmp.path().join("symlink_src");
    std::os::unix::fs::symlink(&real_dir, &symlink_dir).unwrap();
    let sym_out = run_pumice_cli(&[
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "remote/sym",
        symlink_dir.to_str().unwrap(),
    ])
    .await;
    assert!(!sym_out.status.success());
    assert!(String::from_utf8_lossy(&sym_out.stderr).contains("symlink"));

    let local_dir = tmp.path().join("drift_repo");
    fs::create_dir_all(&local_dir).unwrap();
    fs::write(local_dir.join("a.txt"), "base-a\n").unwrap();
    fs::write(local_dir.join("b.txt"), "base-b\n").unwrap();
    fs::write(local_dir.join("c.txt"), "base-c\n").unwrap();

    let dry_push = run_pumice_cli(&[
        "--json",
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "drift/base",
        "--dry-run",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        dry_push.status.success(),
        "dry push failed: {}",
        String::from_utf8_lossy(&dry_push.stderr)
    );
    let dry_push_json: Value = serde_json::from_slice(&dry_push.stdout).unwrap();
    assert_eq!(dry_push_json["dry_run"], true);
    assert_eq!(dry_push_json["missing_blobs"], 3);
    assert_eq!(dry_push_json["uploaded_blobs"], 0);
    assert!(
        mgr.workspaces()
            .store()
            .branch_head(&BranchName::parse("drift/base").unwrap())
            .is_err(),
        "dry-run push must not create branch on remote"
    );

    let real_push = run_pumice_cli(&[
        "--json",
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "drift/base",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(real_push.status.success());

    let agent_stage = tmp.path().join("agent_stage");
    fs::create_dir_all(&agent_stage).unwrap();
    fs::write(agent_stage.join("a.txt"), "remote-updated-a\n").unwrap();
    fs::write(agent_stage.join("c.txt"), "base-c\n").unwrap();
    fs::write(agent_stage.join("d.txt"), "remote-added-d\n").unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("drift/agent").unwrap(),
            &agent_stage,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("agent changes"),
        )
        .unwrap();

    fs::write(local_dir.join("a.txt"), "host-local-conflict-a\n").unwrap();
    fs::write(local_dir.join("b.txt"), "host-local-modified-b\n").unwrap();
    fs::write(local_dir.join("d.txt"), "host-local-added-d\n").unwrap();

    let conflict_dry = run_pumice_cli(&[
        "--json",
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "drift/base",
        "--branch",
        "drift/agent",
        "--dry-run",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        conflict_dry.status.success(),
        "conflict dry-run failed: {}",
        String::from_utf8_lossy(&conflict_dry.stderr)
    );
    let conflict_dry_json: Value = serde_json::from_slice(&conflict_dry.stdout).unwrap();
    assert_eq!(conflict_dry_json["base_matched_local"], false);
    assert_eq!(conflict_dry_json["applied"], false);
    let conflict_paths: BTreeSet<String> = conflict_dry_json["conflicting_drift"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_owned())
        .collect();
    assert!(conflict_paths.contains("a.txt"), "{conflict_paths:?}");
    assert!(conflict_paths.contains("b.txt"), "{conflict_paths:?}");
    assert!(conflict_paths.contains("d.txt"), "{conflict_paths:?}");

    let conflict_real = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "drift/base",
        "--branch",
        "drift/agent",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        !conflict_real.status.success(),
        "pull must fail on conflicting host drift"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("a.txt")).unwrap(),
        "host-local-conflict-a\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("b.txt")).unwrap(),
        "host-local-modified-b\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("d.txt")).unwrap(),
        "host-local-added-d\n"
    );

    fs::write(local_dir.join("a.txt"), "base-a\n").unwrap();
    fs::write(local_dir.join("b.txt"), "base-b\n").unwrap();
    fs::remove_file(local_dir.join("d.txt")).unwrap();
    fs::write(local_dir.join("c.txt"), "local-nonconflicting-edit-c\n").unwrap();
    fs::write(local_dir.join("local_note.txt"), "keep me\n").unwrap();

    let nonconflict_pull = run_pumice_cli(&[
        "--json",
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "drift/base",
        "--branch",
        "drift/agent",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        nonconflict_pull.status.success(),
        "non-conflicting pull failed: {}",
        String::from_utf8_lossy(&nonconflict_pull.stderr)
    );
    let nc_json: Value = serde_json::from_slice(&nonconflict_pull.stdout).unwrap();
    assert_eq!(nc_json["base_matched_local"], false);
    assert_eq!(nc_json["applied"], true);
    assert_eq!(
        fs::read_to_string(local_dir.join("a.txt")).unwrap(),
        "remote-updated-a\n"
    );
    assert!(!local_dir.join("b.txt").exists());
    assert_eq!(
        fs::read_to_string(local_dir.join("d.txt")).unwrap(),
        "remote-added-d\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("c.txt")).unwrap(),
        "local-nonconflicting-edit-c\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("local_note.txt")).unwrap(),
        "keep me\n"
    );

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

fn generate_test_ca_and_server_tls(ca_pem_path: &Path) -> Arc<ServerConfig> {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("test CA key");
    let mut ca_params = CertificateParams::default();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Pumice Test Root CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign test CA");
    fs::write(ca_pem_path, ca_cert.pem()).expect("write CA PEM");

    let mut leaf_params = CertificateParams::default();
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.use_authority_key_identifier_extension = true;
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let provider = Arc::new(aws_lc_default_provider());
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(leaf_cert)], key_der)
        .expect("server config");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(server_cfg)
}

async fn spawn_tls_gateway(
    tmp: &TempDir,
    operator_token: &str,
) -> (
    SocketAddr,
    PathBuf,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let (backend_addr, mgr, gw_shutdown_tx, gw_join) = spawn_gateway(tmp, operator_token).await;
    let ca_pem_path = tmp.path().join("test-ca.pem");
    let server_cfg = generate_test_ca_and_server_tls(&ca_pem_path);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();

    let (tls_shutdown_tx, mut tls_shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut tls_shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp_stream, _)) = accepted else {
                        break;
                    };
                    let acceptor_clone = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls_stream) = acceptor_clone.accept(tcp_stream).await else {
                            return;
                        };
                        let Ok(mut backend_stream) = TcpStream::connect(backend_addr).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut backend_stream).await;
                    });
                }
            }
        }
        let _ = gw_shutdown_tx.send(());
        let _ = gw_join.await;
    });

    (tls_addr, ca_pem_path, mgr, tls_shutdown_tx, join)
}

#[tokio::test]
async fn remote_https_custom_ca_accepts_mcp_and_workspace_sync_and_fails_closed_without_ca() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (tls_addr, ca_pem_path, mgr, shutdown_tx, tls_join) =
        spawn_tls_gateway(&tmp, op_token).await;
    let tls_url = format!("https://{tls_addr}");

    let ctrl_sock = tmp.path().join("ctrl-tls.sock");
    let _guest = spawn_mock_guest_console(&ctrl_sock).await;
    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-tls".into(), String::new(), None, Some(console))
        .unwrap();

    let untrusted_client =
        RemoteHttpClient::new(&tls_url, Some(op_token.to_owned())).expect("client builds");
    let untrusted_uri = untrusted_client.resolve_endpoint("/v1/healthz").unwrap();
    let untrusted_err = untrusted_client
        .send_raw(http::Method::GET, untrusted_uri, None, None, 4096)
        .await
        .unwrap_err();
    assert!(
        untrusted_err.to_string().contains("TLS handshake"),
        "expected TLS handshake rejection without --ca-cert, got: {untrusted_err:#}"
    );

    let trusted_client = RemoteHttpClient::new_with_ca_cert(
        &tls_url,
        Some(op_token.to_owned()),
        Some(ca_pem_path.clone()),
    )
    .expect("client with custom CA builds");

    let mint_resp: Value = trusted_client
        .post_json(
            "/v1/agent-tokens",
            &json!({
                "sandbox_id": "sb-tls",
                "workspace_branch": "tls/agent"
            }),
            65_536,
        )
        .await
        .expect("mint agent token over HTTPS with custom CA");
    let agent_tok = mint_resp["token"].as_str().unwrap().to_owned();

    let local_dir = tmp.path().join("tls_ws");
    fs::create_dir_all(local_dir.join("src")).unwrap();
    fs::write(local_dir.join("src/lib.rs"), "pub fn tls() -> u32 { 1 }\n").unwrap();

    let push_untrusted = run_pumice_cli(&[
        "workspace",
        "push",
        "--remote",
        &tls_url,
        "--token",
        op_token,
        "--branch",
        "tls/base",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        !push_untrusted.status.success(),
        "workspace push without --ca-cert must fail closed"
    );

    let push_report = remote_push(&trusted_client, &local_dir, "tls/base", None, None, false)
        .await
        .expect("remote_push over HTTPS with custom CA");
    assert_eq!(push_report.branch, "tls/base");
    assert_eq!(push_report.file_count, 1);
    assert_eq!(push_report.uploaded_blobs, 1);

    let agent_stage = tmp.path().join("tls_agent_stage");
    fs::create_dir_all(agent_stage.join("src")).unwrap();
    fs::write(
        agent_stage.join("src/lib.rs"),
        "pub fn tls() -> u32 { 2 }\n",
    )
    .unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("tls/agent").unwrap(),
            &agent_stage,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("tls agent edit"),
        )
        .unwrap();

    let pull_report = remote_pull(
        &trusted_client,
        &local_dir,
        "tls/base",
        "tls/agent",
        false,
        false,
    )
    .await
    .expect("remote_pull over HTTPS with custom CA");
    assert!(pull_report.applied);
    assert_eq!(
        fs::read_to_string(local_dir.join("src/lib.rs")).unwrap(),
        "pub fn tls() -> u32 { 2 }\n"
    );

    fs::write(local_dir.join("src/lib.rs"), "pub fn tls() -> u32 { 3 }\n").unwrap();
    let push_env_out = Command::new(pumice_bin())
        .env("PUMICE_CA_CERT", &ca_pem_path)
        .args([
            "--json",
            "workspace",
            "push",
            "--remote",
            &tls_url,
            "--token",
            op_token,
            "--branch",
            "tls/env-push",
            local_dir.to_str().unwrap(),
        ])
        .output()
        .await
        .expect("run pumice workspace push with PUMICE_CA_CERT");
    assert!(
        push_env_out.status.success(),
        "workspace push with PUMICE_CA_CERT failed: {}",
        String::from_utf8_lossy(&push_env_out.stderr)
    );

    let mcp_url = format!("{tls_url}/mcp");
    let mut mcp_untrusted =
        McpProcess::spawn(&["mcp", "--remote-url", &mcp_url, "--token", &agent_tok]);
    mcp_untrusted
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .await;
    let untrusted_mcp_resp = mcp_untrusted.recv().await;
    assert_eq!(untrusted_mcp_resp["id"], 1);
    assert!(
        untrusted_mcp_resp["error"]["code"].is_number(),
        "expected JSON-RPC error when CA is untrusted: {untrusted_mcp_resp}"
    );
    assert!(
        untrusted_mcp_resp["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("TLS handshake"),
        "unexpected error message: {untrusted_mcp_resp}"
    );
    let (code, _) = mcp_untrusted.finish().await;
    assert_eq!(code, 0);

    let mut mcp_trusted = McpProcess::spawn(&[
        "mcp",
        "--remote-url",
        &mcp_url,
        "--token",
        &agent_tok,
        "--ca-cert",
        ca_pem_path.to_str().unwrap(),
    ]);
    mcp_trusted
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .await;
    let init_resp = mcp_trusted.recv().await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");

    mcp_trusted
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": { "argv": ["echo", "tls-ok"] }
            }
        }))
        .await;
    let exec_resp = mcp_trusted.recv().await;
    assert_eq!(exec_resp["id"], 2);
    assert_eq!(exec_resp["result"]["isError"], false);
    let exec_body: Value =
        serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(exec_body["stdout"], "exec:echo tls-ok");

    let (code, stderr) = mcp_trusted.finish().await;
    assert_eq!(code, 0);
    assert!(
        !stderr.contains(&agent_tok) && !stderr.contains(op_token),
        "token leaked to stderr: {stderr}"
    );

    let _ = shutdown_tx.send(());
    let _ = tls_join.await;
}

#[tokio::test]
async fn remote_workspace_pull_detects_same_byte_length_conflict_via_diff_old_digest() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum!!";
    let (addr, mgr, shutdown_tx, gw_join) = spawn_gateway(&tmp, op_token).await;
    let remote_url = format!("http://{addr}");

    let local_dir = tmp.path().join("same_len_repo");
    fs::create_dir_all(&local_dir).unwrap();
    fs::write(local_dir.join("same_len.txt"), "base-123\n").unwrap();
    fs::write(local_dir.join("removed.txt"), "del-base\n").unwrap();

    let push_out = run_pumice_cli(&[
        "workspace",
        "push",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--branch",
        "same/base",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        push_out.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&push_out.stderr)
    );

    let remote_stage = tmp.path().join("same_len_remote");
    fs::create_dir_all(&remote_stage).unwrap();
    fs::write(remote_stage.join("same_len.txt"), "agnt-456\n").unwrap();
    mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("same/agent").unwrap(),
            &remote_stage,
            &IngestOptions::default(),
            pumice_cas::CommitOptions::new("same-length remote edit"),
        )
        .unwrap();

    fs::write(local_dir.join("same_len.txt"), "host-789\n").unwrap();
    fs::write(local_dir.join("removed.txt"), "del-host\n").unwrap();

    let dry_out = run_pumice_cli(&[
        "--json",
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "same/base",
        "--branch",
        "same/agent",
        "--dry-run",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        dry_out.status.success(),
        "dry-run pull failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["base_matched_local"], false);
    let conflicts: BTreeSet<(String, String)> = dry_json["conflicting_drift"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["path"].as_str().unwrap().to_owned(),
                e["reason"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        conflicts.contains(&("same_len.txt".to_owned(), "modified_on_host".to_owned())),
        "missing same-byte-length modified conflict: {conflicts:?}"
    );
    assert!(
        conflicts.contains(&("removed.txt".to_owned(), "modified_on_host".to_owned())),
        "missing same-byte-length deleted conflict: {conflicts:?}"
    );

    let real_out = run_pumice_cli(&[
        "workspace",
        "pull",
        "--remote",
        &remote_url,
        "--token",
        op_token,
        "--base",
        "same/base",
        "--branch",
        "same/agent",
        local_dir.to_str().unwrap(),
    ])
    .await;
    assert!(
        !real_out.status.success(),
        "pull must fail closed on same-byte-length host drift"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("same_len.txt")).unwrap(),
        "host-789\n"
    );
    assert_eq!(
        fs::read_to_string(local_dir.join("removed.txt")).unwrap(),
        "del-host\n"
    );

    let _ = shutdown_tx.send(());
    let _ = gw_join.await;
}

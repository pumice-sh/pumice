#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use pumice_cas::{
    BranchName, CheckoutOptions, Compression, DeltaBundle, Digest, IngestOptions, MergeBackOptions,
    RelPath, WorkspaceStore,
};
use pumice_daemon::config::{
    CliArgs, DaemonConfig, resolve_assets_dir, resolve_vmm_bin, validate_http_bind,
};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::doctor::{check_kvm_available, verify_assets};
use pumice_daemon::http_gateway::{HttpGatewayServer, MAX_CAS_BLOB_BYTES};
use pumice_daemon::server::DaemonServer;
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyStart, ErrorCode, ErrorPayload, ExecExit, ExecExitStatus,
    ExecStart, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, oneshot};

fn make_test_config(tmp: &TempDir) -> DaemonConfig {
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

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "response status={} is not valid JSON ({err}): {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos]).unwrap().trim();
        let len_hex = len_str.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(len_hex, 16).unwrap();
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    out
}

async fn read_http_response(stream: &mut TcpStream) -> HttpResp {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let head_str = std::str::from_utf8(&raw[..sep]).unwrap();
    let mut lines = head_str.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_raw = &raw[sep + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    HttpResp {
        status,
        headers,
        body,
    }
}

async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> HttpResp {
    let payload = body.unwrap_or(&[]);
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    stream.flush().await.unwrap();
    read_http_response(&mut stream).await
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<Value>,
) -> HttpResp {
    let payload = json_body.map(|v| serde_json::to_vec(&v).unwrap());
    let ct = payload.as_ref().map(|_| "application/json");
    send_raw_http(addr, method, path, bearer, ct, payload.as_deref()).await
}

fn decode_base64(input: &str) -> Vec<u8> {
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte: {b}"),
        }
    }
    let bytes = input.as_bytes();
    assert_eq!(bytes.len() % 4, 0, "base64 len must be multiple of 4");
    let (chunks, rem) = bytes.as_chunks::<4>();
    assert!(rem.is_empty());
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for chunk in chunks {
        let b0 = val(chunk[0]);
        let b1 = val(chunk[1]);
        let b2 = if chunk[2] == b'=' { 0 } else { val(chunk[2]) };
        let b3 = if chunk[3] == b'=' { 0 } else { val(chunk[3]) };
        let triple =
            (u32::from(b0) << 18) | (u32::from(b1) << 12) | (u32::from(b2) << 6) | u32::from(b3);
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    out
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

async fn spawn_gateway_with_options(
    cfg: DaemonConfig,
    operator_token: Option<String>,
    allow_remote: bool,
    agent_token: Option<String>,
) -> (
    SocketAddr,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        operator_token,
        allow_remote,
        agent_token,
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

#[tokio::test]
async fn validate_http_bind_and_server_bind_with_options_enforce_remote_rules() {
    let remote: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let strong_op = "operator-token-with-at-least-32-chars!!".to_owned();
    assert!(strong_op.len() >= 32);

    validate_http_bind(remote, false, Some(&strong_op)).unwrap_err();
    validate_http_bind(remote, true, None).unwrap_err();
    validate_http_bind(remote, true, Some("short-token")).unwrap_err();
    validate_http_bind(remote, true, Some(&strong_op)).unwrap();

    let tmp = TempDir::new().unwrap();
    let bound = DaemonServer::bind(make_test_config(&tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());

    HttpGatewayServer::bind_with_options(
        remote,
        Arc::clone(&mgr),
        Some(strong_op.clone()),
        false,
        None,
    )
    .await
    .unwrap_err();
    HttpGatewayServer::bind_with_options(
        remote,
        Arc::clone(&mgr),
        Some("too-short".to_owned()),
        true,
        None,
    )
    .await
    .unwrap_err();
    HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(strong_op.clone()),
        false,
        Some(strong_op.clone()),
    )
    .await
    .unwrap_err();

    let remote_srv = HttpGatewayServer::bind_with_options(
        remote,
        mgr,
        Some(strong_op),
        true,
        Some("static-agent-token-0123456789".to_owned()),
    )
    .await
    .unwrap();
    assert!(!remote_srv.local_addr().ip().is_loopback());
}

#[test]
fn pumiced_binary_enforces_remote_bind_and_token_flags_via_cli_and_env() {
    let bin = env!("CARGO_BIN_EXE_pumiced");
    let strong_op = "operator-token-with-at-least-32-chars!!";

    struct CliCase<'a> {
        args: &'a [&'a str],
        envs: &'a [(&'a str, &'a str)],
        expected_substr: &'a str,
    }
    let cases = [
        CliCase {
            args: &["--http-addr", "0.0.0.0:0"],
            envs: &[],
            expected_substr: "--http-allow-remote",
        },
        CliCase {
            args: &[
                "--http-addr",
                "0.0.0.0:0",
                "--http-allow-remote",
                "--http-auth-token",
                "too-short",
            ],
            envs: &[],
            expected_substr: "32",
        },
        CliCase {
            args: &[
                "--http-addr",
                "127.0.0.1:0",
                "--http-auth-token",
                strong_op,
                "--http-agent-token",
                strong_op,
            ],
            envs: &[],
            expected_substr: "differ",
        },
        CliCase {
            args: &["--http-addr", "127.0.0.1:0", "--http-agent-token", ""],
            envs: &[],
            expected_substr: "empty",
        },
        CliCase {
            args: &["--http-addr", "0.0.0.0:0"],
            envs: &[
                ("PUMICE_HTTP_ALLOW_REMOTE", "false"),
                ("PUMICE_HTTP_AUTH_TOKEN", strong_op),
            ],
            expected_substr: "--http-allow-remote",
        },
    ];

    for case in cases {
        let extra_args = case.args;
        let envs = case.envs;
        let expected_substr = case.expected_substr;
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("run").join("pumiced.sock");
        let state = tmp.path().join("state");
        let assets = tmp.path().join("assets");
        let mut cmd = std::process::Command::new(bin);
        cmd.args([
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
        cmd.args(extra_args);
        cmd.env_remove("PUMICE_HTTP_ADDR");
        cmd.env_remove("PUMICE_HTTP_AUTH_TOKEN");
        cmd.env_remove("PUMICE_HTTP_ALLOW_REMOTE");
        cmd.env_remove("PUMICE_HTTP_AGENT_TOKEN");
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for args={extra_args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_substr),
            "expected '{expected_substr}' in stderr for args={extra_args:?}, got: {stderr}"
        );
        assert!(
            !sock.exists(),
            "socket should not be created before HTTP bind validation fails"
        );
    }
}

#[tokio::test]
async fn static_agent_token_without_operator_token_still_blocks_unauthenticated_access() {
    let tmp = TempDir::new().unwrap();
    let static_agent = "loopback-agent-only-token-012345".to_owned();
    let (addr, _mgr, shutdown_tx, join) = spawn_gateway_with_options(
        make_test_config(&tmp),
        None,
        false,
        Some(static_agent.clone()),
    )
    .await;

    let unauth = send_json(addr, "GET", "/v1/sandboxes", None, None).await;
    assert_eq!(unauth.status, 401);
    assert_eq!(unauth.json()["error"]["code"], "unauthenticated");

    let forbidden = send_json(addr, "GET", "/v1/sandboxes", Some(&static_agent), None).await;
    assert_eq!(forbidden.status, 403);

    let mcp_ok = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&static_agent),
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
    )
    .await;
    assert_eq!(mcp_ok.status, 200);
    assert_eq!(mcp_ok.json()["result"], json!({}));

    let hz = send_json(addr, "GET", "/v1/healthz", None, None).await;
    assert_eq!(hz.status, 200);

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

#[tokio::test]
async fn dual_role_rbac_and_agent_token_mint_list_revoke_and_expiry() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-32-chars-minimum-012345".to_owned();
    let static_agent = "static-agent-token-xyz".to_owned();

    let (addr, _mgr, shutdown_tx, join) = spawn_gateway_with_options(
        make_test_config(&tmp),
        Some(op_token.clone()),
        false,
        Some(static_agent.clone()),
    )
    .await;

    let mint_resp = send_json(
        addr,
        "POST",
        "/v1/agent-tokens",
        Some(&op_token),
        Some(json!({
            "sandbox_id": "sb-bound",
            "workspace_branch": "agent/work",
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(mint_resp.status, 201);
    let minted_json = mint_resp.json();
    let minted_id = minted_json["token_id"].as_str().unwrap().to_owned();
    let minted_raw = minted_json["token"].as_str().unwrap().to_owned();
    assert!(minted_raw.starts_with("pm_ag_"));
    assert_eq!(minted_json["sandbox_id"], "sb-bound");
    assert_eq!(minted_json["workspace_branch"], "agent/work");
    assert!(minted_json["expires_at_unix_ms"].is_u64());

    let list_resp = send_json(addr, "GET", "/v1/agent-tokens", Some(&op_token), None).await;
    assert_eq!(list_resp.status, 200);
    let list_body = String::from_utf8_lossy(&list_resp.body);
    assert!(!list_body.contains(&minted_raw));
    assert!(!list_body.contains(&static_agent));
    let tokens = list_resp.json()["tokens"].as_array().unwrap().clone();
    assert_eq!(tokens.len(), 2);
    assert!(tokens.iter().any(|t| t["token_id"] == minted_id));
    assert!(tokens.iter().all(|t| t.get("token").is_none()));

    for tok in [&minted_raw, &static_agent] {
        for (method, path, body) in [
            ("GET", "/v1/capabilities", None),
            ("GET", "/v1/sandboxes", None),
            ("POST", "/v1/sandboxes", Some(json!({}))),
            ("GET", "/v1/disks", None),
            ("GET", "/v1/checkpoints", None),
            ("GET", "/v1/workspaces/branches", None),
            ("POST", "/v1/workspaces/merge-back", Some(json!({}))),
            (
                "POST",
                "/v1/cas/missing-blobs",
                Some(json!({"digests": []})),
            ),
            ("GET", "/v1/agent-tokens", None),
            ("POST", "/v1/agent-tokens", Some(json!({}))),
            ("GET", "/openapi.json", None),
            ("GET", "/mcp", None),
        ] {
            let r = send_json(addr, method, path, Some(tok), body).await;
            assert_eq!(
                r.status, 403,
                "expected 403 for {method} {path}, got {}",
                r.status
            );
            assert_eq!(r.json()["error"]["code"], "permission_denied");
        }

        let hz = send_json(addr, "GET", "/v1/healthz", Some(tok), None).await;
        assert_eq!(hz.status, 200);

        let mcp_ping = send_json(
            addr,
            "POST",
            "/mcp",
            Some(tok),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
        )
        .await;
        assert_eq!(mcp_ping.status, 200);
        assert!(
            mcp_ping
                .headers
                .get("content-type")
                .is_some_and(|v| v.contains("application/json"))
        );
        assert_eq!(mcp_ping.json()["result"], json!({}));
    }

    let op_mcp = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&op_token),
        Some(json!({"jsonrpc": "2.0", "id": 2, "method": "ping"})),
    )
    .await;
    assert_eq!(op_mcp.status, 200);

    let rev = send_json(
        addr,
        "DELETE",
        &format!("/v1/agent-tokens/{minted_id}"),
        Some(&op_token),
        None,
    )
    .await;
    assert_eq!(rev.status, 200);
    assert_eq!(rev.json(), json!({"deleted": true}));

    let after_rev = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&minted_raw),
        Some(json!({"jsonrpc": "2.0", "id": 3, "method": "ping"})),
    )
    .await;
    assert_eq!(after_rev.status, 401);

    let exp_mint = send_json(
        addr,
        "POST",
        "/v1/agent-tokens",
        Some(&op_token),
        Some(json!({"ttl_secs": 0})),
    )
    .await;
    assert_eq!(exp_mint.status, 201);
    let exp_tok = exp_mint.json()["token"].as_str().unwrap().to_owned();
    let exp_mcp = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&exp_tok),
        Some(json!({"jsonrpc": "2.0", "id": 4, "method": "ping"})),
    )
    .await;
    assert_eq!(exp_mcp.status, 401);

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

#[tokio::test]
async fn mcp_endpoint_tools_list_scope_enforcement_and_loopback_agent_strictness() {
    #[derive(Clone)]
    struct StoredFile {
        bytes: Vec<u8>,
        mode: u32,
    }

    let tmp = TempDir::new().unwrap();
    let (addr, mgr, shutdown_tx, join) =
        spawn_gateway_with_options(make_test_config(&tmp), None, false, None).await;

    let ws_a = tmp.path().join("ws-base");
    let ws_b = tmp.path().join("ws-agent");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();
    fs::write(ws_a.join("lib.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    fs::write(ws_b.join("lib.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();

    for (dir, branch) in [(&ws_a, "main"), (&ws_b, "agent/sb-1")] {
        let snap = send_json(
            addr,
            "POST",
            "/v1/workspaces/snapshot",
            None,
            Some(json!({
                "host_path": dir.to_str().unwrap(),
                "branch": branch,
                "message": "seed"
            })),
        )
        .await;
        assert_eq!(snap.status, 201);
    }

    let files: Arc<Mutex<HashMap<String, StoredFile>>> = Arc::new(Mutex::new(HashMap::new()));
    let ctrl_sock = tmp.path().join("ctrl-mcp.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();
    let files_bg = Arc::clone(&files);
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut uploads: HashMap<u64, (CopyStart, Vec<u8>)> = HashMap::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let req = ExecStart::decode(&frame.payload).unwrap();
                    let out = format!("ran:{}", req.argv.join(" "));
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
                        duration_ms: 5,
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
                            let found = files_bg.lock().await.get(&start.guest_path).cloned();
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
                            files_bg.lock().await.insert(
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
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-1".into(), String::new(), None, Some(console))
        .unwrap();

    let mint = send_json(
        addr,
        "POST",
        "/v1/agent-tokens",
        None,
        Some(json!({
            "sandbox_id": "sb-1",
            "workspace_branch": "agent/sb-1"
        })),
    )
    .await;
    assert_eq!(mint.status, 201);
    let agent_tok = mint.json()["token"].as_str().unwrap().to_owned();

    let blocked_v1 = send_json(addr, "GET", "/v1/sandboxes", Some(&agent_tok), None).await;
    assert_eq!(blocked_v1.status, 403);

    for ver in ["2025-03-26", "2024-11-05"] {
        let init = send_json(
            addr,
            "POST",
            "/mcp",
            Some(&agent_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": ver }
            })),
        )
        .await;
        assert_eq!(init.status, 200);
        assert_eq!(init.json()["result"]["protocolVersion"], ver);
    }
    let notif = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })),
    )
    .await;
    assert_eq!(notif.status, 202);

    let list = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        })),
    )
    .await;
    assert_eq!(list.status, 200);
    let tools = list.json()["result"]["tools"].as_array().unwrap().clone();
    let names: BTreeSet<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    let expected: BTreeSet<&str> = [
        "sandbox_exec",
        "sandbox_read_file",
        "sandbox_write_file",
        "sandbox_checkpoint",
        "sandbox_rollback",
        "sandbox_fork",
        "workspace_diff",
    ]
    .into_iter()
    .collect();
    assert_eq!(names, expected);

    let list_str = serde_json::to_string(&tools).unwrap();
    assert!(!list_str.contains("host_path"));
    for forbidden in [
        "sandbox_update_network",
        "sandbox_reload_secrets",
        "workspace_merge",
        "sandbox_copy_to",
        "sandbox_copy_from",
        "disk_create",
    ] {
        assert!(!names.contains(forbidden));
        let bad_call = send_json(
            addr,
            "POST",
            "/mcp",
            Some(&agent_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": { "name": forbidden, "arguments": {} }
            })),
        )
        .await;
        assert_eq!(bad_call.json()["error"]["code"], -32601);
    }

    for (tool, args) in [
        (
            "sandbox_exec",
            json!({ "sandbox_id": "sb-other", "argv": ["/bin/echo", "x"] }),
        ),
        (
            "sandbox_read_file",
            json!({ "sandbox_id": "sb-other", "path": "/tmp/a.txt" }),
        ),
        (
            "sandbox_write_file",
            json!({ "sandbox_id": "sb-other", "path": "/tmp/a.txt", "content": "x" }),
        ),
        (
            "sandbox_checkpoint",
            json!({ "sandbox_id": "sb-other", "name": "cp" }),
        ),
        (
            "sandbox_checkpoint",
            json!({ "sandbox_id": "sb-1", "name": "cp-own" }),
        ),
        ("sandbox_checkpoint", json!({ "name": "cp-omitted" })),
        ("sandbox_fork", json!({ "checkpoint_id": "cp-any" })),
        ("sandbox_rollback", json!({ "sandbox_id": "sb-other" })),
        (
            "workspace_diff",
            json!({ "base_branch": "main", "target_branch": "other-branch" }),
        ),
        (
            "workspace_diff",
            json!({ "base_branch": "main", "include_patch": true }),
        ),
    ] {
        let res = send_json(
            addr,
            "POST",
            "/mcp",
            Some(&agent_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })),
        )
        .await;
        assert_eq!(res.status, 200);
        let body = res.json();
        assert_eq!(
            body["error"]["code"], -32003,
            "expected -32003 for {tool}, got {body}"
        );
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("scope mismatch")
        );
    }

    let exec_res = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "sandbox_exec",
                "arguments": { "argv": ["/bin/echo", "hello-mcp"] }
            }
        })),
    )
    .await;
    assert_eq!(exec_res.status, 200);
    let exec_text = exec_res.json()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let exec_out: Value = serde_json::from_str(&exec_text).unwrap();
    assert_eq!(exec_out["exit_code"], 0);
    assert_eq!(exec_out["stdout"], "ran:/bin/echo hello-mcp");

    let write_res = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "sandbox_write_file",
                "arguments": { "path": "/workspace/note.txt", "content": "mcp-file-content\n" }
            }
        })),
    )
    .await;
    assert_eq!(write_res.status, 200);
    assert_eq!(write_res.json()["result"]["isError"], false);

    let read_res = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "sandbox_read_file",
                "arguments": { "path": "/workspace/note.txt" }
            }
        })),
    )
    .await;
    assert_eq!(read_res.status, 200);
    let read_text = read_res.json()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let read_out: Value = serde_json::from_str(&read_text).unwrap();
    assert_eq!(read_out["encoding"], "utf-8");
    assert_eq!(read_out["content"], "mcp-file-content\n");

    files.lock().await.insert(
        "/workspace/bin.dat".to_owned(),
        StoredFile {
            bytes: vec![0xff, 0x00, 0xfe, 0x80],
            mode: 0o644,
        },
    );
    let bin_read = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "sandbox_read_file",
                "arguments": { "path": "/workspace/bin.dat" }
            }
        })),
    )
    .await;
    assert_eq!(bin_read.status, 200);
    let bin_out: Value = serde_json::from_str(
        bin_read.json()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bin_out["encoding"], "base64");
    assert_eq!(
        decode_base64(bin_out["content"].as_str().unwrap()),
        vec![0xff, 0x00, 0xfe, 0x80]
    );

    let too_big_read = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "sandbox_read_file",
                "arguments": { "path": "/workspace/bin.dat", "max_bytes": 2 }
            }
        })),
    )
    .await;
    assert_eq!(too_big_read.status, 200);
    assert_eq!(too_big_read.json()["result"]["isError"], true);

    let extra_arg = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {
                "name": "sandbox_read_file",
                "arguments": { "path": "/workspace/note.txt", "host_path": "/etc/passwd" }
            }
        })),
    )
    .await;
    assert_eq!(extra_arg.status, 200);
    assert_eq!(extra_arg.json()["error"]["code"], -32602);

    let diff_scope_first = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": { "base_branch": "", "target_branch": "wrong-branch" }
            }
        })),
    )
    .await;
    assert_eq!(diff_scope_first.status, 200);
    assert_eq!(diff_scope_first.json()["error"]["code"], -32003);

    let null_id_req = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({ "jsonrpc": "2.0", "id": null, "method": "ping" })),
    )
    .await;
    assert_eq!(null_id_req.status, 200);
    assert!(null_id_req.json()["id"].is_null());
    assert_eq!(null_id_req.json()["result"], json!({}));

    let bad_id_req = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({ "jsonrpc": "2.0", "id": true, "method": "ping" })),
    )
    .await;
    assert_eq!(bad_id_req.status, 400);
    assert_eq!(bad_id_req.json()["error"]["code"], -32600);

    let parse_err = send_raw_http(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some("application/json"),
        Some(b"{not-json"),
    )
    .await;
    assert_eq!(parse_err.status, 400);
    assert_eq!(parse_err.json()["error"]["code"], -32700);

    let batch_err = send_json(addr, "POST", "/mcp", Some(&agent_tok), Some(json!([]))).await;
    assert_eq!(batch_err.status, 400);
    assert_eq!(batch_err.json()["error"]["code"], -32600);

    let same_branch_diff = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": { "base_branch": "agent/sb-1" }
            }
        })),
    )
    .await;
    assert_eq!(same_branch_diff.status, 200);
    let same_branch_text = same_branch_diff.json()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let same_branch_out: Value = serde_json::from_str(&same_branch_text).unwrap();
    assert_eq!(same_branch_out["stats"]["modified"], 0);

    let mint_unscoped = send_json(addr, "POST", "/v1/agent-tokens", None, Some(json!({}))).await;
    assert_eq!(mint_unscoped.status, 201);
    let unscoped_agent_tok = mint_unscoped.json()["token"].as_str().unwrap().to_owned();

    let diff_res = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&unscoped_agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "workspace_diff",
                "arguments": {
                    "base_branch": "main",
                    "target_branch": "agent/sb-1",
                    "include_patch": true
                }
            }
        })),
    )
    .await;
    assert_eq!(diff_res.status, 200);
    let diff_text = diff_res.json()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let diff_out: Value = serde_json::from_str(&diff_text).unwrap();
    assert_eq!(diff_out["stats"]["modified"], 1);
    assert!(
        diff_out["unified_patch"]
            .as_str()
            .unwrap()
            .contains("pub fn v() -> u32 { 2 }")
    );
    let entry0 = &diff_out["entries"][0];
    assert_eq!(entry0["old_digest"].as_str().unwrap().len(), 64);
    assert_eq!(entry0["new_digest"].as_str().unwrap().len(), 64);
    assert_ne!(entry0["old_digest"], entry0["new_digest"]);

    mock_guest.abort();
    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

#[tokio::test]
async fn remote_cas_sync_http_roundtrip_and_merge_back_security_guards() {
    let tmp = TempDir::new().unwrap();
    let op_token = "operator-token-for-cas-sync-32-chars!!".to_owned();
    let (addr, _mgr, shutdown_tx, join) =
        spawn_gateway_with_options(make_test_config(&tmp), Some(op_token.clone()), false, None)
            .await;

    let client_cas = WorkspaceStore::open(tmp.path().join("client_cas")).unwrap();
    let client_ws = tmp.path().join("client_ws");
    fs::create_dir_all(client_ws.join("src")).unwrap();
    fs::write(
        client_ws.join("src/main.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    fs::write(client_ws.join("keep.txt"), "unchanged\n").unwrap();
    fs::write(client_ws.join("old.txt"), "delete me\n").unwrap();

    let ingest = IngestOptions::for_host_git_worktree();
    let (manifest_v1, paths_v1) = client_cas
        .scan_directory_manifest(&client_ws, &ingest)
        .unwrap();
    let digests_v1: Vec<String> = paths_v1.keys().map(Digest::to_hex).collect();

    let missing_v1 = send_json(
        addr,
        "POST",
        "/v1/cas/missing-blobs",
        Some(&op_token),
        Some(json!({ "digests": digests_v1 })),
    )
    .await;
    assert_eq!(missing_v1.status, 200);
    let missing_list_v1 = missing_v1.json()["missing"].as_array().unwrap().clone();
    assert_eq!(missing_list_v1.len(), paths_v1.len());

    let first_hex = missing_list_v1[0].as_str().unwrap();
    let tampered = send_raw_http(
        addr,
        "PUT",
        &format!("/v1/cas/blobs/{first_hex}"),
        Some(&op_token),
        Some("application/octet-stream"),
        Some(b"tampered-payload"),
    )
    .await;
    assert_eq!(tampered.status, 400);

    for d in paths_v1.keys() {
        let raw = fs::read(&paths_v1[d]).unwrap();
        let put = send_raw_http(
            addr,
            "PUT",
            &format!("/v1/cas/blobs/{}", d.to_hex()),
            Some(&op_token),
            Some("application/octet-stream"),
            Some(&raw),
        )
        .await;
        assert_eq!(put.status, 200);

        let get = send_raw_http(
            addr,
            "GET",
            &format!("/v1/cas/blobs/{}", d.to_hex()),
            Some(&op_token),
            None,
            None,
        )
        .await;
        assert_eq!(get.status, 200);
        assert_eq!(get.body, raw);
    }

    let ghost_hex = format!("{:064x}", 12345);
    let get_missing = send_raw_http(
        addr,
        "GET",
        &format!("/v1/cas/blobs/{ghost_hex}"),
        Some(&op_token),
        None,
        None,
    )
    .await;
    assert_eq!(get_missing.status, 404);

    let commit_v1 = send_json(
        addr,
        "POST",
        "/v1/cas/commits",
        Some(&op_token),
        Some(json!({
            "branch": "remote/base",
            "entries": manifest_v1,
            "message": "v1",
            "author": "cli"
        })),
    )
    .await;
    assert_eq!(commit_v1.status, 201);
    let commit_v1_json = commit_v1.json();
    let v1_commit_id = commit_v1_json["commit_id"].as_str().unwrap().to_owned();
    let v1_tree_hex = commit_v1_json["tree_id"].as_str().unwrap().to_owned();

    client_cas
        .commit_directory(
            &BranchName::parse("local/base").unwrap(),
            &client_ws,
            &ingest,
            pumice_cas::CommitOptions::new("local base"),
        )
        .unwrap();
    let local_base_tree = Digest::from_hex(&v1_tree_hex).unwrap();

    let mut entries_v2 = manifest_v1.clone();
    let mod_bytes = b"fn main() { println!(\"v2\"); }\n";
    let add_bytes = b"pub fn extra() {}\n";
    for payload in [mod_bytes.as_slice(), add_bytes.as_slice()] {
        let d = Digest::from_bytes(payload);
        let put = send_raw_http(
            addr,
            "PUT",
            &format!("/v1/cas/blobs/{}", d.to_hex()),
            Some(&op_token),
            Some("application/octet-stream"),
            Some(payload),
        )
        .await;
        assert_eq!(put.status, 200);
    }
    entries_v2.insert(
        RelPath::parse("src/main.rs").unwrap(),
        pumice_cas::FlatEntry::File {
            digest: Digest::from_bytes(mod_bytes),
            size: mod_bytes.len() as u64,
            mode: pumice_cas::EntryMode::from_raw(0o644),
        },
    );
    entries_v2.insert(
        RelPath::parse("src/extra.rs").unwrap(),
        pumice_cas::FlatEntry::File {
            digest: Digest::from_bytes(add_bytes),
            size: add_bytes.len() as u64,
            mode: pumice_cas::EntryMode::from_raw(0o644),
        },
    );
    entries_v2.remove(&RelPath::parse("old.txt").unwrap());

    let commit_v2 = send_json(
        addr,
        "POST",
        "/v1/cas/commits",
        Some(&op_token),
        Some(json!({
            "branch": "remote/agent",
            "entries": entries_v2,
            "message": "v2"
        })),
    )
    .await;
    assert_eq!(commit_v2.status, 201);

    let delta_resp = send_json(
        addr,
        "POST",
        "/v1/cas/export-delta",
        Some(&op_token),
        Some(json!({
            "base_commit": v1_commit_id,
            "target_branch": "remote/agent"
        })),
    )
    .await;
    assert_eq!(delta_resp.status, 200);
    let delta_json = delta_resp.json();
    assert_eq!(delta_json["compression"], "gzip");
    assert_eq!(delta_json["deletes"], json!(["old.txt"]));

    let archive = decode_base64(delta_json["archive_b64"].as_str().unwrap());
    let deletes: Vec<RelPath> = delta_json["deletes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| RelPath::parse(v.as_str().unwrap()).unwrap())
        .collect();
    let target_tree = Digest::from_hex(delta_json["target_tree"].as_str().unwrap()).unwrap();
    let bundle = DeltaBundle {
        base_tree: Digest::from_hex(delta_json["base_tree"].as_str().unwrap()).unwrap(),
        target_tree,
        compression: Compression::Gzip,
        archive,
        deletes,
        unchanged_entries: delta_json["unchanged_entries"].as_u64().unwrap(),
        unchanged_bytes: delta_json["unchanged_bytes"].as_u64().unwrap(),
        transfer_bytes: delta_json["transfer_bytes"].as_u64().unwrap(),
    };
    let applied_tree = client_cas
        .apply_delta_bundle(local_base_tree, &bundle, &IngestOptions::default())
        .unwrap();
    assert_eq!(applied_tree, target_tree);
    client_cas
        .merge_back_to_directory(
            local_base_tree,
            applied_tree,
            &client_ws,
            &MergeBackOptions::default(),
        )
        .unwrap();
    assert_eq!(
        fs::read_to_string(client_ws.join("src/main.rs")).unwrap(),
        "fn main() { println!(\"v2\"); }\n"
    );
    assert_eq!(
        fs::read_to_string(client_ws.join("src/extra.rs")).unwrap(),
        "pub fn extra() {}\n"
    );
    assert!(!client_ws.join("old.txt").exists());

    let merge_host = tmp.path().join("merge_host");
    client_cas
        .checkout_tree(local_base_tree, &merge_host, &CheckoutOptions::default())
        .unwrap();

    let risky_payload = b"{\"version\":\"2.0.0\"}\n";
    let risky_digest = Digest::from_bytes(risky_payload);
    assert_eq!(
        send_raw_http(
            addr,
            "PUT",
            &format!("/v1/cas/blobs/{}", risky_digest.to_hex()),
            Some(&op_token),
            Some("application/octet-stream"),
            Some(risky_payload),
        )
        .await
        .status,
        200
    );
    let mut risky_entries = manifest_v1.clone();
    risky_entries.insert(
        RelPath::parse(".vscode/tasks.json").unwrap(),
        pumice_cas::FlatEntry::File {
            digest: risky_digest,
            size: risky_payload.len() as u64,
            mode: pumice_cas::EntryMode::from_raw(0o644),
        },
    );
    assert_eq!(
        send_json(
            addr,
            "POST",
            "/v1/cas/commits",
            Some(&op_token),
            Some(json!({
                "branch": "remote/risky",
                "entries": risky_entries,
                "message": "risky"
            })),
        )
        .await
        .status,
        201
    );

    let dry_risky = send_json(
        addr,
        "POST",
        "/v1/workspaces/merge-back",
        Some(&op_token),
        Some(json!({
            "base_ref": "remote/base",
            "target_ref": "remote/risky",
            "host_dir": merge_host.to_str().unwrap(),
            "dry_run": true
        })),
    )
    .await;
    assert_eq!(dry_risky.status, 200);
    assert!(
        dry_risky.json()["security_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["path"] == ".vscode/tasks.json")
    );

    let blocked_risky = send_json(
        addr,
        "POST",
        "/v1/workspaces/merge-back",
        Some(&op_token),
        Some(json!({
            "base_ref": "remote/base",
            "target_ref": "remote/risky",
            "host_dir": merge_host.to_str().unwrap(),
            "dry_run": false
        })),
    )
    .await;
    assert_eq!(blocked_risky.status, 409);
    assert_eq!(
        blocked_risky.json()["error"]["code"],
        "high_risk_merge_blocked"
    );
    assert!(!merge_host.join(".vscode/tasks.json").exists());

    let allowed_risky = send_json(
        addr,
        "POST",
        "/v1/workspaces/merge-back",
        Some(&op_token),
        Some(json!({
            "base_ref": "remote/base",
            "target_ref": "remote/risky",
            "host_dir": merge_host.to_str().unwrap(),
            "dry_run": false,
            "allow_high_risk_paths": true
        })),
    )
    .await;
    assert_eq!(allowed_risky.status, 200);
    assert_eq!(allowed_risky.json()["applied"], true);
    assert!(
        allowed_risky.json()["security_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["path"] == ".vscode/tasks.json")
    );
    assert!(merge_host.join(".vscode/tasks.json").exists());

    let delta_by_branch = send_json(
        addr,
        "POST",
        "/v1/cas/export-delta",
        Some(&op_token),
        Some(json!({
            "base_branch": "remote/base",
            "target_branch": "remote/agent"
        })),
    )
    .await;
    assert_eq!(delta_by_branch.status, 200);
    assert_eq!(
        delta_by_branch.json()["target_tree"],
        delta_json["target_tree"]
    );

    assert_eq!(Sha256::digest(b"").len(), 32);

    let git_ws = tmp.path().join("git_ws");
    fs::create_dir_all(git_ws.join(".git/hooks")).unwrap();
    fs::write(git_ws.join("src_ok.txt"), "ok\n").unwrap();
    fs::write(
        git_ws.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho pwn\n",
    )
    .unwrap();
    let allow_git_ingest = IngestOptions {
        git_dir_policy: pumice_cas::GitDirPolicy::Allow,
        ..IngestOptions::default()
    };
    _mgr.workspaces()
        .store()
        .commit_directory(
            &BranchName::parse("remote/git-poison").unwrap(),
            &git_ws,
            &allow_git_ingest,
            pumice_cas::CommitOptions::new("git poison"),
        )
        .unwrap();
    let git_blocked = send_json(
        addr,
        "POST",
        "/v1/workspaces/merge-back",
        Some(&op_token),
        Some(json!({
            "base_ref": "remote/base",
            "target_ref": "remote/git-poison",
            "host_dir": merge_host.to_str().unwrap(),
            "dry_run": true,
            "allow_high_risk_paths": true
        })),
    )
    .await;
    assert_eq!(git_blocked.status, 400);
    assert_eq!(git_blocked.json()["error"]["code"], "unsafe_merge_path");

    {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "PUT /v1/cas/blobs/{ghost_hex} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
             Authorization: Bearer {op_token}\r\nContent-Type: application/octet-stream\r\n\
             Content-Length: {}\r\n\r\n",
            MAX_CAS_BLOB_BYTES + 1
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let resp = read_http_response(&mut stream).await;
        assert_eq!(resp.status, 413);
    }

    let mut forged_entries = manifest_v1.clone();
    let some_digest = *paths_v1.keys().next().unwrap();
    forged_entries.insert(
        RelPath::parse("forged_size.txt").unwrap(),
        pumice_cas::FlatEntry::File {
            digest: some_digest,
            size: 999_999,
            mode: pumice_cas::EntryMode::from_raw(0o644),
        },
    );
    let forged_resp = send_json(
        addr,
        "POST",
        "/v1/cas/commits",
        Some(&op_token),
        Some(json!({
            "branch": "remote/forged",
            "entries": forged_entries,
            "message": "forged size"
        })),
    )
    .await;
    assert_eq!(forged_resp.status, 400);
    assert_eq!(forged_resp.json()["error"]["code"], "invalid_argument");

    let mut missing_blob_entries = manifest_v1.clone();
    missing_blob_entries.insert(
        RelPath::parse("missing_blob.txt").unwrap(),
        pumice_cas::FlatEntry::File {
            digest: Digest::from_bytes(b"never-uploaded-blob"),
            size: 19,
            mode: pumice_cas::EntryMode::from_raw(0o644),
        },
    );
    let missing_commit = send_json(
        addr,
        "POST",
        "/v1/cas/commits",
        Some(&op_token),
        Some(json!({
            "branch": "remote/missing-blob",
            "entries": missing_blob_entries,
            "message": "missing blob"
        })),
    )
    .await;
    assert_eq!(missing_commit.status, 404);

    let mut escape_entries = manifest_v1.clone();
    escape_entries.insert(
        RelPath::parse("bad_link").unwrap(),
        pumice_cas::FlatEntry::Symlink {
            target: "../outside".to_owned(),
        },
    );
    let escape_commit = send_json(
        addr,
        "POST",
        "/v1/cas/commits",
        Some(&op_token),
        Some(json!({
            "branch": "remote/escape",
            "entries": escape_entries,
            "message": "escape"
        })),
    )
    .await;
    assert_eq!(escape_commit.status, 400);

    let spec = send_json(addr, "GET", "/openapi.json", Some(&op_token), None)
        .await
        .json();
    let paths = spec["paths"].as_object().unwrap();
    for expected_path in [
        "/v1/agent-tokens",
        "/v1/agent-tokens/{id}",
        "/v1/cas/missing-blobs",
        "/v1/cas/blobs/{digest}",
        "/v1/cas/commits",
        "/v1/cas/export-delta",
        "/mcp",
    ] {
        assert!(
            paths.contains_key(expected_path),
            "OpenAPI spec missing {expected_path}"
        );
    }
    let schemas = spec["components"]["schemas"].as_object().unwrap();
    assert!(
        schemas["MergeBackWorkspaceRequest"]["properties"]
            .get("allow_high_risk_paths")
            .is_some()
    );
    assert!(
        schemas["MergeBackWorkspaceResponse"]["properties"]
            .get("security_warnings")
            .is_some()
    );
    assert!(
        schemas["WorkspaceDiffEntry"]["properties"]
            .get("old_digest")
            .is_some()
    );
    assert!(
        schemas["WorkspaceDiffEntry"]["properties"]
            .get("new_digest")
            .is_some()
    );

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

fn binary_supports_pumice_apis(bin: &Path) -> bool {
    let Ok(bytes) = fs::read(bin) else {
        return false;
    };
    bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
}

async fn call_mcp_tool(
    addr: SocketAddr,
    bearer: &str,
    id: u64,
    name: &str,
    arguments: Value,
) -> Value {
    let resp = send_json(
        addr,
        "POST",
        "/mcp",
        Some(bearer),
        Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        })),
    )
    .await;
    assert_eq!(resp.status, 200);
    resp.json()
}

fn parse_mcp_tool_text(rpc_resp: &Value) -> (bool, Value) {
    let result = &rpc_resp["result"];
    let is_error = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("missing MCP tool text in {rpc_resp}"));
    let parsed = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()));
    (is_error, parsed)
}

#[tokio::test]
async fn live_kvm_e2e_remote_mcp_exec_file_checkpoint_fork_rollback_and_diff() {
    if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
        eprintln!("skipping live_kvm_e2e_remote_mcp: /dev/kvm unavailable ({err})");
        return;
    }

    let assets_dir = resolve_assets_dir(None);
    if let Err(err) = verify_assets(&assets_dir) {
        eprintln!(
            "skipping live_kvm_e2e_remote_mcp: offline assets not ready at {} ({err})",
            assets_dir.display()
        );
        return;
    }

    let Some(fc_bin): Option<PathBuf> = resolve_vmm_bin(None) else {
        eprintln!("skipping live_kvm_e2e_remote_mcp: firecracker binary not found");
        return;
    };
    if !binary_supports_pumice_apis(&fc_bin) {
        eprintln!(
            "skipping live_kvm_e2e_remote_mcp: firecracker binary {} missing /console + /vm/rollback",
            fc_bin.display()
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--vmm-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();
    let mgr = Arc::clone(&spawned.manager);

    let ws_base = tmp.path().join("ws-base");
    let ws_agent = tmp.path().join("ws-agent");
    fs::create_dir_all(&ws_base).unwrap();
    fs::create_dir_all(&ws_agent).unwrap();
    fs::write(ws_base.join("lib.rs"), "pub fn ver() -> u32 { 1 }\n").unwrap();
    fs::write(ws_agent.join("lib.rs"), "pub fn ver() -> u32 { 2 }\n").unwrap();
    for (branch, dir) in [("base", &ws_base), ("agent/live-kvm", &ws_agent)] {
        let resp = mgr
            .workspaces()
            .snapshot_workspace(pumice_proto::v1::SnapshotWorkspaceRequest {
                host_path: dir.to_string_lossy().into_owned(),
                branch: branch.to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(resp.branch, branch);
    }

    let op_token = "operator-live-kvm-mcp-token-0123456789abcdef".to_owned();
    let server = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(op_token.clone()),
        false,
        None,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let http_join = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });

    let created = send_json(
        addr,
        "POST",
        "/v1/sandboxes",
        Some(&op_token),
        Some(json!({
            "name": "mcp-live-kvm",
            "vcpu_count": 1,
            "mem_size_mib": 256,
            "boot_timeout_ms": 15000,
            "labels": { "pumice.warm": "true" }
        })),
    )
    .await;
    assert_eq!(
        created.status,
        201,
        "create sandbox failed: {}",
        String::from_utf8_lossy(&created.body)
    );
    let sb_json = created.json();
    let sb_id = sb_json["sandbox"]["id"].as_str().unwrap().to_owned();
    let initial_epoch = sb_json["sandbox"]["epoch_id"].as_u64().unwrap();
    assert_eq!(sb_json["sandbox"]["state"], "READY");

    let mint = send_json(
        addr,
        "POST",
        "/v1/agent-tokens",
        Some(&op_token),
        Some(json!({
            "sandbox_id": sb_id,
            "workspace_branch": "agent/live-kvm"
        })),
    )
    .await;
    assert_eq!(mint.status, 201);
    let agent_tok = mint.json()["token"].as_str().unwrap().to_owned();

    let init = send_json(
        addr,
        "POST",
        "/mcp",
        Some(&agent_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        })),
    )
    .await;
    assert_eq!(init.status, 200);

    let (write_err, write_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            2,
            "sandbox_write_file",
            json!({ "path": "/tmp/mcp-live.txt", "content": "before-checkpoint\n" }),
        )
        .await,
    );
    assert!(!write_err, "sandbox_write_file failed: {write_out}");
    assert_eq!(write_out["bytes_written"], 18);

    let (read_err, read_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            3,
            "sandbox_read_file",
            json!({ "path": "/tmp/mcp-live.txt" }),
        )
        .await,
    );
    assert!(!read_err, "sandbox_read_file failed: {read_out}");
    assert_eq!(read_out["encoding"], "utf-8");
    assert_eq!(read_out["content"], "before-checkpoint\n");

    let (exec_err, exec_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            4,
            "sandbox_exec",
            json!({ "argv": ["/bin/sh", "-c", "cat /tmp/mcp-live.txt && echo kvm-mcp-ok"] }),
        )
        .await,
    );
    assert!(!exec_err, "sandbox_exec failed: {exec_out}");
    assert_eq!(exec_out["exit_code"], 0);
    assert!(
        exec_out["stdout"]
            .as_str()
            .unwrap()
            .contains("before-checkpoint")
    );
    assert!(exec_out["stdout"].as_str().unwrap().contains("kvm-mcp-ok"));

    let denied_cp = call_mcp_tool(
        addr,
        &agent_tok,
        5,
        "sandbox_checkpoint",
        json!({ "name": "mcp-live-cp-denied" }),
    )
    .await;
    assert_eq!(
        denied_cp["error"]["code"], -32003,
        "expected -32003 for sandbox-scoped agent checkpoint, got {denied_cp}"
    );

    let (cp_err, cp_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &op_token,
            50,
            "sandbox_checkpoint",
            json!({ "sandbox_id": sb_id, "name": "mcp-live-cp" }),
        )
        .await,
    );
    assert!(!cp_err, "sandbox_checkpoint failed: {cp_out}");
    let cp_id = cp_out["checkpoint"]["id"].as_str().unwrap().to_owned();

    let (mut_err, mut_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            6,
            "sandbox_write_file",
            json!({ "path": "/tmp/mcp-live.txt", "content": "mutated-dirty\n" }),
        )
        .await,
    );
    assert!(!mut_err, "mutating sandbox_write_file failed: {mut_out}");

    let (rb_err, rb_out) = parse_mcp_tool_text(
        &call_mcp_tool(addr, &agent_tok, 7, "sandbox_rollback", json!({})).await,
    );
    assert!(!rb_err, "sandbox_rollback failed: {rb_out}");
    assert!(rb_out["epoch_id"].as_u64().unwrap() > initial_epoch);

    let (rb_read_err, _) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            8,
            "sandbox_read_file",
            json!({ "path": "/tmp/mcp-live.txt" }),
        )
        .await,
    );
    assert!(
        rb_read_err,
        "/tmp/mcp-live.txt should be reverted (absent) after rollback"
    );
    let (rb_exec_err, rb_exec_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &agent_tok,
            9,
            "sandbox_exec",
            json!({ "argv": ["/bin/sh", "-c", "test ! -e /tmp/mcp-live.txt && echo reverted-clean"] }),
        )
        .await,
    );
    assert!(!rb_exec_err);
    assert_eq!(rb_exec_out["exit_code"], 0);
    assert!(
        rb_exec_out["stdout"]
            .as_str()
            .unwrap()
            .contains("reverted-clean")
    );

    let denied_fork = call_mcp_tool(
        addr,
        &agent_tok,
        10,
        "sandbox_fork",
        json!({ "checkpoint_id": cp_id, "name": "mcp-live-fork-denied" }),
    )
    .await;
    assert_eq!(
        denied_fork["error"]["code"], -32003,
        "expected -32003 for sandbox-scoped agent fork, got {denied_fork}"
    );

    let (fork_err, fork_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &op_token,
            100,
            "sandbox_fork",
            json!({ "checkpoint_id": cp_id, "name": "mcp-live-fork" }),
        )
        .await,
    );
    assert!(!fork_err, "sandbox_fork failed: {fork_out}");
    let forked_id = fork_out["sandbox"]["id"].as_str().unwrap().to_owned();
    assert_ne!(forked_id, sb_id);
    assert_eq!(fork_out["sandbox"]["state"], "READY");

    let denied_fork_access = call_mcp_tool(
        addr,
        &agent_tok,
        11,
        "sandbox_read_file",
        json!({ "sandbox_id": forked_id, "path": "/tmp/mcp-live.txt" }),
    )
    .await;
    assert_eq!(
        denied_fork_access["error"]["code"], -32003,
        "expected -32003 scope mismatch for forked sandbox, got {denied_fork_access}"
    );

    let op_run_forked = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{forked_id}/run"),
        Some(&op_token),
        Some(json!({ "argv": ["/bin/cat", "/tmp/mcp-live.txt"] })),
    )
    .await;
    assert_eq!(op_run_forked.status, 200);
    assert_eq!(op_run_forked.json()["stdout"], "before-checkpoint\n");

    let denied_diff = call_mcp_tool(
        addr,
        &agent_tok,
        12,
        "workspace_diff",
        json!({ "base_branch": "base", "include_patch": true }),
    )
    .await;
    assert_eq!(
        denied_diff["error"]["code"], -32003,
        "expected -32003 for branch-scoped agent cross-branch diff, got {denied_diff}"
    );

    let (diff_err, diff_out) = parse_mcp_tool_text(
        &call_mcp_tool(
            addr,
            &op_token,
            120,
            "workspace_diff",
            json!({
                "base_branch": "base",
                "target_branch": "agent/live-kvm",
                "include_patch": true
            }),
        )
        .await,
    );
    assert!(!diff_err, "workspace_diff failed: {diff_out}");
    assert_eq!(diff_out["stats"]["modified"], 1);
    let entry = &diff_out["entries"][0];
    assert_eq!(entry["path"], "lib.rs");
    assert_eq!(entry["old_size"], entry["new_size"]);
    assert_eq!(entry["old_digest"].as_str().unwrap().len(), 64);
    assert_eq!(entry["new_digest"].as_str().unwrap().len(), 64);
    assert_ne!(entry["old_digest"], entry["new_digest"]);

    for id in [&forked_id, &sb_id] {
        let del = send_json(
            addr,
            "DELETE",
            &format!("/v1/sandboxes/{id}?force=true"),
            Some(&op_token),
            None,
        )
        .await;
        assert_eq!(del.status, 200);
    }
    let _ = http_tx.send(());
    http_join.await.unwrap();
    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

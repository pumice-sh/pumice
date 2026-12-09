#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hyper_util::rt::TokioIo;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::http_gateway::{HttpGatewayServer, MAX_FILE_COPY_UPLOAD_BYTES};
use pumice_daemon::server::DaemonServer;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    PtyConfig, RunCommandRequest, RunInteractiveRequest, run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyFormat as WireCopyFormat, CopyStart, ErrorCode,
    ErrorPayload, ExecExit, ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame,
    MsgType,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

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

async fn connect_channel(sock: &Path) -> Channel {
    let sock_path = sock.to_path_buf();
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = sock_path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
        }))
        .await
        .unwrap()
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

fn collect_refs(val: &Value, refs: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get("$ref") {
                refs.push(r.clone());
            }
            for v in map.values() {
                collect_refs(v, refs);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_refs(v, refs);
            }
        }
        _ => {}
    }
}

fn extract_path_template_params(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let close = after.find('}').expect("unclosed '{' in OpenAPI path");
        out.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    out
}

#[tokio::test]
async fn openapi_spec_has_valid_refs_unique_operations_and_path_parameters() {
    let tmp = TempDir::new().unwrap();
    let bound = DaemonServer::bind(make_test_config(&tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), mgr, None)
        .await
        .unwrap();
    let addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    let spec = send_json(addr, "GET", "/openapi.json", None, None)
        .await
        .json();
    assert_eq!(spec["openapi"], "3.1.0");
    assert!(spec["info"]["title"].is_string());
    assert!(spec["info"]["version"].is_string());

    let schemas = spec["components"]["schemas"].as_object().unwrap();
    let mut refs = Vec::new();
    collect_refs(&spec, &mut refs);
    assert!(!refs.is_empty());
    for r in refs {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unexpected $ref format: {r}"));
        assert!(
            schemas.contains_key(name),
            "dangling OpenAPI $ref to missing schema: {r}"
        );
    }

    let paths = spec["paths"].as_object().unwrap();
    let mut op_ids = HashSet::new();
    for (path, item) in paths {
        let expected_path_params = extract_path_template_params(path);
        let item_obj = item.as_object().unwrap();
        assert!(!item_obj.is_empty(), "empty path item for {path}");
        for (method, op) in item_obj {
            let op_id = op["operationId"]
                .as_str()
                .unwrap_or_else(|| panic!("missing operationId for {method} {path}"));
            assert!(
                op_ids.insert(op_id.to_string()),
                "duplicate operationId: {op_id}"
            );
            assert!(
                op["responses"].as_object().is_some_and(|r| !r.is_empty()),
                "missing responses for {method} {path}"
            );

            let mut declared_params = HashSet::new();
            let mut declared_path_params = HashSet::new();
            if let Some(params) = op.get("parameters").and_then(Value::as_array) {
                for p in params {
                    let pname = p["name"].as_str().unwrap();
                    let pin = p["in"].as_str().unwrap();
                    assert!(
                        declared_params.insert((pname.to_string(), pin.to_string())),
                        "duplicate parameter ({pname}, {pin}) in {method} {path}"
                    );
                    if pin == "path" {
                        assert_eq!(
                            p["required"],
                            Value::Bool(true),
                            "path param {pname} in {method} {path} must be required"
                        );
                        declared_path_params.insert(pname.to_string());
                    }
                }
            }
            for tpl_param in &expected_path_params {
                assert!(
                    declared_path_params.contains(tpl_param),
                    "path param {{{tpl_param}}} missing from parameters in {method} {path}"
                );
            }
        }
    }

    let healthz = &paths["/v1/healthz"]["get"];
    assert_eq!(healthz["security"], json!([]));
    assert!(healthz["responses"].get("401").is_none());

    let list_sb_params = paths["/v1/sandboxes"]["get"]["parameters"]
        .as_array()
        .unwrap();
    assert!(
        list_sb_params
            .iter()
            .any(|p| p["name"] == "parent_checkpoint_id")
    );

    let run_stream = &paths["/v1/sandboxes/{id}/run/stream"]["post"];
    assert_eq!(run_stream["operationId"], "runCommandStream");
    assert_eq!(
        run_stream["responses"]["200"]["content"]["application/x-ndjson"]["schema"]["$ref"],
        "#/components/schemas/RunCommandStreamEvent"
    );
    let files_put = &paths["/v1/sandboxes/{id}/files"]["put"];
    assert_eq!(files_put["operationId"], "copyToSandbox");
    assert!(files_put["responses"].get("413").is_some());
    assert_eq!(
        files_put["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/CopyToSandboxResponse"
    );
    let files_get = &paths["/v1/sandboxes/{id}/files"]["get"];
    assert_eq!(files_get["operationId"], "copyFromSandbox");
    let files_get_params = files_get["parameters"].as_array().unwrap();
    assert!(
        files_get_params
            .iter()
            .any(|p| p["name"] == "path" && p["in"] == "query" && p["required"] == true)
    );
    assert!(
        files_get_params
            .iter()
            .any(|p| p["name"] == "format" && p["in"] == "query")
    );

    let _ = http_tx.send(());
    let _ = grpc_tx.send(());
    http_task.await.unwrap();
    grpc_task.await.unwrap();
}

#[tokio::test]
async fn active_pty_session_list_and_close_via_http_and_null_fields_and_merge_back() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp);
    let sock_path = cfg.socket_path.clone();

    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&mgr), None)
        .await
        .unwrap();
    let http_addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    let ctrl_sock = tmp.path().join("ctrl-http-pty.sock");
    let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
    let saw_cancel = Arc::new(tokio::sync::Notify::new());
    let saw_cancel_bg = Arc::clone(&saw_cancel);
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = console_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let _ = ExecStart::decode(&frame.payload).unwrap();
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"pty-online\n".to_vec(),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                MsgType::ExecStdin => {
                    let stdin = ExecStdin::decode(&frame.payload).unwrap();
                    if stdin.eof {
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
                }
                MsgType::ExecCancel => {
                    saw_cancel_bg.notify_one();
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
    mgr.register_managed_sandbox("sb-http-pty".into(), String::new(), None, Some(console))
        .unwrap();

    let mut grpc_client = SandboxServiceClient::new(connect_channel(&sock_path).await);
    let (in_tx, in_rx) = mpsc::channel(8);
    in_tx
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-http-pty".into(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    rows: 24,
                    cols: 80,
                    term: "xterm-256color".into(),
                    session_id: "sess-http-1".into(),
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut pty_out = grpc_client
        .run_interactive(ReceiverStream::new(in_rx))
        .await
        .unwrap()
        .into_inner();
    let first_ev = pty_out.next().await.unwrap().unwrap();
    assert!(matches!(
        first_ev.event,
        Some(run_command_event::Event::Stdout(ref b)) if b == b"pty-online\n"
    ));

    let list_resp = send_json(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-http-pty/pty-sessions",
        None,
        None,
    )
    .await;
    assert_eq!(list_resp.status, 200);
    let list_json = list_resp.json();
    let sessions = list_json["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["session_id"], "sess-http-1");
    assert_eq!(sessions[0]["sandbox_id"], "sb-http-pty");
    assert_eq!(sessions[0]["state"], "ATTACHED");
    assert_eq!(sessions[0]["cols"], 80);
    assert_eq!(sessions[0]["rows"], 24);
    assert_eq!(sessions[0]["argv"], json!(["/bin/sh"]));

    let close_resp = send_json(
        http_addr,
        "DELETE",
        "/v1/sandboxes/sb-http-pty/pty-sessions/sess-http-1?signal=15",
        None,
        None,
    )
    .await;
    assert_eq!(close_resp.status, 200);
    assert_eq!(
        close_resp.json(),
        json!({
            "sandbox_id": "sb-http-pty",
            "session_id": "sess-http-1",
            "closed": true
        })
    );
    tokio::time::timeout(Duration::from_secs(2), saw_cancel.notified())
        .await
        .expect("guest should receive ExecCancel when HTTP closes PTY session");

    let list_after = send_json(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-http-pty/pty-sessions",
        None,
        None,
    )
    .await;
    assert_eq!(list_after.status, 200);
    assert_eq!(list_after.json()["sessions"], json!([]));

    let run_nulls = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-http-pty/run",
        None,
        Some(json!({
            "argv": [],
            "env": null,
            "cwd": null,
            "timeout_ms": null
        })),
    )
    .await;
    assert_eq!(run_nulls.status, 400);
    assert_eq!(run_nulls.json()["error"]["code"], "invalid_argument");
    assert!(
        run_nulls.json()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("argv"),
        "expected argv validation error, got {}",
        run_nulls.json()
    );

    let reload_nulls = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-http-pty/reload-secrets",
        None,
        Some(json!({ "secrets": null })),
    )
    .await;
    assert_eq!(reload_nulls.status, 412);
    assert_eq!(reload_nulls.json()["error"]["code"], "failed_precondition");

    let base_ws = tmp.path().join("ws-base");
    let modified_ws = tmp.path().join("ws-mod");
    let target_host_dir = tmp.path().join("ws-target");
    fs::create_dir_all(&base_ws).unwrap();
    fs::create_dir_all(&modified_ws).unwrap();
    fs::create_dir_all(&target_host_dir).unwrap();
    fs::write(base_ws.join("app.txt"), "v1\n").unwrap();
    fs::write(target_host_dir.join("app.txt"), "v1\n").unwrap();
    fs::write(modified_ws.join("app.txt"), "v2-from-cas\n").unwrap();
    fs::write(modified_ws.join("added.txt"), "new-file\n").unwrap();

    assert_eq!(
        send_json(
            http_addr,
            "POST",
            "/v1/workspaces/snapshot",
            None,
            Some(json!({
                "host_path": base_ws.to_str().unwrap(),
                "branch": "base-branch",
                "message": "base",
                "author": null,
                "git_repo": null
            })),
        )
        .await
        .status,
        201
    );
    assert_eq!(
        send_json(
            http_addr,
            "POST",
            "/v1/workspaces/snapshot",
            None,
            Some(json!({
                "host_path": modified_ws.to_str().unwrap(),
                "branch": "feature/encoded-slash",
                "message": "mod"
            })),
        )
        .await
        .status,
        201
    );

    let merge_applied = send_json(
        http_addr,
        "POST",
        "/v1/workspaces/merge-back",
        None,
        Some(json!({
            "base_ref": "base-branch",
            "target_ref": "feature/encoded-slash",
            "host_dir": target_host_dir.to_str().unwrap(),
            "dry_run": false,
            "drift_policy": "FAIL_ON_CONFLICT",
            "git_mode": "NONE"
        })),
    )
    .await;
    assert_eq!(
        merge_applied.status,
        200,
        "{}",
        String::from_utf8_lossy(&merge_applied.body)
    );
    let merge_json = merge_applied.json();
    assert_eq!(merge_json["applied"], true);
    assert_eq!(merge_json["dry_run"], false);
    assert_eq!(
        fs::read_to_string(target_host_dir.join("app.txt")).unwrap(),
        "v2-from-cas\n"
    );
    assert_eq!(
        fs::read_to_string(target_host_dir.join("added.txt")).unwrap(),
        "new-file\n"
    );

    let del_encoded = send_json(
        http_addr,
        "DELETE",
        "/v1/workspaces/branches/feature%2Fencoded-slash",
        None,
        None,
    )
    .await;
    assert_eq!(del_encoded.status, 200);
    assert_eq!(del_encoded.json(), json!({ "deleted": true }));

    mock_guest.abort();
    let _ = http_tx.send(());
    let _ = grpc_tx.send(());
    http_task.await.unwrap();
    grpc_task.await.unwrap();
}

#[test]
fn pumiced_binary_rejects_empty_http_auth_token_before_binding_socket() {
    let bin = env!("CARGO_BIN_EXE_pumiced");
    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");

    let out = std::process::Command::new(bin)
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--assets-dir",
            assets.to_str().unwrap(),
            "--http-addr",
            "127.0.0.1:0",
            "--http-auth-token",
            "",
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ])
        .output()
        .unwrap();

    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("empty"),
        "expected empty token error in stderr, got: {stderr}"
    );
    assert!(
        !sock.exists(),
        "socket should not be created when --http-auth-token validation fails"
    );
}

#[tokio::test]
async fn ndjson_run_stream_and_binary_file_copy_and_64mib_limit_roundtrip() {
    #[derive(Clone)]
    struct StoredEntry {
        format: WireCopyFormat,
        mode: u32,
        bytes: Vec<u8>,
    }

    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp);
    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&mgr), None)
        .await
        .unwrap();
    let http_addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    let store: Arc<Mutex<HashMap<String, StoredEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let ctrl_sock = tmp.path().join("ctrl-http-io.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();
    let store_bg = Arc::clone(&store);
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut active_uploads: HashMap<u64, (CopyStart, Vec<u8>)> = HashMap::new();

        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let req = ExecStart::decode(&frame.payload).unwrap();
                    if req.argv.first().map(String::as_str) == Some("mid-stream-fail") {
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecStdout,
                                FLAG_NONE,
                                ep,
                                req_id,
                                b"partial\n".to_vec(),
                            )
                            .unwrap(),
                        )
                        .await;
                        drop(conn);
                        return;
                    }
                    if req.argv.first().map(String::as_str) == Some("incremental") {
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecStdout,
                                FLAG_NONE,
                                ep,
                                req_id,
                                b"first-line\n".to_vec(),
                            )
                            .unwrap(),
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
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
                            duration_ms: 250,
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
                        continue;
                    }
                    if req.argv.first().map(String::as_str) == Some("timed-out") {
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
                            exit_code: -1,
                            signal: 9,
                            status: ExecExitStatus::TimedOut,
                            duration_ms: 50,
                            error_message: "command timed out".to_string(),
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
                        continue;
                    }
                    if req.argv.first().map(String::as_str) == Some("slow") {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"hello-\xff\x00\xfe\n".to_vec(),
                        )
                        .unwrap(),
                    )
                    .await;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStderr,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"warn-line\n".to_vec(),
                        )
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
                        duration_ms: 12,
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
                            active_uploads.insert(req_id, (start, Vec::new()));
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        CopyDirection::GuestToHost => {
                            let entry = store_bg.lock().await.get(&start.guest_path).cloned();
                            let Some(entry) = entry else {
                                let err = ErrorPayload {
                                    code: ErrorCode::NotFound,
                                    message: format!("guest file not found: {}", start.guest_path),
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
                            if start.format == WireCopyFormat::SingleFile
                                && entry.format != WireCopyFormat::SingleFile
                            {
                                let err = ErrorPayload {
                                    code: ErrorCode::InvalidArgument,
                                    message: "guest_path is a directory".to_string(),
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
                            }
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
                            for chunk in entry.bytes.chunks(64 * 1024) {
                                write_wire_frame(
                                    &mut conn,
                                    Frame::new(
                                        MsgType::CopyChunk,
                                        FLAG_NONE,
                                        ep,
                                        req_id,
                                        chunk.to_vec(),
                                    )
                                    .unwrap(),
                                )
                                .await;
                            }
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
                    if let Some((_start, data)) = active_uploads.get_mut(&req_id) {
                        data.extend_from_slice(&frame.payload);
                        let is_eof = (frame.header.flags & FLAG_EOF) != 0;
                        if !is_eof && !frame.payload.is_empty() {
                            let fc = pumice_proto::wire::FlowCredit {
                                credit_bytes: u32::try_from(frame.payload.len())
                                    .unwrap_or(u32::MAX),
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::FlowCredit, FLAG_NONE, ep, req_id, fc.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        if is_eof {
                            let (start, data) = active_uploads.remove(&req_id).unwrap();
                            let bytes_len = data.len() as u64;
                            let files_transferred = match start.format {
                                WireCopyFormat::SingleFile => 1,
                                WireCopyFormat::Tar => {
                                    let mut ar = tar::Archive::new(data.as_slice());
                                    ar.entries().unwrap().count() as u64
                                }
                                WireCopyFormat::TarGz => {
                                    let mut ar = tar::Archive::new(GzDecoder::new(data.as_slice()));
                                    ar.entries().unwrap().count() as u64
                                }
                            };
                            store_bg.lock().await.insert(
                                start.guest_path,
                                StoredEntry {
                                    format: start.format,
                                    mode: start.mode,
                                    bytes: data,
                                },
                            );
                            let done = CopyDone {
                                bytes_transferred: bytes_len,
                                files_transferred,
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
    mgr.register_managed_sandbox("sb-io".into(), String::new(), None, Some(console))
        .unwrap();

    let bad_argv = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-io/run/stream",
        None,
        Some(json!({ "argv": [] })),
    )
    .await;
    assert_eq!(bad_argv.status, 400);
    assert_eq!(bad_argv.json()["error"]["code"], "invalid_argument");

    let bad_json = send_raw_http(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-io/run/stream",
        None,
        Some("application/json"),
        Some(b"{not-json"),
    )
    .await;
    assert_eq!(bad_json.status, 400);
    assert_eq!(bad_json.json()["error"]["code"], "invalid_argument");

    let missing_sb = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/missing/run/stream",
        None,
        Some(json!({ "argv": ["echo", "hi"] })),
    )
    .await;
    assert_eq!(missing_sb.status, 404);
    assert_eq!(missing_sb.json()["error"]["code"], "not_found");

    let busy_addr = http_addr;
    let slow_task = tokio::spawn(async move {
        send_json(
            busy_addr,
            "POST",
            "/v1/sandboxes/sb-io/run/stream",
            None,
            Some(json!({ "argv": ["slow"] })),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let busy_resp = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-io/run/stream",
        None,
        Some(json!({ "argv": ["echo", "nope"] })),
    )
    .await;
    assert_eq!(busy_resp.status, 412);
    assert_eq!(busy_resp.json()["error"]["code"], "failed_precondition");

    let busy_put = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/busy",
        None,
        Some("application/octet-stream"),
        Some(b"hi"),
    )
    .await;
    assert_eq!(busy_put.status, 412);
    assert_eq!(busy_put.json()["error"]["code"], "failed_precondition");

    let busy_get = send_raw_http(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-io/files?path=/tmp/busy",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(busy_get.status, 412);
    assert_eq!(busy_get.json()["error"]["code"], "failed_precondition");

    let slow_resp = slow_task.await.unwrap();
    assert_eq!(slow_resp.status, 200);
    assert_eq!(
        slow_resp.headers.get("content-type").map(String::as_str),
        Some("application/x-ndjson; charset=utf-8")
    );
    assert_eq!(
        slow_resp.headers.get("cache-control").map(String::as_str),
        Some("no-cache")
    );
    let slow_lines: Vec<Value> = String::from_utf8(slow_resp.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(slow_lines.len(), 3);
    assert_eq!(slow_lines[0]["type"], "stdout");
    assert_eq!(slow_lines[0]["data_b64"], "aGVsbG8t/wD+Cg==");
    assert_eq!(
        slow_lines[0]["data"],
        String::from_utf8_lossy(b"hello-\xff\x00\xfe\n").as_ref()
    );
    assert_eq!(slow_lines[1]["type"], "stderr");
    assert_eq!(slow_lines[1]["data"], "warn-line\n");
    assert_eq!(
        slow_lines[2],
        json!({
            "type": "exit",
            "exit_code": 0,
            "signal": 0,
            "status": "EXITED",
            "timed_out": false,
            "cancelled": false,
            "error_message": "",
            "duration_ms": 12
        })
    );

    let bin_bytes: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    let expected_sha = format!("{:x}", Sha256::digest(&bin_bytes));
    let put_bin = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/blob.bin&format=SINGLE_FILE&mode=493",
        None,
        Some("application/octet-stream"),
        Some(&bin_bytes),
    )
    .await;
    assert_eq!(
        put_bin.status,
        200,
        "{}",
        String::from_utf8_lossy(&put_bin.body)
    );
    let put_json = put_bin.json();
    assert_eq!(put_json["bytes_transferred"], bin_bytes.len() as u64);
    assert_eq!(put_json["files_transferred"], 1);
    assert_eq!(put_json["bytes_written"], bin_bytes.len() as u64);
    assert_eq!(put_json["sha256"], expected_sha);

    let get_bin = send_raw_http(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-io/files?path=/tmp/blob.bin&format=single_file",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(get_bin.status, 200);
    assert_eq!(
        get_bin.headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("SINGLE_FILE")
    );
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-file-mode")
            .map(String::as_str),
        Some("493")
    );
    let expected_len = bin_bytes.len().to_string();
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-total-bytes")
            .map(String::as_str),
        Some(expected_len.as_str())
    );
    assert_eq!(get_bin.body, bin_bytes);

    let mut tar_gz_buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_gz_buf, Compression::default());
        let mut builder = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        let data = b"\xde\xad\xbe\xef";
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o640);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "dir/item.bin", &data[..])
            .unwrap();
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap();
    }
    let put_tar = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/archive_dir&format=TAR_GZ",
        None,
        Some("application/gzip"),
        Some(&tar_gz_buf),
    )
    .await;
    assert_eq!(put_tar.status, 200);
    assert_eq!(put_tar.json()["files_transferred"], 1);

    let get_tar = send_raw_http(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-io/files?path=/tmp/archive_dir",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(get_tar.status, 200);
    assert_eq!(
        get_tar.headers.get("content-type").map(String::as_str),
        Some("application/gzip")
    );
    assert_eq!(
        get_tar
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("TAR_GZ")
    );
    assert_eq!(get_tar.body, tar_gz_buf);

    for (method, uri, code) in [
        ("PUT", "/v1/sandboxes/sb-io/files", 400),
        ("PUT", "/v1/sandboxes/sb-io/files?path=relative/bad", 400),
        (
            "PUT",
            "/v1/sandboxes/sb-io/files?path=/tmp/a&format=zip",
            400,
        ),
        (
            "PUT",
            "/v1/sandboxes/sb-io/files?path=/tmp/a&mode=nope",
            400,
        ),
        ("PUT", "/v1/sandboxes/missing/files?path=/tmp/a", 404),
        ("GET", "/v1/sandboxes/sb-io/files", 400),
        ("GET", "/v1/sandboxes/sb-io/files?path=/tmp/../escape", 400),
        (
            "GET",
            "/v1/sandboxes/sb-io/files?path=/tmp/a&format=zip",
            400,
        ),
        (
            "GET",
            "/v1/sandboxes/sb-io/files?path=/tmp/does-not-exist",
            404,
        ),
        ("GET", "/v1/sandboxes/missing/files?path=/tmp/a", 404),
    ] {
        let resp = send_raw_http(http_addr, method, uri, None, None, None).await;
        assert_eq!(resp.status, code, "{method} {uri}");
        assert!(resp.json()["error"]["code"].is_string());
    }

    let mut cl_stream = TcpStream::connect(http_addr).await.unwrap();
    let cl_req = format!(
        "PUT /v1/sandboxes/sb-io/files?path=/tmp/too-big HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        MAX_FILE_COPY_UPLOAD_BYTES + 1
    );
    cl_stream.write_all(cl_req.as_bytes()).await.unwrap();
    cl_stream.flush().await.unwrap();
    let cl_resp = read_http_response(&mut cl_stream).await;
    assert_eq!(cl_resp.status, 413);
    assert_eq!(cl_resp.json()["error"]["code"], "invalid_argument");

    let mut chunk_stream = TcpStream::connect(http_addr).await.unwrap();
    let chunk_head = format!(
        "PUT /v1/sandboxes/sb-io/files?path=/tmp/too-big-chunked HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    chunk_stream.write_all(chunk_head.as_bytes()).await.unwrap();
    let block = vec![b'A'; 1024 * 1024];
    let block_hdr = format!("{:x}\r\n", block.len());
    for _ in 0..64 {
        if chunk_stream.write_all(block_hdr.as_bytes()).await.is_err()
            || chunk_stream.write_all(&block).await.is_err()
            || chunk_stream.write_all(b"\r\n").await.is_err()
        {
            break;
        }
    }
    let _ = chunk_stream.write_all(b"1\r\nZ\r\n0\r\n\r\n").await;
    let _ = chunk_stream.flush().await;
    let chunk_resp = read_http_response(&mut chunk_stream).await;
    assert_eq!(chunk_resp.status, 413);
    assert_eq!(chunk_resp.json()["error"]["code"], "invalid_argument");

    let mut inc_stream = TcpStream::connect(http_addr).await.unwrap();
    let inc_body = serde_json::to_vec(&json!({ "argv": ["incremental"] })).unwrap();
    let inc_req = format!(
        "POST /v1/sandboxes/sb-io/run/stream HTTP/1.1\r\nHost: {http_addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        inc_body.len()
    );
    inc_stream.write_all(inc_req.as_bytes()).await.unwrap();
    inc_stream.write_all(&inc_body).await.unwrap();
    inc_stream.flush().await.unwrap();
    let mut inc_buf = Vec::new();
    let mut tmp_chunk = [0u8; 4096];
    let first_line_found = tokio::time::timeout(Duration::from_millis(150), async {
        loop {
            let n = inc_stream.read(&mut tmp_chunk).await.unwrap();
            assert!(n > 0, "stream closed before first NDJSON event");
            inc_buf.extend_from_slice(&tmp_chunk[..n]);
            if String::from_utf8_lossy(&inc_buf).contains("\"first-line\\n\"") {
                break;
            }
        }
    })
    .await;
    assert!(
        first_line_found.is_ok(),
        "expected first NDJSON stdout line before 250ms command exit, got: {}",
        String::from_utf8_lossy(&inc_buf)
    );
    inc_stream.read_to_end(&mut inc_buf).await.unwrap();
    let inc_sep = inc_buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let inc_decoded = decode_chunked(&inc_buf[inc_sep + 4..]);
    let inc_events: Vec<Value> = String::from_utf8(inc_decoded)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(inc_events.len(), 2);
    assert_eq!(inc_events[0]["type"], "stdout");
    assert_eq!(inc_events[0]["data"], "first-line\n");
    assert_eq!(inc_events[1]["type"], "exit");
    assert_eq!(inc_events[1]["status"], "EXITED");

    let to_resp = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-io/run/stream",
        None,
        Some(json!({ "argv": ["timed-out"] })),
    )
    .await;
    assert_eq!(to_resp.status, 200);
    let to_events: Vec<Value> = String::from_utf8(to_resp.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(to_events.len(), 1);
    assert_eq!(to_events[0]["type"], "exit");
    assert_eq!(to_events[0]["status"], "TIMED_OUT");
    assert_eq!(to_events[0]["timed_out"], true);
    assert_eq!(to_events[0]["cancelled"], false);

    let mut raw_tar = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut raw_tar);
        let mut hdr = tar::Header::new_gnu();
        let data = b"uncompressed-tar";
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "plain.txt", &data[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let put_raw_tar = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/raw_tar_dir&format=tar",
        None,
        Some("application/x-tar"),
        Some(&raw_tar),
    )
    .await;
    assert_eq!(put_raw_tar.status, 200);
    assert_eq!(put_raw_tar.json()["files_transferred"], 1);

    let get_raw_tar = send_raw_http(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-io/files?path=/tmp/raw_tar_dir&format=tar",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(get_raw_tar.status, 200);
    assert_eq!(
        get_raw_tar.headers.get("content-type").map(String::as_str),
        Some("application/x-tar")
    );
    assert_eq!(
        get_raw_tar
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("TAR")
    );
    assert_eq!(get_raw_tar.body, raw_tar);

    let put_empty = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/empty.bin",
        None,
        Some("application/octet-stream"),
        Some(b""),
    )
    .await;
    assert_eq!(put_empty.status, 200);
    assert_eq!(put_empty.json()["bytes_written"], 0);

    let get_empty = send_raw_http(
        http_addr,
        "GET",
        "/v1/sandboxes/sb-io/files?path=/tmp/empty.bin&format=single_file",
        None,
        None,
        None,
    )
    .await;
    assert_eq!(get_empty.status, 200);
    assert_eq!(
        get_empty
            .headers
            .get("x-pumice-total-bytes")
            .map(String::as_str),
        Some("0")
    );
    assert!(get_empty.body.is_empty());

    let exact_64mib = vec![0x5Au8; MAX_FILE_COPY_UPLOAD_BYTES];
    let exact_sha = format!("{:x}", Sha256::digest(&exact_64mib));
    let put_exact = send_raw_http(
        http_addr,
        "PUT",
        "/v1/sandboxes/sb-io/files?path=/tmp/exact64m.bin&format=single_file",
        None,
        Some("application/octet-stream"),
        Some(&exact_64mib),
    )
    .await;
    assert_eq!(
        put_exact.status,
        200,
        "{}",
        String::from_utf8_lossy(&put_exact.body)
    );
    assert_eq!(
        put_exact.json()["bytes_written"],
        MAX_FILE_COPY_UPLOAD_BYTES as u64
    );
    assert_eq!(put_exact.json()["sha256"], exact_sha);

    let mid_err = send_json(
        http_addr,
        "POST",
        "/v1/sandboxes/sb-io/run/stream",
        None,
        Some(json!({ "argv": ["mid-stream-fail"] })),
    )
    .await;
    assert_eq!(mid_err.status, 200);
    let mid_events: Vec<Value> = String::from_utf8(mid_err.body)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mid_events.len(), 2);
    assert_eq!(mid_events[0]["type"], "stdout");
    assert_eq!(mid_events[0]["data"], "partial\n");
    assert_eq!(mid_events[1]["type"], "error");
    assert_eq!(mid_events[1]["code"], "internal");

    mock_guest.abort();
    let _ = http_tx.send(());
    let _ = grpc_tx.send(());
    http_task.await.unwrap();
    grpc_task.await.unwrap();
}

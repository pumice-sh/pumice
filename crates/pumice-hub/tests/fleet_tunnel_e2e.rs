#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use clap::Parser;
use http::header::{
    AUTHORIZATION, CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use pumice_hub::HubServer;
use pumice_hub::config::{HubArgs, HubConfig};
use pumice_tunnel::{
    MAX_TUNNEL_BODY_BYTES, TunnelMessage, TunnelRequestMeta, TunnelResponseMeta, WsOpcode,
    compute_ws_accept, decode_message, encode_message, generate_ws_key, read_ws_frame,
    write_ws_frame,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-tunnel-operator-secret-0123456789";

#[derive(Clone)]
struct TunnelMockHost {
    node_id: String,
    sandboxes: Arc<Mutex<HashMap<String, String>>>,
    lease_tokens: Arc<Mutex<HashMap<String, String>>>,
    seq: Arc<AtomicUsize>,
    run_calls: Arc<AtomicUsize>,
}

impl TunnelMockHost {
    fn new(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_owned(),
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            lease_tokens: Arc::new(Mutex::new(HashMap::new())),
            seq: Arc::new(AtomicUsize::new(0)),
            run_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{prefix}-{}-{n}", self.node_id)
    }

    fn handle_request(&self, meta: &TunnelRequestMeta, body: &[u8]) -> (u16, Value) {
        let auth = meta
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| v.as_str());
        let is_op = auth == Some(&format!("Bearer {HOST_OP_TOK}"));

        match (meta.method.as_str(), meta.path_and_query.as_str()) {
            ("GET", "/v1/node/status") => {
                if !is_op {
                    return (401, json!({ "error": "unauthorized" }));
                }
                (
                    200,
                    json!({
                        "node_id": self.node_id,
                        "daemon_version": "0.6.0",
                        "arch": std::env::consts::ARCH,
                        "labels": { "tier": "untrusted-pr" },
                        "kvm_available": true,
                        "assets_valid": true,
                        "rootfs_fs_mode": "ext4",
                        "ficlone_supported": true,
                        "mem_total_mib": 32_768,
                        "mem_available_mib": 24_576,
                        "mem_reserve_mib": 1024,
                        "active_sandboxes": self.sandboxes.lock().unwrap().len(),
                        "max_sandboxes": 32,
                        "spare_pool_warm": 2,
                        "warm_checkpoints": [],
                        "cache_keys": [],
                    }),
                )
            }
            ("POST", "/v1/sandboxes") => {
                if !is_op {
                    return (401, json!({}));
                }
                let id = self.next_id("sb");
                self.sandboxes
                    .lock()
                    .unwrap()
                    .insert(id.clone(), "created".to_owned());
                (201, json!({ "sandbox": { "id": id } }))
            }
            ("POST", "/v1/lease-tokens") => {
                if !is_op {
                    return (401, json!({}));
                }
                let req: Value = serde_json::from_slice(body).unwrap();
                let sb = req["sandbox_id"].as_str().unwrap().to_owned();
                let tid = self.next_id("lstok");
                let raw = format!("pm_ls_mock_{tid}");
                self.lease_tokens
                    .lock()
                    .unwrap()
                    .insert(tid.clone(), format!("{raw}:{sb}"));
                (201, json!({ "token_id": tid, "token": raw }))
            }
            ("DELETE", path) if path.starts_with("/v1/lease-tokens/") => {
                if !is_op {
                    return (401, json!({}));
                }
                let tid = path.trim_start_matches("/v1/lease-tokens/");
                self.lease_tokens.lock().unwrap().remove(tid);
                (200, json!({ "deleted": true }))
            }
            ("DELETE", path) if path.starts_with("/v1/sandboxes/") => {
                if !is_op {
                    return (401, json!({}));
                }
                let id = path.trim_start_matches("/v1/sandboxes/");
                self.sandboxes.lock().unwrap().remove(id);
                (200, json!({ "deleted": true }))
            }
            ("POST", path) if path.starts_with("/v1/sandboxes/") && path.ends_with("/run") => {
                let sb = path
                    .trim_start_matches("/v1/sandboxes/")
                    .trim_end_matches("/run");
                let tok = auth.and_then(|s| s.strip_prefix("Bearer ")).unwrap_or("");
                let valid = self
                    .lease_tokens
                    .lock()
                    .unwrap()
                    .values()
                    .any(|v| v == &format!("{tok}:{sb}"));
                if !valid {
                    return (403, json!({ "error": "forbidden" }));
                }
                self.run_calls.fetch_add(1, Ordering::Relaxed);
                (
                    200,
                    json!({ "exit_code": 0, "host": self.node_id, "sandbox_id": sb }),
                )
            }
            (m, p) => (404, json!({ "error": format!("unhandled {m} {p}") })),
        }
    }
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    if !body_bytes.is_empty() {
        stream.write_all(&body_bytes).await.unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP separator");
    let head = std::str::from_utf8(&raw[..sep]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed = serde_json::from_slice(&raw[sep + 4..]).unwrap_or(Value::Null);
    (status, parsed)
}

async fn connect_ws_tunnel(
    addr: SocketAddr,
    host_id: &str,
    bearer: &str,
) -> std::result::Result<hyper::upgrade::Upgraded, u16> {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let ws_key = generate_ws_key().unwrap();
    let expected_accept = compute_ws_accept(&ws_key);

    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/fleet/hosts/{host_id}/tunnel"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(&addr.to_string()).unwrap());
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    req.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_KEY, HeaderValue::from_str(&ws_key).unwrap());

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let _ = resp.into_body().collect().await;
        return Err(status.as_u16());
    }
    let accept = resp
        .headers()
        .get(SEC_WEBSOCKET_ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(accept, expected_accept);
    Ok(hyper::upgrade::on(resp).await.unwrap())
}

#[tokio::test]
async fn tunnel_enrollment_auth_readiness_scheduling_proxy_and_disconnect() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("host-op.tok");
    fs::write(&tok_path, HOST_OP_TOK).unwrap();
    let tok_ref = format!("file:{}", tok_path.display());

    let db_path = tmp.path().join("hub.db");
    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--db-path",
        db_path.to_str().unwrap(),
        "--bootstrap-admin-token",
        ADMIN_TOK,
        "--heartbeat-interval-secs",
        "300",
        "--reaper-interval-secs",
        "300",
    ]);
    let server = HubServer::bind(HubConfig::from_cli(args)).await.unwrap();
    let hub_addr = server.local_addr();
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await
            .unwrap();
    });

    let (st, bad_enroll) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(json!({
            "host_id": "host-nat-1",
            "endpoint_url": "tunnel://other-host",
            "auth_token_ref": tok_ref,
        })),
    )
    .await;
    assert_eq!(st, 400, "unexpected status: {bad_enroll}");

    let (st, enroll_body) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(json!({
            "host_id": "host-nat-1",
            "endpoint_url": "tunnel://host-nat-1",
            "auth_token_ref": tok_ref,
        })),
    )
    .await;
    assert_eq!(st, 201, "enroll={enroll_body}");
    assert_eq!(enroll_body["state"], "ENROLLING");
    assert_eq!(enroll_body["tunnel_connected"], false);

    let unauth = connect_ws_tunnel(hub_addr, "host-nat-1", "wrong-secret-token").await;
    assert_eq!(unauth.unwrap_err(), 401);

    let upgraded = connect_ws_tunnel(hub_addr, "host-nat-1", HOST_OP_TOK)
        .await
        .expect("authorized WebSocket tunnel upgrade");
    let mock_host = TunnelMockHost::new("host-nat-1");
    let (mock_stop_tx, mut mock_stop_rx) = oneshot::channel::<()>();
    let mock_task = tokio::spawn({
        let mock_host = mock_host.clone();
        async move {
            let mut io = TokioIo::new(upgraded);
            loop {
                let frame = tokio::select! {
                    _ = &mut mock_stop_rx => break,
                    res = read_ws_frame(&mut io, false, MAX_TUNNEL_BODY_BYTES + 512 * 1024) => {
                        match res {
                            Ok(Some(f)) => f,
                            _ => break,
                        }
                    }
                };
                match frame.opcode {
                    WsOpcode::Ping => {
                        let _ = write_ws_frame(&mut io, WsOpcode::Pong, &frame.payload, true).await;
                    }
                    WsOpcode::Close => break,
                    WsOpcode::Pong => {}
                    WsOpcode::Binary => {
                        if let Ok(TunnelMessage::Request {
                            request_id,
                            meta,
                            body,
                        }) = decode_message(frame.payload)
                        {
                            let (status, val) = mock_host.handle_request(&meta, &body);
                            let resp = TunnelMessage::Response {
                                request_id,
                                meta: TunnelResponseMeta {
                                    status,
                                    headers: vec![(
                                        "content-type".to_owned(),
                                        "application/json".to_owned(),
                                    )],
                                },
                                body: Bytes::from(serde_json::to_vec(&val).unwrap()),
                            };
                            let encoded = encode_message(&resp).unwrap();
                            if write_ws_frame(&mut io, WsOpcode::Binary, &encoded, true)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let mut became_ready = false;
    for _ in 0..40 {
        let (st, list) = http_json(hub_addr, "GET", "/v1/fleet/hosts", Some(ADMIN_TOK), None).await;
        assert_eq!(st, 200);
        let h = &list["hosts"][0];
        if h["state"] == "READY" && h["tunnel_connected"] == true {
            became_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(became_ready, "tunneled host did not reach READY promptly");

    let (st, direct_err) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "tunnel-direct-reject",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "DIRECT",
        })),
    )
    .await;
    assert_eq!(
        st, 503,
        "expected 503 for DIRECT on tunnel host: {direct_err}"
    );
    assert_eq!(direct_err["error"]["code"], "no_eligible_host");

    let (st, lease_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "tunnel-hybrid-clamp",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "HYBRID",
        })),
    )
    .await;
    assert_eq!(st, 201, "create lease={lease_resp}");
    assert_eq!(lease_resp["lease"]["host_id"], "host-nat-1");
    assert_eq!(lease_resp["lease"]["access_mode"], "HYBRID");
    assert!(lease_resp["direct"].is_null());
    let lease_id = lease_resp["lease"]["lease_id"].as_str().unwrap().to_owned();
    let sandbox_id = lease_resp["lease"]["sandbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let proxy_url = lease_resp["proxy_url"].as_str().unwrap().to_owned();

    let (st, run_resp) = http_json(
        hub_addr,
        "POST",
        &format!("{proxy_url}/v1/sandboxes/{sandbox_id}/run"),
        Some(ADMIN_TOK),
        Some(json!({ "argv": ["uname"] })),
    )
    .await;
    assert_eq!(st, 200, "proxy run={run_resp}");
    assert_eq!(run_resp["host"], "host-nat-1");
    assert_eq!(mock_host.run_calls.load(Ordering::Relaxed), 1);

    let (st, rel) = http_json(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(st, 200, "release={rel}");

    let _ = mock_stop_tx.send(());
    let _ = mock_task.await;

    let mut disconnected = false;
    for _ in 0..40 {
        let (st, list) = http_json(hub_addr, "GET", "/v1/fleet/hosts", Some(ADMIN_TOK), None).await;
        assert_eq!(st, 200);
        if list["hosts"][0]["tunnel_connected"] == false {
            disconnected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        disconnected,
        "tunnel_connected did not clear after disconnect"
    );

    let (st, after_drop) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "tunnel-after-drop",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "PROXY",
        })),
    )
    .await;
    assert_eq!(st, 503, "expected 503 after tunnel drop: {after_drop}");

    let _ = hub_tx.send(());
    let _ = hub_task.await;
}

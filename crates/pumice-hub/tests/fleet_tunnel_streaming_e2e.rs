#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! End-to-end tests proving `pumice-hub` reverse proxy delivers NDJSON streams incrementally
//! over both `tunnel://` WebSocket reverse tunnels and direct HTTP hosts, and propagates client
//! disconnect as `TunnelMessage::Cancel`.

use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use axum::http::{HeaderValue, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use bytes::Bytes;
use clap::Parser;
use http_body_util::{BodyExt as _, Empty, Full};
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
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};

const ADMIN_TOK: &str = "pumice-hub-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-stream-operator-secret-0123456789";
const LEASE_TOK: &str = "pm_ls_stream_mock_token";

fn json_resp(status: StatusCode, val: Value) -> impl IntoResponse {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serde_json::to_vec(&val).unwrap(),
    )
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, addr.to_string());
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if !body_bytes.is_empty() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body_bytes))).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let st = resp.status().as_u16();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&raw).unwrap_or(Value::Null))
}

async fn connect_ws_tunnel(addr: SocketAddr, host_id: &str) -> hyper::upgrade::Upgraded {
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
        HeaderValue::from_str(&format!("Bearer {HOST_OP_TOK}")).unwrap(),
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
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get(SEC_WEBSOCKET_ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        expected_accept
    );
    hyper::upgrade::on(resp).await.unwrap()
}

fn unary_json(meta: &TunnelRequestMeta, node_id: &str, seq: &AtomicUsize) -> (u16, Value) {
    match (meta.method.as_str(), meta.path_and_query.as_str()) {
        ("GET", "/v1/node/status") => (
            200,
            json!({
                "node_id": node_id,
                "daemon_version": "0.7.0",
                "arch": std::env::consts::ARCH,
                "labels": { "tier": "untrusted-pr" },
                "kvm_available": true,
                "assets_valid": true,
                "rootfs_fs_mode": "ext4",
                "ficlone_supported": true,
                "mem_total_mib": 16_384,
                "mem_available_mib": 12_288,
                "mem_reserve_mib": 1024,
                "active_sandboxes": 0,
                "max_sandboxes": 16,
                "spare_pool_warm": 1,
                "artifact_store_configured": false,
                "warm_checkpoints": [],
                "cache_keys": [],
            }),
        ),
        ("POST", "/v1/sandboxes") => {
            let n = seq.fetch_add(1, Ordering::Relaxed) + 1;
            (201, json!({ "sandbox": { "id": format!("sb-{n}") } }))
        }
        ("POST", "/v1/lease-tokens") => {
            let n = seq.fetch_add(1, Ordering::Relaxed) + 1;
            (
                201,
                json!({ "token_id": format!("lt-{n}"), "token": LEASE_TOK }),
            )
        }
        ("DELETE", _) => (200, json!({ "deleted": true })),
        _ => (404, json!({ "error": "unhandled" })),
    }
}

async fn read_next_data_chunk<B>(body: &mut B) -> Option<Bytes>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: std::fmt::Debug,
{
    while let Some(res) = body.frame().await {
        let frame = res.expect("stream frame error");
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            return Some(data);
        }
    }
    None
}

#[tokio::test]
async fn tunnel_streaming_ndjson_delivers_incrementally_and_cancels_on_drop() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("host.tok");
    fs::write(&tok_path, HOST_OP_TOK).unwrap();
    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--db-path",
        tmp.path().join("hub.db").to_str().unwrap(),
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

    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(json!({
            "host_id": "host-stream-1",
            "endpoint_url": "tunnel://host-stream-1",
            "auth_token_ref": format!("file:{}", tok_path.display()),
        })),
    )
    .await;
    assert_eq!(st, 201);

    let upgraded = connect_ws_tunnel(hub_addr, "host-stream-1").await;
    let release_second_chunk = Arc::new(Notify::new());
    let canceled_ids = Arc::new(Mutex::new(Vec::<u64>::new()));
    let (cancel_tx, mut cancel_rx) = mpsc::unbounded_channel::<u64>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    let host_task = tokio::spawn({
        let release_second = Arc::clone(&release_second_chunk);
        let canceled_ids = Arc::clone(&canceled_ids);
        async move {
            let mut io = TokioIo::new(upgraded);
            let (out_tx, mut out_rx) = mpsc::channel::<Bytes>(32);
            let seq = Arc::new(AtomicUsize::new(0));
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    maybe_out = out_rx.recv() => match maybe_out {
                        Some(b) => {
                            if write_ws_frame(&mut io, WsOpcode::Binary, &b, true).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    res = read_ws_frame(&mut io, false, MAX_TUNNEL_BODY_BYTES + 512 * 1024) => {
                        let frame = match res {
                            Ok(Some(f)) => f,
                            _ => break,
                        };
                        match frame.opcode {
                            WsOpcode::Ping => {
                                let _ = write_ws_frame(&mut io, WsOpcode::Pong, &frame.payload, true).await;
                            }
                            WsOpcode::Close => break,
                            WsOpcode::Pong => {}
                            WsOpcode::Binary => match decode_message(frame.payload).unwrap() {
                                TunnelMessage::Cancel { request_id } => {
                                    canceled_ids.lock().unwrap().push(request_id);
                                    let _ = cancel_tx.send(request_id);
                                }
                                TunnelMessage::Request { request_id, meta, .. } => {
                                    if meta.method == "POST" && meta.path_and_query.ends_with("/run/stream") {
                                        let tx = out_tx.clone();
                                        let gate = Arc::clone(&release_second);
                                        tokio::spawn(async move {
                                            let start = encode_message(&TunnelMessage::ResponseStart {
                                                request_id,
                                                meta: TunnelResponseMeta {
                                                    status: 200,
                                                    headers: vec![("content-type".into(), "application/x-ndjson; charset=utf-8".into())],
                                                },
                                            }).unwrap();
                                            let _ = tx.send(start).await;
                                            let c1 = encode_message(&TunnelMessage::ResponseChunk {
                                                request_id,
                                                data: Bytes::from_static(b"{\"type\":\"stdout\",\"data\":\"chunk1\"}\n"),
                                            }).unwrap();
                                            let _ = tx.send(c1).await;
                                            // Wait until client actually observes chunk 1!
                                            gate.notified().await;
                                            let c2 = encode_message(&TunnelMessage::ResponseChunk {
                                                request_id,
                                                data: Bytes::from_static(b"{\"type\":\"exit\",\"exit_code\":0}\n"),
                                            }).unwrap();
                                            let _ = tx.send(c2).await;
                                            let end = encode_message(&TunnelMessage::ResponseEnd { request_id }).unwrap();
                                            let _ = tx.send(end).await;
                                        });
                                    } else {
                                        let (status, val) = unary_json(&meta, "host-stream-1", &seq);
                                        let encoded = encode_message(&TunnelMessage::Response {
                                            request_id,
                                            meta: TunnelResponseMeta {
                                                status,
                                                headers: vec![("content-type".into(), "application/json".into())],
                                            },
                                            body: Bytes::from(serde_json::to_vec(&val).unwrap()),
                                        }).unwrap();
                                        let _ = out_tx.send(encoded).await;
                                    }
                                }
                                _ => {}
                            },
                        }
                    }
                }
            }
        }
    });

    // Wait for READY host state.
    let mut ready = false;
    for _ in 0..40 {
        let (_, list) = http_json(hub_addr, "GET", "/v1/fleet/hosts", Some(ADMIN_TOK), None).await;
        if list["hosts"][0]["state"] == "READY" {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready);

    let (st, lease_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "stream-lease-1",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "PROXY",
        })),
    )
    .await;
    assert_eq!(st, 201, "lease={lease_resp}");
    let lease_id = lease_resp["lease"]["lease_id"].as_str().unwrap().to_owned();
    let sb_id = lease_resp["lease"]["sandbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let stream_path = format!("/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/{sb_id}/run/stream");

    // 1. Open streaming request and read chunk 1 BEFORE releasing chunk 2.
    let tcp = TcpStream::connect(hub_addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(&stream_path)
        .header(HOST, hub_addr.to_string())
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(br#"{"argv":["echo","hi"]}"#)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let chunk1 = read_next_data_chunk(&mut body).await.expect("first chunk");
    assert!(std::str::from_utf8(&chunk1).unwrap().contains("chunk1"));

    // Now unblock chunk 2 -> verifies incremental non-buffered streaming!
    release_second_chunk.notify_one();
    let chunk2 = read_next_data_chunk(&mut body).await.expect("second chunk");
    assert!(std::str::from_utf8(&chunk2).unwrap().contains("exit_code"));
    assert!(read_next_data_chunk(&mut body).await.is_none());

    // 2. Second request: read chunk 1 then drop connection early -> hub must send Cancel!
    let tcp2 = TcpStream::connect(hub_addr).await.unwrap();
    let (mut sender2, conn2) = http1::handshake(TokioIo::new(tcp2)).await.unwrap();
    let conn2_task = tokio::spawn(async move {
        let _ = conn2.await;
    });
    let req2 = Request::builder()
        .method(Method::POST)
        .uri(&stream_path)
        .header(HOST, hub_addr.to_string())
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(br#"{"argv":["sleep","10"]}"#)))
        .unwrap();
    let resp2 = sender2.send_request(req2).await.unwrap();
    let mut body2 = resp2.into_body();
    let c1_again = read_next_data_chunk(&mut body2)
        .await
        .expect("chunk1 before drop");
    assert!(std::str::from_utf8(&c1_again).unwrap().contains("chunk1"));
    drop(body2);
    drop(sender2);
    conn2_task.abort();

    let canceled_id = tokio::time::timeout(Duration::from_secs(3), cancel_rx.recv())
        .await
        .expect("timed out waiting for TunnelMessage::Cancel")
        .expect("cancel channel closed");
    assert!(canceled_id > 0);
    assert!(canceled_ids.lock().unwrap().contains(&canceled_id));
    release_second_chunk.notify_waiters();

    let _ = stop_tx.send(());
    let _ = host_task.await;
    let _ = hub_tx.send(());
    let _ = hub_task.await;
}

#[tokio::test]
async fn direct_host_streaming_ndjson_delivers_incrementally() {
    let gate = Arc::new(Notify::new());
    let gate_srv = Arc::clone(&gate);
    let direct_app = Router::new()
        .route(
            "/v1/node/status",
            get(|| async {
                json_resp(
                    StatusCode::OK,
                    json!({
                        "node_id": "direct-stream-1",
                        "daemon_version": "0.7.0",
                        "arch": std::env::consts::ARCH,
                        "labels": { "tier": "trusted" },
                        "kvm_available": true,
                        "assets_valid": true,
                        "rootfs_fs_mode": "ext4",
                        "ficlone_supported": true,
                        "mem_total_mib": 16_384,
                        "mem_available_mib": 12_288,
                        "mem_reserve_mib": 1024,
                        "active_sandboxes": 0,
                        "max_sandboxes": 16,
                        "spare_pool_warm": 1,
                        "artifact_store_configured": false,
                        "warm_checkpoints": [],
                        "cache_keys": [],
                    }),
                )
            }),
        )
        .route(
            "/v1/sandboxes",
            post(|| async {
                json_resp(
                    StatusCode::CREATED,
                    json!({ "sandbox": { "id": "sb-direct-1" } }),
                )
            }),
        )
        .route(
            "/v1/lease-tokens",
            post(|| async {
                json_resp(
                    StatusCode::CREATED,
                    json!({ "token_id": "lt-1", "token": LEASE_TOK }),
                )
            }),
        )
        .route(
            "/v1/lease-tokens/{id}",
            delete(|| async { json_resp(StatusCode::OK, json!({ "deleted": true })) }),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(|| async { json_resp(StatusCode::OK, json!({ "deleted": true })) }),
        )
        .route(
            "/v1/sandboxes/sb-direct-1/run/stream",
            post(move || {
                let g = Arc::clone(&gate_srv);
                async move {
                    let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(4);
                    tokio::spawn(async move {
                        let _ = tx
                            .send(Ok(Bytes::from_static(
                                b"{\"type\":\"stdout\",\"data\":\"direct1\"}\n",
                            )))
                            .await;
                        g.notified().await;
                        let _ = tx
                            .send(Ok(Bytes::from_static(
                                b"{\"type\":\"exit\",\"exit_code\":0}\n",
                            )))
                            .await;
                    });
                    struct RxBody(mpsc::Receiver<Result<Bytes, Infallible>>);
                    impl hyper::body::Body for RxBody {
                        type Data = Bytes;
                        type Error = Infallible;
                        fn poll_frame(
                            mut self: Pin<&mut Self>,
                            cx: &mut Context<'_>,
                        ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>>
                        {
                            match self.0.poll_recv(cx) {
                                Poll::Ready(Some(Ok(b))) => {
                                    Poll::Ready(Some(Ok(hyper::body::Frame::data(b))))
                                }
                                Poll::Ready(Some(Err(e))) => match e {},
                                Poll::Ready(None) => Poll::Ready(None),
                                Poll::Pending => Poll::Pending,
                            }
                        }
                    }
                    let mut resp = Body::new(RxBody(rx)).into_response();
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
                    );
                    resp
                }
            }),
        );

    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let (d_stop_tx, d_stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, direct_app)
            .with_graceful_shutdown(async {
                let _ = d_stop_rx.await;
            })
            .await;
    });

    let tmp = TempDir::new().unwrap();
    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--db-path",
        tmp.path().join("hub-direct.db").to_str().unwrap(),
        "--bootstrap-admin-token",
        ADMIN_TOK,
        "--heartbeat-interval-secs",
        "300",
        "--reaper-interval-secs",
        "300",
    ]);
    let server = HubServer::bind(HubConfig::from_cli(args)).await.unwrap();
    let hub_addr = server.local_addr();
    let hub_state = server.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await
            .unwrap();
    });

    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(json!({
            "host_id": "direct-stream-1",
            "endpoint_url": format!("http://{d_addr}"),
            "auth_token_ref": HOST_OP_TOK,
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(pumice_hub::poller::poll_once(&hub_state).await, 1);

    let (st, lease_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "direct-stream-lease",
            "labels": { "tier": "trusted" },
            "workspace_branch": "main",
            "access_mode": "PROXY",
        })),
    )
    .await;
    assert_eq!(st, 201, "lease_resp={lease_resp}");
    let lease_id = lease_resp["lease"]["lease_id"].as_str().unwrap();

    let tcp = TcpStream::connect(hub_addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/sb-direct-1/run/stream"
        ))
        .header(HOST, hub_addr.to_string())
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOK}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from_static(br#"{"argv":["echo","hi"]}"#)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let c1 = read_next_data_chunk(&mut body)
        .await
        .expect("direct chunk 1");
    assert!(std::str::from_utf8(&c1).unwrap().contains("direct1"));
    gate.notify_one();
    let c2 = read_next_data_chunk(&mut body)
        .await
        .expect("direct chunk 2");
    assert!(std::str::from_utf8(&c2).unwrap().contains("exit_code"));
    assert!(read_next_data_chunk(&mut body).await.is_none());

    let _ = d_stop_tx.send(());
    let _ = hub_tx.send(());
    let _ = hub_task.await;
}

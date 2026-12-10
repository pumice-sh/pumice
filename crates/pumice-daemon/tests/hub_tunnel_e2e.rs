#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::hub_tunnel::{HubTunnelAgent, HubTunnelConfig, TunnelConnState};
use pumice_daemon::sandbox::SandboxManager;
use pumice_tunnel::{
    MAX_TUNNEL_BODY_BYTES, TunnelMessage, TunnelRequestMeta, WsOpcode, compute_ws_accept,
    decode_message, encode_message, read_ws_frame, write_ws_frame,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot, watch};

const OP_TOKEN: &str = "pumice-operator-token-0123456789abcdef";
const TUNNEL_TOKEN: &str = "host-tunnel-auth-secret-0123456789abcdef";

fn make_test_config(tmp: &TempDir, extra_args: &[&str]) -> DaemonConfig {
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let mut argv = vec![
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--assets-dir",
        assets.to_str().unwrap(),
        "--node-id",
        "node-tunnel-test",
        "--node-label",
        "tier=nat-test",
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ];
    argv.extend_from_slice(extra_args);
    DaemonConfig::from_cli(CliArgs::parse_from(argv))
}

#[derive(Clone)]
struct MockHubState {
    attempts: Arc<AtomicU32>,
    verified_tx: Arc<tokio::sync::Mutex<Option<oneshot::Sender<()>>>>,
    reconnected_notify: Arc<Notify>,
}

async fn tunnel_rpc<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    io: &mut S,
    request_id: u64,
    method: &str,
    path_and_query: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut headers = Vec::new();
    if let Some(tok) = bearer {
        headers.push(("authorization".to_owned(), format!("Bearer {tok}")));
    }
    let body_bytes = match body {
        Some(v) => {
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
            Bytes::from(serde_json::to_vec(&v).unwrap())
        }
        None => Bytes::new(),
    };
    let req = TunnelMessage::Request {
        request_id,
        meta: TunnelRequestMeta {
            method: method.to_owned(),
            path_and_query: path_and_query.to_owned(),
            headers,
        },
        body: body_bytes,
    };
    let encoded = encode_message(&req).unwrap();
    write_ws_frame(io, WsOpcode::Binary, &encoded, false)
        .await
        .unwrap();

    loop {
        let frame = read_ws_frame(io, true, MAX_TUNNEL_BODY_BYTES + 512 * 1024)
            .await
            .unwrap()
            .expect("expected response frame");
        match frame.opcode {
            WsOpcode::Pong => {}
            WsOpcode::Ping => {
                write_ws_frame(io, WsOpcode::Pong, &frame.payload, false)
                    .await
                    .unwrap();
            }
            WsOpcode::Binary => match decode_message(frame.payload).unwrap() {
                TunnelMessage::Response {
                    request_id: rid,
                    meta,
                    body,
                } => {
                    assert_eq!(rid, request_id);
                    let parsed = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    return (meta.status, parsed);
                }
                other => panic!("unexpected tunnel message: {other:?}"),
            },
            WsOpcode::Close => panic!("unexpected close frame during RPC"),
        }
    }
}

async fn mock_hub_ws_handler(
    State(st): State<MockHubState>,
    Path(host_id): Path<String>,
    req: Request,
) -> Response {
    assert_eq!(host_id, "node-tunnel-test");
    let attempt = st.attempts.fetch_add(1, Ordering::SeqCst) + 1;

    if attempt == 1 {
        return (StatusCode::UNAUTHORIZED, "simulated initial auth failure").into_response();
    }

    let auth_ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {TUNNEL_TOKEN}"));
    if !auth_ok {
        return (StatusCode::UNAUTHORIZED, "bad tunnel token").into_response();
    }

    let ws_key = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .expect("Sec-WebSocket-Key")
        .to_owned();
    let accept = compute_ws_accept(&ws_key);
    let on_upgrade = hyper::upgrade::on(req);

    tokio::spawn(async move {
        let upgraded = on_upgrade.await.expect("WS upgrade");
        let mut io = TokioIo::new(upgraded);

        if attempt == 2 {
            let (status, node) =
                tunnel_rpc(&mut io, 1, "GET", "/v1/node/status", Some(OP_TOKEN), None).await;
            assert_eq!(status, 200, "node status={node}");
            assert_eq!(node["node_id"], "node-tunnel-test");
            assert_eq!(node["labels"], json!({ "tier": "nat-test" }));

            let (ls_st, ls_body) = tunnel_rpc(
                &mut io,
                2,
                "POST",
                "/v1/lease-tokens",
                Some(OP_TOKEN),
                Some(json!({
                    "lease_id": "lease-tunnel-1",
                    "sandbox_id": "sb-tunnel-1",
                    "allow_exec": true,
                    "ttl_secs": 60
                })),
            )
            .await;
            assert_eq!(ls_st, 201, "mint lease token={ls_body}");
            let lease_tok = ls_body["token"].as_str().unwrap();

            let (forb_st, _) =
                tunnel_rpc(&mut io, 3, "GET", "/v1/node/status", Some(lease_tok), None).await;
            assert_eq!(forb_st, 403);

            write_ws_frame(&mut io, WsOpcode::Ping, b"hb-ping", false)
                .await
                .unwrap();
            let pong = read_ws_frame(&mut io, true, 4096)
                .await
                .unwrap()
                .expect("expected pong");
            assert_eq!(pong.opcode, WsOpcode::Pong);
            assert_eq!(pong.payload.as_ref(), b"hb-ping");

            drop(io);
        } else {
            let (status, node) =
                tunnel_rpc(&mut io, 10, "GET", "/v1/node/status", Some(OP_TOKEN), None).await;
            assert_eq!(status, 200, "post-reconnect node status={node}");
            assert_eq!(node["node_id"], "node-tunnel-test");
            if let Some(tx) = st.verified_tx.lock().await.take() {
                let _ = tx.send(());
            }
            st.reconnected_notify.notify_waiters();
            while let Ok(Some(_)) = read_ws_frame(&mut io, true, 4096).await {}
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(CONNECTION, HeaderValue::from_static("Upgrade"))
        .header(UPGRADE, HeaderValue::from_static("websocket"))
        .header(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"))
        .header(
            SEC_WEBSOCKET_ACCEPT,
            HeaderValue::from_str(&accept).unwrap(),
        )
        .body(axum::body::Body::empty())
        .unwrap()
}

#[tokio::test]
async fn hub_tunnel_agent_retries_dispatches_router_pongs_and_recovers() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp, &[]);
    let mgr = SandboxManager::new(cfg).unwrap();
    let router = HttpGatewayServer::tunnel_router(mgr, Some(OP_TOKEN.to_owned()), None)
        .expect("build tunnel router");

    let (verified_tx, verified_rx) = oneshot::channel::<()>();
    let hub_state = MockHubState {
        attempts: Arc::new(AtomicU32::new(0)),
        verified_tx: Arc::new(tokio::sync::Mutex::new(Some(verified_tx))),
        reconnected_notify: Arc::new(Notify::new()),
    };
    let hub_app = Router::new()
        .route("/v1/fleet/hosts/{id}/tunnel", get(mock_hub_ws_handler))
        .with_state(hub_state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = listener.local_addr().unwrap();
    let (hub_stop_tx, hub_stop_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        axum::serve(listener, hub_app)
            .with_graceful_shutdown(async {
                let _ = hub_stop_rx.await;
            })
            .await
            .unwrap();
    });

    let mut tunnel_cfg = HubTunnelConfig::new(
        format!("http://{hub_addr}"),
        "node-tunnel-test".to_owned(),
        TUNNEL_TOKEN.to_owned(),
        None,
    );
    tunnel_cfg.initial_backoff = Duration::from_millis(40);
    tunnel_cfg.max_backoff = Duration::from_millis(120);
    tunnel_cfg.ping_interval = Duration::from_secs(60);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (state_tx, state_rx) = watch::channel(TunnelConnState::Disconnected);

    let agent_task = tokio::spawn(async move {
        HubTunnelAgent::run_until_shutdown(tunnel_cfg, router, shutdown_rx, Some(state_tx)).await;
    });

    tokio::time::timeout(Duration::from_secs(5), verified_rx)
        .await
        .expect("tunnel verification timed out")
        .expect("verified channel closed");

    assert!(
        hub_state.attempts.load(Ordering::SeqCst) >= 3,
        "expected initial 401 retry + disconnect recovery (>= 3 attempts)"
    );
    assert!(matches!(
        &*state_rx.borrow(),
        TunnelConnState::Connected { attempt } if *attempt >= 3
    ));

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(5), agent_task)
        .await
        .expect("agent shutdown timed out")
        .expect("agent task panicked");
    assert_eq!(*state_rx.borrow(), TunnelConnState::Stopped);

    let _ = hub_stop_tx.send(());
    let _ = hub_task.await;
}

#[tokio::test]
async fn tunnel_router_requires_auth_and_rejects_unauthenticated_requests() {
    use tower::ServiceExt;

    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp, &[]);
    let mgr = SandboxManager::new(cfg).unwrap();

    assert!(
        HttpGatewayServer::tunnel_router(Arc::clone(&mgr), None, None).is_err(),
        "tunnel_router must reject missing auth_token"
    );
    assert!(
        HttpGatewayServer::tunnel_router(Arc::clone(&mgr), Some("   ".to_owned()), None).is_err(),
        "tunnel_router must reject whitespace-only auth_token"
    );

    let router =
        HttpGatewayServer::tunnel_router(Arc::clone(&mgr), Some(OP_TOKEN.to_owned()), None)
            .expect("build tunnel router");

    let unauth_req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/node/status")
        .body(axum::body::Body::empty())
        .unwrap();
    let unauth_resp = router.clone().oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    let healthz_req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/healthz")
        .body(axum::body::Body::empty())
        .unwrap();
    let healthz_resp = router.clone().oneshot(healthz_req).await.unwrap();
    assert_eq!(healthz_resp.status(), StatusCode::OK);

    let auth_req = axum::http::Request::builder()
        .method("GET")
        .uri("/v1/node/status")
        .header("authorization", format!("Bearer {OP_TOKEN}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let auth_resp = router.oneshot(auth_req).await.unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);

    let loopback_srv = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        None,
        false,
        None,
    )
    .await
    .expect("bind loopback server without auth");
    let shared_tunnel_router = loopback_srv
        .tunnel_axum_router(TUNNEL_TOKEN)
        .expect("build tunnel router from unauthenticated loopback server");

    let shared_unauth = shared_tunnel_router
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/v1/node/status")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shared_unauth.status(), StatusCode::UNAUTHORIZED);

    let shared_auth = shared_tunnel_router
        .oneshot(
            axum::http::Request::builder()
                .method("GET")
                .uri("/v1/node/status")
                .header("authorization", format!("Bearer {TUNNEL_TOKEN}"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shared_auth.status(), StatusCode::OK);
}

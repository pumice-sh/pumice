#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use clap::Parser;
use pumice_hub::HubServer;
use pumice_hub::config::{HubArgs, HubConfig};
use pumice_hub::poller::poll_once;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-operator-secret-0123456789";

#[derive(Clone)]
struct HydrationMockHost {
    node_id: String,
    cache_keys: Arc<Mutex<Vec<String>>>,
    remote_caches: Arc<Mutex<Vec<String>>>,
    hydrate_calls: Arc<AtomicUsize>,
    publish_calls: Arc<AtomicUsize>,
    sandbox_cache_keys: Arc<Mutex<Vec<Option<String>>>>,
    seq: Arc<AtomicUsize>,
}

impl HydrationMockHost {
    fn new(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_owned(),
            cache_keys: Arc::new(Mutex::new(Vec::new())),
            remote_caches: Arc::new(Mutex::new(Vec::new())),
            hydrate_calls: Arc::new(AtomicUsize::new(0)),
            publish_calls: Arc::new(AtomicUsize::new(0)),
            sandbox_cache_keys: Arc::new(Mutex::new(Vec::new())),
            seq: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{prefix}-{}-{n}", self.node_id)
    }
}

fn json_resp(status: StatusCode, val: Value) -> impl IntoResponse {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serde_json::to_vec(&val).unwrap(),
    )
}

fn auth_ok(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {HOST_OP_TOK}"))
}

async fn mock_node_status(
    State(st): State<HydrationMockHost>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    json_resp(
        StatusCode::OK,
        json!({
            "node_id": st.node_id,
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
            "active_sandboxes": 0,
            "max_sandboxes": 32,
            "spare_pool_warm": 1,
            "warm_checkpoints": [],
            "cache_keys": st.cache_keys.lock().unwrap().clone(),
            "artifact_store_configured": true,
        }),
    )
    .into_response()
}

async fn mock_create_sandbox(
    State(st): State<HydrationMockHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let ck = req["disk"]["cache_key"].as_str().map(ToOwned::to_owned);
    st.sandbox_cache_keys.lock().unwrap().push(ck);
    let id = st.next_id("sb");
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn mock_run_cmd(headers: HeaderMap) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    json_resp(StatusCode::OK, json!({ "exit_code": 0 })).into_response()
}

async fn mock_hydrate_cache(
    State(st): State<HydrationMockHost>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.hydrate_calls.fetch_add(1, Ordering::SeqCst);
    let has_remote = st.remote_caches.lock().unwrap().contains(&key);
    if has_remote {
        let mut local = st.cache_keys.lock().unwrap();
        if !local.contains(&key) {
            local.push(key.clone());
        }
        json_resp(
            StatusCode::OK,
            json!({ "cache_key": key, "status": "hydrated" }),
        )
        .into_response()
    } else {
        json_resp(
            StatusCode::OK,
            json!({ "cache_key": key, "status": "not_found" }),
        )
        .into_response()
    }
}

async fn mock_publish_cache(
    State(st): State<HydrationMockHost>,
    headers: HeaderMap,
    Path(_key): Path<String>,
) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.publish_calls.fetch_add(1, Ordering::SeqCst);
    json_resp(
        StatusCode::OK,
        json!({
            "cache_key": "cargo-warm-pub",
            "sha256": "abc",
            "logical_bytes": 4096,
            "compressed_bytes": 512,
            "updated_at_ms": 1
        }),
    )
    .into_response()
}

async fn mock_promote_cache(
    State(st): State<HydrationMockHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !auth_ok(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    let ck = req["cache_key"].as_str().unwrap().to_owned();
    let mut local = st.cache_keys.lock().unwrap();
    if !local.contains(&ck) {
        local.push(ck.clone());
    }
    json_resp(StatusCode::CREATED, json!({ "cache": { "key": ck } })).into_response()
}

async fn spawn_mock_host(st: HydrationMockHost) -> (SocketAddr, oneshot::Sender<()>) {
    let app = Router::new()
        .route("/v1/node/status", get(mock_node_status))
        .route("/v1/sandboxes", post(mock_create_sandbox))
        .route("/v1/sandboxes/{id}", delete(|| async { StatusCode::OK }))
        .route("/v1/sandboxes/{id}/run", post(mock_run_cmd))
        .route(
            "/v1/sandboxes/{id}/checkpoints",
            post(|| async {
                json_resp(
                    StatusCode::CREATED,
                    json!({ "checkpoint": { "id": "cp-warm-1" } }),
                )
            }),
        )
        .route("/v1/disks", post(|| async { StatusCode::CREATED }))
        .route("/v1/disks/{id}", delete(|| async { StatusCode::OK }))
        .route("/v1/caches", post(mock_promote_cache))
        .route("/v1/caches/{key}", delete(|| async { StatusCode::OK }))
        .route("/v1/caches/{key}/hydrate", post(mock_hydrate_cache))
        .route("/v1/caches/{key}/publish", post(mock_publish_cache))
        .route(
            "/v1/lease-tokens",
            post(|| async {
                json_resp(
                    StatusCode::CREATED,
                    json!({ "token_id": "tok-1", "token": "pm_ls_mock" }),
                )
            }),
        )
        .route(
            "/v1/lease-tokens/{id}",
            delete(|| async { json_resp(StatusCode::OK, json!({ "deleted": true })) }),
        )
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (addr, tx)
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
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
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

#[tokio::test]
async fn cold_node_hydrates_cache_on_lease_and_warm_auto_publishes() {
    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("host-op.tok");
    fs::write(&tok_path, HOST_OP_TOK).unwrap();
    let tok_ref = format!("file:{}", tok_path.display());

    let host_st = HydrationMockHost::new("host-cold-s3");
    host_st
        .remote_caches
        .lock()
        .unwrap()
        .push("cargo-s3-key".to_owned());
    let (host_addr, _host_stop) = spawn_mock_host(host_st.clone()).await;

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
    let hub_state = server.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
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
            "host_id": "host-cold-s3",
            "endpoint_url": format!("http://{host_addr}"),
            "auth_token_ref": tok_ref,
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);
    assert!(hub_state.host_has_artifact_store("host-cold-s3"));

    let (st, lease_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "hydrate-lease-1",
            "labels": BTreeMap::from([("tier", "untrusted-pr")]),
            "workspace_branch": "pr/7",
            "cache_key": "cargo-s3-key",
            "access_mode": "HYBRID",
        })),
    )
    .await;
    assert_eq!(st, 201, "lease={lease_resp}");
    assert_eq!(host_st.hydrate_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        host_st.sandbox_cache_keys.lock().unwrap().as_slice(),
        &[Some("cargo-s3-key".to_owned())]
    );

    let (st, hosts_resp) =
        http_json(hub_addr, "GET", "/v1/fleet/hosts", Some(ADMIN_TOK), None).await;
    assert_eq!(st, 200);
    let cache_list = hosts_resp["hosts"][0]["cache_keys"].as_array().unwrap();
    assert!(cache_list.iter().any(|v| v == "cargo-s3-key"));

    let (st, warm_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(ADMIN_TOK),
        Some(json!({
            "spec": {
                "oci_image_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "arch": std::env::consts::ARCH,
                "mem_mib": 256,
                "vcpu": 2,
                "setup_script": "true"
            },
            "labels": { "tier": "untrusted-pr" },
            "cache": {
                "cache_key": "cargo-warm-pub",
                "mount_path": "/cache",
                "size_mib": 64,
                "refresh_script": "true",
                "force_refresh": true
            }
        })),
    )
    .await;
    assert_eq!(st, 200, "warm={warm_resp}");
    assert_eq!(host_st.publish_calls.load(Ordering::SeqCst), 1);

    let _ = hub_tx.send(());
}

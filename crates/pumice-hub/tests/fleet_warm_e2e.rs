#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! End-to-end tests for declarative `WarmSpec` prewarming (`POST /v1/fleet/warm`),
//! `0o444` `CacheKey` refresh, lease `warm_spec` auto-hashing, failure safety, and OIDC RBAC.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pumice_hub::HubServer;
use pumice_hub::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER, HubConfig};
use pumice_hub::poller::poll_once;
use pumice_hub::warm::{LABEL_WARM_SPEC_HASH, WarmSpec};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-warm-e2e-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-warm-operator-secret-token-0123456789";

const TEST_N_B64: &str = "-RJ3kVoTQmvVTsSC_oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6-MEVU6eEqr3EOaie--jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6_agLJJ-zZdnQ_Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ_50_YS18ipdVdUYhViVIVY30vwcJ_euo5y2jNdrc2Q8h3lbwscNq65_CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI-TPi8RkvTlzFQ";
const TEST_E_B64: &str = "AQAB";
const TEST_DER_B64: &str = "MIIEowIBAAKCAQEA+RJ3kVoTQmvVTsSC/oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6+MEVU6eEqr3EOaie++jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6/agLJJ+zZdnQ/Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ/50/YS18ipdVdUYhViVIVY30vwcJ/euo5y2jNdrc2Q8h3lbwscNq65/CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI+TPi8RkvTlzFQIDAQABAoIBADndPfUBSa8pMS2y/sHW+y/d79qxM5gJW9uiwNXiOOKBgxzMzPL84vtDt5zbTQsp/rplKRSK0KlgqRolcLteTFP0wG2DtV0MOFuuHupgUvZZtaomkfTWEOIghe3GhT6zHuOqVEXquJg9cIzMiVD799rn2Eqc0zXnejyjzWdWKa2RilU+cihUYQSE5yIqsPAdgZah22DfvYlWRovHyzJ4JPX0tw94db0/IRjR3TG5wymkcUVFA7nUrKzX9x/kC1T7xWnCaVgS19iUc/H5S7aCgoupEHxIHa+YzQqhKPSnj/pdajkvyiQTkABD5WPQTupv+3DNqLRVzBlRBLb01pV7uMMCgYEA/SHES8WQDTmt27FdxmOREyB0gMYP9YpFlfYL3y+P13HwiHj8+JUTshNQBoriYTrFq9yFp1a+owbBXOHJCaN8ifdqQYFbbDVZyb0BpFEQ/QNgsUU0Fqv72BKHIUuxIDQojRUI3MtyntMJVi0BJZsRvh+97eYjxYlq8ksL9bBK1k8CgYEA++TsrxEI4q6h5JUYJioDb8W7p4i0Fo5+PdZCjZr/8TkKHi9aeSPxGik3DGTEpySr2137u5fAq50VukR7J5DLhZDx6QKBvIUDRMcnbJmP1vbV/2ewZkDao49HjexKaAXKcUDy6TGXxuwsh1LCGLQ6collzzHGOqLjsL8xle1gK1sCgYAgUxyPFIaFudTi1i6EdBiFmcJm42QMVgD22nm/oYI73/f4ZYLgd6ERP3gbrcak5e1yOfHzYZdsmCM/KjITAgaYU7kE7nDvS4zQv0sjYZrKxJCnco/pSUMa35rT/Kd81kxLX+FG2NAlSgvKLmsUE05bug/1/kqZIig/EqhPUpjr7wKBgQCAMpAqwRaul4YZWbACrFs3ZYEN0Msmt7qUKhmRDBO6Zvc5SYxYHuy0DcnQavCSyF0WtgxJ+v+516aZOAUdq9mIzq3vkrEIiwGQ3XK5GKZWFyXuaI0kXVlo6KDYICv2KQxQ+2clO3ItcUFwVbQm8oLUjAzemEx0xzXuXEAWN8s8BQKBgGB6Q4yO+sSPmwHsv0bAjyx6Wcjkh+gD6JQbIb+e5z72UZsXECmJboEn16e4ILuLycb1MoLp102OmfTLWsg9L0jU1syBOpEZw5Yg8lbifEJlj1hndaslPqHtPnv5u3XHE3o2rRBcBQtGf0htfx06SSNSRV1FHzKqaFCjXNtfI9a2";

#[derive(Clone)]
struct MockWarmHost {
    node_id: String,
    warm_checkpoints: Arc<Mutex<Vec<(String, String)>>>,
    cache_keys: Arc<Mutex<BTreeSet<String>>>,
    disks: Arc<Mutex<BTreeSet<String>>>,
    sandboxes: Arc<Mutex<HashMap<String, Value>>>,
    fork_calls: Arc<AtomicUsize>,
    promote_calls: Arc<AtomicUsize>,
    fail_run_once: Arc<AtomicBool>,
    seq: Arc<AtomicUsize>,
}

impl MockWarmHost {
    fn new(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_owned(),
            warm_checkpoints: Arc::new(Mutex::new(Vec::new())),
            cache_keys: Arc::new(Mutex::new(BTreeSet::new())),
            disks: Arc::new(Mutex::new(BTreeSet::new())),
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            fork_calls: Arc::new(AtomicUsize::new(0)),
            promote_calls: Arc::new(AtomicUsize::new(0)),
            fail_run_once: Arc::new(AtomicBool::new(false)),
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

fn check_op(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {HOST_OP_TOK}"))
}

async fn mock_node_status(State(st): State<MockWarmHost>, headers: HeaderMap) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let active = st.sandboxes.lock().unwrap().len();
    let warm: Vec<Value> = st
        .warm_checkpoints
        .lock()
        .unwrap()
        .iter()
        .map(|(cp, hash)| json!({ "checkpoint_id": cp, "warm_spec_hash": hash }))
        .collect();
    let caches: Vec<String> = st.cache_keys.lock().unwrap().iter().cloned().collect();
    json_resp(
        StatusCode::OK,
        json!({
            "node_id": st.node_id,
            "daemon_version": "0.5.0",
            "arch": std::env::consts::ARCH,
            "labels": { "tier": "untrusted-pr" },
            "kvm_available": true,
            "assets_valid": true,
            "rootfs_fs_mode": "ext4",
            "ficlone_supported": true,
            "mem_total_mib": 16384,
            "mem_available_mib": 12000,
            "mem_reserve_mib": 1024,
            "active_sandboxes": active,
            "max_sandboxes": 32,
            "spare_pool_warm": 2,
            "warm_checkpoints": warm,
            "cache_keys": caches,
        }),
    )
    .into_response()
}

async fn mock_create_sandbox(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let id = st.next_id("sb");
    st.sandboxes.lock().unwrap().insert(id.clone(), req);
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn mock_fork_sandbox(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    Path(cp): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.fork_calls.fetch_add(1, Ordering::Relaxed);
    let id = st.next_id("sb");
    let mut req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    req["forked_from"] = json!(cp);
    st.sandboxes.lock().unwrap().insert(id.clone(), req);
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn mock_delete_sandbox(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.sandboxes.lock().unwrap().remove(&id);
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn mock_run_command(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let cmd = req["argv"]
        .as_array()
        .and_then(|arr| arr.get(2))
        .and_then(Value::as_str)
        .unwrap_or("");
    if st.fail_run_once.swap(false, Ordering::SeqCst) || cmd.contains("exit 42") {
        return json_resp(
            StatusCode::OK,
            json!({ "exit_code": 42, "timed_out": false, "stdout": "", "stderr": "boom" }),
        )
        .into_response();
    }
    json_resp(
        StatusCode::OK,
        json!({ "exit_code": 0, "timed_out": false, "stdout": "ok", "stderr": "" }),
    )
    .into_response()
}

async fn mock_create_checkpoint(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    let cp_id = st.next_id("cp");
    let hash = req["labels"][LABEL_WARM_SPEC_HASH]
        .as_str()
        .unwrap()
        .to_owned();
    st.warm_checkpoints
        .lock()
        .unwrap()
        .push((cp_id.clone(), hash));
    json_resp(
        StatusCode::CREATED,
        json!({ "checkpoint": { "id": cp_id } }),
    )
    .into_response()
}

async fn mock_create_disk(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    let id = req["id"].as_str().unwrap().to_owned();
    st.disks.lock().unwrap().insert(id.clone());
    json_resp(StatusCode::CREATED, json!({ "disk": { "id": id } })).into_response()
}

async fn mock_delete_disk(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.disks.lock().unwrap().remove(&id);
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn mock_promote_cache(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    let key = req["cache_key"].as_str().unwrap().to_owned();
    let mut keys = st.cache_keys.lock().unwrap();
    if !keys.insert(key.clone()) {
        return json_resp(StatusCode::CONFLICT, json!({ "error": "exists" })).into_response();
    }
    st.promote_calls.fetch_add(1, Ordering::Relaxed);
    json_resp(
        StatusCode::CREATED,
        json!({ "cache": { "cache_key": key, "read_only": true } }),
    )
    .into_response()
}

async fn mock_delete_cache(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.cache_keys.lock().unwrap().remove(&key);
    json_resp(StatusCode::OK, json!({ "cache_key": key, "deleted": true })).into_response()
}

async fn mock_mint_lease_token(
    State(st): State<MockWarmHost>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let tid = st.next_id("lstok");
    json_resp(
        StatusCode::CREATED,
        json!({ "token_id": tid, "token": format!("pm_ls_{tid}") }),
    )
    .into_response()
}

async fn mock_delete_ok(headers: HeaderMap) -> impl IntoResponse {
    if !check_op(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn spawn_warm_host(st: MockWarmHost) -> (SocketAddr, oneshot::Sender<()>) {
    let app = Router::new()
        .route("/v1/node/status", get(mock_node_status))
        .route("/v1/sandboxes", post(mock_create_sandbox))
        .route("/v1/sandboxes/{id}", delete(mock_delete_sandbox))
        .route("/v1/sandboxes/{id}/run", post(mock_run_command))
        .route(
            "/v1/sandboxes/{id}/checkpoints",
            post(mock_create_checkpoint),
        )
        .route("/v1/checkpoints/{id}/fork", post(mock_fork_sandbox))
        .route("/v1/disks", post(mock_create_disk))
        .route("/v1/disks/{id}", delete(mock_delete_disk))
        .route("/v1/caches", post(mock_promote_cache))
        .route("/v1/caches/{key}", delete(mock_delete_cache))
        .route("/v1/lease-tokens", post(mock_mint_lease_token))
        .route("/v1/lease-tokens/{id}", delete(mock_delete_ok))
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

async fn spawn_mock_jwks(kid: String) -> (SocketAddr, oneshot::Sender<()>) {
    let payload = json!({
        "keys": [{
            "kty": "RSA",
            "kid": kid,
            "alg": "RS256",
            "use": "sig",
            "n": TEST_N_B64,
            "e": TEST_E_B64
        }]
    });
    let app = Router::new().route(
        "/.well-known/jwks",
        get(move || async move { json_resp(StatusCode::OK, payload.clone()) }),
    );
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
    let parsed: Value = serde_json::from_slice(&raw[sep + 4..]).unwrap_or(Value::Null);
    (status, parsed)
}

#[derive(Debug, Serialize)]
struct TestOidcClaims {
    iss: String,
    aud: String,
    sub: String,
    exp: u64,
    repository: String,
    repository_owner: String,
    event_name: String,
    #[serde(rename = "ref")]
    git_ref: String,
    job_workflow_ref: String,
}

fn sign_test_oidc(kid: &str, event: &str, git_ref: &str) -> String {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(TEST_DER_B64)
        .unwrap();
    let key = EncodingKey::from_rsa_der(&der);
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some(kid.to_owned());
    let now = pumice_hub::store::now_unix_ms() / 1000;
    let claims = TestOidcClaims {
        iss: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        aud: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        sub: "repo:pumice-sh/pumice:ref:refs/heads/main".to_owned(),
        exp: now + 300,
        repository: "pumice-sh/pumice".to_owned(),
        repository_owner: "pumice-sh".to_owned(),
        event_name: event.to_owned(),
        git_ref: git_ref.to_owned(),
        job_workflow_ref: "pumice-sh/pumice/.github/workflows/ci.yml@refs/heads/main".to_owned(),
    };
    encode(&hdr, &claims, &key).unwrap()
}

#[tokio::test]
async fn warm_fanout_cache_refresh_failure_safety_and_oidc_rbac() {
    let dir = TempDir::new().unwrap();
    let (jwks_addr, stop_jwks) = spawn_mock_jwks("warm-kid".to_owned()).await;
    let host_a = MockWarmHost::new("warm-a");
    let host_b = MockWarmHost::new("warm-b");
    let (addr_a, stop_a) = spawn_warm_host(host_a.clone()).await;
    let (addr_b, stop_b) = spawn_warm_host(host_b.clone()).await;

    let cfg = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: dir.path().join("hub.db"),
        bootstrap_admin_token: Some(ADMIN_TOK.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: format!("http://{jwks_addr}/.well-known/jwks"),
        oidc_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        oidc_audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 30,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let hub = HubServer::bind(cfg).await.unwrap();
    let hub_addr = hub.local_addr();
    let hub_state = hub.state().clone();
    let (stop_hub, rx_hub) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        hub.serve_with_shutdown(async move {
            let _ = rx_hub.await;
        })
        .await
    });

    for (id, addr) in [("warm-a", addr_a), ("warm-b", addr_b)] {
        let (st, _) = http_json(
            hub_addr,
            "POST",
            "/v1/fleet/hosts",
            Some(ADMIN_TOK),
            Some(json!({
                "host_id": id,
                "endpoint_url": format!("http://{addr}"),
                "auth_token_ref": HOST_OP_TOK,
                "arch": std::env::consts::ARCH,
                "labels": { "tier": "untrusted-pr" },
            })),
        )
        .await;
        assert_eq!(st, 201);
    }
    assert_eq!(poll_once(&hub_state).await, 2);

    let spec = WarmSpec {
        oci_image_digest: "sha256:rust-1.85".to_owned(),
        setup_script: Some("cargo fetch\n".to_owned()),
        setup_script_hash: None,
        arch: std::env::consts::ARCH.to_owned(),
        mem_mib: 512,
        vcpu: 2,
    };
    let expected_hash = spec.compute_hash().unwrap();

    // 1. Multi-host warm + initial CacheKey promotion.
    let warm_req = json!({
        "spec": spec,
        "labels": { "tier": "untrusted-pr" },
        "cache": {
            "cache_key": "cargo-main",
            "refresh_script": "cargo fetch --locked",
            "mount_path": "/cache",
            "size_mib": 256,
            "timeout_secs": 60,
            "force_refresh": false,
        }
    });
    let (st, res1) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(ADMIN_TOK),
        Some(warm_req.clone()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res1["warm_spec_hash"], expected_hash);
    assert_eq!(res1["matched_hosts"], 2);
    assert_eq!(res1["warmed_hosts"], 2);
    assert_eq!(res1["failed_hosts"], 0);
    assert!(host_a.sandboxes.lock().unwrap().is_empty());
    assert!(host_b.sandboxes.lock().unwrap().is_empty());
    assert!(host_a.disks.lock().unwrap().is_empty());
    assert!(host_b.disks.lock().unwrap().is_empty());
    assert!(host_a.cache_keys.lock().unwrap().contains("cargo-main"));
    assert!(host_b.cache_keys.lock().unwrap().contains("cargo-main"));

    // 2. Idempotent repeat skips both C0 and CacheKey.
    let (st, res2) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(ADMIN_TOK),
        Some(warm_req),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(res2["warmed_hosts"], 0);
    assert_eq!(res2["skipped_hosts"], 2);
    assert_eq!(host_a.promote_calls.load(Ordering::Relaxed), 1);

    // 3. Lease with declarative `warm_spec` hits warm C0 `fork_sandbox`!
    let (st, ls_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "warm-hit-lease-1",
            "workspace_branch": "pr/1",
            "arch": std::env::consts::ARCH,
            "labels": { "tier": "untrusted-pr" },
            "warm_spec": {
                "oci_image_digest": "sha256:rust-1.85",
                "setup_script": "cargo fetch\r\n",
                "arch": std::env::consts::ARCH,
                "mem_mib": 512,
                "vcpu": 2,
            },
            "cache_key": "cargo-main",
            "cache_mount_path": "/cargo-cache",
            "cache_mode": "RO",
            "vcpu": 2,
            "mem_mib": 512,
        })),
    )
    .await;
    assert_eq!(st, 201, "lease create failed: {ls_resp}");
    assert_eq!(ls_resp["lease"]["state"], "RUNNING");
    assert_eq!(
        host_a.fork_calls.load(Ordering::Relaxed) + host_b.fork_calls.load(Ordering::Relaxed),
        1
    );
    let host_chosen = ls_resp["lease"]["host_id"].as_str().unwrap();
    let sb_id = ls_resp["lease"]["sandbox_id"].as_str().unwrap();
    let recorded_sb = if host_chosen == "warm-a" {
        host_a
            .sandboxes
            .lock()
            .unwrap()
            .get(sb_id)
            .cloned()
            .unwrap()
    } else {
        host_b
            .sandboxes
            .lock()
            .unwrap()
            .get(sb_id)
            .cloned()
            .unwrap()
    };
    assert_eq!(recorded_sb["disk"]["cache_key"], "cargo-main");
    assert_eq!(recorded_sb["disk"]["mount_path"], "/cargo-cache");
    assert_eq!(recorded_sb["disk"]["read_only"], true);
    let lease_id = ls_resp["lease"]["lease_id"].as_str().unwrap();
    let (rel_st, _) = http_json(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(rel_st, 200);

    // 4. Failing cache refresh preserves existing `0o444` cache base and leaks no disks/sandboxes.
    let (st, fail_cache_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(ADMIN_TOK),
        Some(json!({
            "spec": {
                "oci_image_digest": "sha256:rust-1.85",
                "setup_script": "cargo fetch\n",
                "arch": std::env::consts::ARCH,
                "mem_mib": 512,
                "vcpu": 2,
            },
            "host_ids": ["warm-a"],
            "cache": {
                "cache_key": "cargo-main",
                "refresh_script": "exit 42",
                "mount_path": "/cache",
                "size_mib": 256,
                "timeout_secs": 60,
                "force_refresh": true,
            }
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(fail_cache_resp["failed_hosts"], 1);
    assert!(host_a.cache_keys.lock().unwrap().contains("cargo-main"));
    assert!(host_a.disks.lock().unwrap().is_empty());
    assert!(host_a.sandboxes.lock().unwrap().is_empty());

    // 5. OIDC RBAC: RO pull_request forbidden, RW push on main allowed with force_refresh.
    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(json!({
            "name": "pr-ro",
            "repo_pattern": "pumice-sh/*",
            "events": ["pull_request"],
            "target_tier": "untrusted-pr",
            "cache_mode": "RO",
        })),
    )
    .await;
    assert_eq!(st, 201);

    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(json!({
            "name": "main-rw",
            "repo_pattern": "pumice-sh/pumice",
            "events": ["push"],
            "ref_pattern": "refs/heads/main",
            "target_tier": "untrusted-pr",
            "cache_mode": "RW",
            "max_vcpu": 4,
            "max_mem_mib": 2048,
        })),
    )
    .await;
    assert_eq!(st, 201);

    let pr_jwt = sign_test_oidc("warm-kid", "pull_request", "refs/pull/42/merge");
    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(&pr_jwt),
        Some(json!({
            "spec": {
                "oci_image_digest": "sha256:rust-1.85",
                "arch": std::env::consts::ARCH,
                "mem_mib": 512,
                "vcpu": 2,
            }
        })),
    )
    .await;
    assert_eq!(st, 403);

    let main_jwt = sign_test_oidc("warm-kid", "push", "refs/heads/main");
    let (st, main_res) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/warm",
        Some(&main_jwt),
        Some(json!({
            "spec": {
                "oci_image_digest": "sha256:rust-1.85",
                "setup_script": "cargo fetch\n",
                "arch": std::env::consts::ARCH,
                "mem_mib": 512,
                "vcpu": 2,
            },
            "host_ids": ["warm-b"],
            "cache": {
                "cache_key": "cargo-main",
                "refresh_script": "cargo fetch --locked",
                "mount_path": "/cache",
                "size_mib": 256,
                "timeout_secs": 60,
                "force_refresh": true,
            }
        })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(main_res["warmed_hosts"], 1);
    assert_eq!(main_res["failed_hosts"], 0);
    assert_eq!(host_b.promote_calls.load(Ordering::Relaxed), 2);

    let _ = stop_hub.send(());
    let _ = stop_jwks.send(());
    let _ = stop_a.send(());
    let _ = stop_b.send(());
    let _ = hub_task.await;
}

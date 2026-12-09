#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use base64::Engine as _;
use clap::Parser;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pumice_hub::HubServer;
use pumice_hub::config::{
    DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER, HubArgs, HubConfig,
};
use pumice_hub::host_client::HostHttpClient;
use pumice_hub::poller::{poll_once, reap_expired_leases_once};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-operator-secret-token-0123456789";

const TEST_N_B64: &str = "-RJ3kVoTQmvVTsSC_oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6-MEVU6eEqr3EOaie--jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6_agLJJ-zZdnQ_Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ_50_YS18ipdVdUYhViVIVY30vwcJ_euo5y2jNdrc2Q8h3lbwscNq65_CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI-TPi8RkvTlzFQ";
const TEST_E_B64: &str = "AQAB";
const TEST_DER_B64: &str = "MIIEowIBAAKCAQEA+RJ3kVoTQmvVTsSC/oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6+MEVU6eEqr3EOaie++jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6/agLJJ+zZdnQ/Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ/50/YS18ipdVdUYhViVIVY30vwcJ/euo5y2jNdrc2Q8h3lbwscNq65/CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI+TPi8RkvTlzFQIDAQABAoIBADndPfUBSa8pMS2y/sHW+y/d79qxM5gJW9uiwNXiOOKBgxzMzPL84vtDt5zbTQsp/rplKRSK0KlgqRolcLteTFP0wG2DtV0MOFuuHupgUvZZtaomkfTWEOIghe3GhT6zHuOqVEXquJg9cIzMiVD799rn2Eqc0zXnejyjzWdWKa2RilU+cihUYQSE5yIqsPAdgZah22DfvYlWRovHyzJ4JPX0tw94db0/IRjR3TG5wymkcUVFA7nUrKzX9x/kC1T7xWnCaVgS19iUc/H5S7aCgoupEHxIHa+YzQqhKPSnj/pdajkvyiQTkABD5WPQTupv+3DNqLRVzBlRBLb01pV7uMMCgYEA/SHES8WQDTmt27FdxmOREyB0gMYP9YpFlfYL3y+P13HwiHj8+JUTshNQBoriYTrFq9yFp1a+owbBXOHJCaN8ifdqQYFbbDVZyb0BpFEQ/QNgsUU0Fqv72BKHIUuxIDQojRUI3MtyntMJVi0BJZsRvh+97eYjxYlq8ksL9bBK1k8CgYEA++TsrxEI4q6h5JUYJioDb8W7p4i0Fo5+PdZCjZr/8TkKHi9aeSPxGik3DGTEpySr2137u5fAq50VukR7J5DLhZDx6QKBvIUDRMcnbJmP1vbV/2ewZkDao49HjexKaAXKcUDy6TGXxuwsh1LCGLQ6collzzHGOqLjsL8xle1gK1sCgYAgUxyPFIaFudTi1i6EdBiFmcJm42QMVgD22nm/oYI73/f4ZYLgd6ERP3gbrcak5e1yOfHzYZdsmCM/KjITAgaYU7kE7nDvS4zQv0sjYZrKxJCnco/pSUMa35rT/Kd81kxLX+FG2NAlSgvKLmsUE05bug/1/kqZIig/EqhPUpjr7wKBgQCAMpAqwRaul4YZWbACrFs3ZYEN0Msmt7qUKhmRDBO6Zvc5SYxYHuy0DcnQavCSyF0WtgxJ+v+516aZOAUdq9mIzq3vkrEIiwGQ3XK5GKZWFyXuaI0kXVlo6KDYICv2KQxQ+2clO3ItcUFwVbQm8oLUjAzemEx0xzXuXEAWN8s8BQKBgGB6Q4yO+sSPmwHsv0bAjyx6Wcjkh+gD6JQbIb+e5z72UZsXECmJboEn16e4ILuLycb1MoLp102OmfTLWsg9L0jU1syBOpEZw5Yg8lbifEJlj1hndaslPqHtPnv5u3XHE3o2rRBcBQtGf0htfx06SSNSRV1FHzKqaFCjXNtfI9a2";

#[derive(Clone)]
struct MockHostState {
    node_id: String,
    labels: BTreeMap<String, String>,
    mem_total_mib: u64,
    mem_available_mib: u64,
    warm_checkpoints: Vec<(String, String)>,
    cache_keys: Vec<String>,
    sandboxes: Arc<Mutex<HashMap<String, String>>>,
    lease_tokens: Arc<Mutex<HashMap<String, String>>>,
    fork_calls: Arc<AtomicUsize>,
    create_calls: Arc<AtomicUsize>,
    seq: Arc<AtomicUsize>,
}

impl MockHostState {
    fn new(
        node_id: &str,
        mem_total_mib: u64,
        mem_available_mib: u64,
        warm_checkpoints: Vec<(String, String)>,
        cache_keys: Vec<String>,
    ) -> Self {
        Self {
            node_id: node_id.to_owned(),
            labels: BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]),
            mem_total_mib,
            mem_available_mib,
            warm_checkpoints,
            cache_keys,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            lease_tokens: Arc::new(Mutex::new(HashMap::new())),
            fork_calls: Arc::new(AtomicUsize::new(0)),
            create_calls: Arc::new(AtomicUsize::new(0)),
            seq: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("{prefix}-{}-{n}", self.node_id)
    }
}

fn json_resp(status: StatusCode, val: Value) -> impl IntoResponse {
    let bytes = serde_json::to_vec(&val).unwrap();
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        bytes,
    )
}

fn check_operator_auth(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {HOST_OP_TOK}"))
}

async fn mock_node_status(
    State(st): State<MockHostState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({ "error": "unauth" })).into_response();
    }
    let active = st.sandboxes.lock().unwrap().len();
    let warm: Vec<Value> = st
        .warm_checkpoints
        .iter()
        .map(|(cp, hash)| json!({ "checkpoint_id": cp, "warm_spec_hash": hash }))
        .collect();
    json_resp(
        StatusCode::OK,
        json!({
            "node_id": st.node_id,
            "daemon_version": "0.5.0",
            "arch": std::env::consts::ARCH,
            "labels": st.labels,
            "kvm_available": true,
            "assets_valid": true,
            "rootfs_fs_mode": "ext4",
            "ficlone_supported": true,
            "mem_total_mib": st.mem_total_mib,
            "mem_available_mib": st.mem_available_mib,
            "mem_reserve_mib": 1024,
            "active_sandboxes": active,
            "max_sandboxes": 32,
            "spare_pool_warm": 2,
            "warm_checkpoints": warm,
            "cache_keys": st.cache_keys,
        }),
    )
    .into_response()
}

async fn mock_create_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.create_calls.fetch_add(1, Ordering::Relaxed);
    let id = st.next_id("sb");
    st.sandboxes
        .lock()
        .unwrap()
        .insert(id.clone(), "created".to_owned());
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn mock_fork_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(cp): Path<String>,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.fork_calls.fetch_add(1, Ordering::Relaxed);
    let id = st.next_id("sb");
    st.sandboxes.lock().unwrap().insert(id.clone(), cp);
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn mock_delete_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.sandboxes.lock().unwrap().remove(&id);
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn mock_mint_lease_token(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    let tid = st.next_id("lstok");
    let raw = format!("pm_ls_mock_{tid}");
    let sb = req["sandbox_id"].as_str().unwrap().to_owned();
    st.lease_tokens
        .lock()
        .unwrap()
        .insert(tid.clone(), format!("{raw}:{sb}"));
    json_resp(
        StatusCode::CREATED,
        json!({ "token_id": tid, "token": raw }),
    )
    .into_response()
}

async fn mock_revoke_lease_token(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(tid): Path<String>,
) -> impl IntoResponse {
    if !check_operator_auth(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.lease_tokens.lock().unwrap().remove(&tid);
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn mock_run_command(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(sb): Path<String>,
) -> impl IntoResponse {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let Some(tok) = auth else {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    };
    let valid = st
        .lease_tokens
        .lock()
        .unwrap()
        .values()
        .any(|v| v == &format!("{tok}:{sb}"));
    if !valid {
        return json_resp(StatusCode::FORBIDDEN, json!({})).into_response();
    }
    json_resp(
        StatusCode::OK,
        json!({ "exit_code": 0, "host": st.node_id, "sandbox_id": sb }),
    )
    .into_response()
}

async fn spawn_mock_host(st: MockHostState) -> (SocketAddr, oneshot::Sender<()>) {
    let app = Router::new()
        .route("/v1/node/status", get(mock_node_status))
        .route("/v1/sandboxes", post(mock_create_sandbox))
        .route("/v1/sandboxes/{id}", delete(mock_delete_sandbox))
        .route("/v1/sandboxes/{id}/run", post(mock_run_command))
        .route("/v1/checkpoints/{id}/fork", post(mock_fork_sandbox))
        .route("/v1/lease-tokens", post(mock_mint_lease_token))
        .route("/v1/lease-tokens/{id}", delete(mock_revoke_lease_token))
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
    let resp_body = &raw[sep + 4..];
    let parsed = serde_json::from_slice(resp_body).unwrap_or(Value::Null);
    (status, parsed)
}

fn write_host_token_file(tmp: &TempDir, name: &str) -> String {
    let p = tmp.path().join(name);
    fs::write(&p, HOST_OP_TOK).unwrap();
    format!("file:{}", p.display())
}

#[tokio::test]
async fn enrollment_heartbeat_affinity_hybrid_proxy_direct_and_drain() {
    let tmp = TempDir::new().unwrap();
    let tok_ref = write_host_token_file(&tmp, "host-op.tok");

    let warm_st = MockHostState::new(
        "host-warm",
        32_768,
        16_384,
        vec![("cp-warm-abc".to_owned(), "sha256:warm-repo-1".to_owned())],
        vec!["rust-main".to_owned()],
    );
    let cold_st = MockHostState::new("host-cold", 65_536, 49_152, Vec::new(), Vec::new());

    let (warm_addr, _warm_tx) = spawn_mock_host(warm_st.clone()).await;
    let (cold_addr, _cold_tx) = spawn_mock_host(cold_st.clone()).await;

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
    let hub_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await
            .unwrap();
    });

    for (id, addr) in [("host-warm", warm_addr), ("host-cold", cold_addr)] {
        let (st, body) = http_json(
            hub_addr,
            "POST",
            "/v1/fleet/hosts",
            Some(ADMIN_TOK),
            Some(json!({
                "host_id": id,
                "endpoint_url": format!("http://{addr}"),
                "auth_token_ref": tok_ref,
            })),
        )
        .await;
        assert_eq!(st, 201, "enroll={body}");
        assert_eq!(body["state"], "ENROLLING");
    }

    assert_eq!(poll_once(&hub_state).await, 2);

    let (st, status) = http_json(hub_addr, "GET", "/v1/fleet/status", Some(ADMIN_TOK), None).await;
    assert_eq!(st, 200);
    assert_eq!(status["total_hosts"], 2);
    assert_eq!(status["ready_hosts"], 2);
    assert_eq!(status["warm_c0_count"], 1);
    assert_eq!(status["cache_key_count"], 1);

    let (st, tok_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/api-tokens",
        Some(ADMIN_TOK),
        Some(json!({
            "name": "ci-pr",
            "role": "CI_RUNNER",
            "allowed_tiers": ["untrusted-pr"]
        })),
    )
    .await;
    assert_eq!(st, 201);
    let ci_tok = tok_resp["token"].as_str().unwrap().to_owned();

    let lease_req = json!({
        "idempotency_key": "run-100-job-1",
        "labels": { "tier": "untrusted-pr" },
        "warm_spec_hash": "sha256:warm-repo-1",
        "cache_key": "rust-main",
        "workspace_branch": "pr/99",
        "access_mode": "HYBRID",
        "mem_mib": 512,
        "vcpu": 2,
        "ttl_secs": 300
    });
    let (st, lease_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&ci_tok),
        Some(lease_req.clone()),
    )
    .await;
    assert_eq!(st, 201, "create lease={lease_resp}");
    let lease_id = lease_resp["lease"]["lease_id"].as_str().unwrap().to_owned();
    let sandbox_id = lease_resp["lease"]["sandbox_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(lease_resp["lease"]["host_id"], "host-warm");
    assert_eq!(lease_resp["lease"]["state"], "RUNNING");
    assert_eq!(warm_st.fork_calls.load(Ordering::Relaxed), 1);
    assert_eq!(warm_st.create_calls.load(Ordering::Relaxed), 0);

    let proxy_url = lease_resp["proxy_url"].as_str().unwrap().to_owned();
    let direct_url = lease_resp["direct"]["endpoint_url"].as_str().unwrap();
    let direct_addr: SocketAddr = direct_url.strip_prefix("http://").unwrap().parse().unwrap();
    let direct_tok = lease_resp["direct"]["lease_token"].as_str().unwrap();

    let (st, dup) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&ci_tok),
        Some(lease_req),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(dup["lease"]["lease_id"], lease_id);
    assert_eq!(warm_st.fork_calls.load(Ordering::Relaxed), 1);

    let (st, direct_run) = http_json(
        direct_addr,
        "POST",
        &format!("/v1/sandboxes/{sandbox_id}/run"),
        Some(direct_tok),
        Some(json!({ "argv": ["true"] })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(direct_run["host"], "host-warm");

    let (st, proxy_run) = http_json(
        hub_addr,
        "POST",
        &format!("{proxy_url}/v1/sandboxes/{sandbox_id}/run"),
        Some(&ci_tok),
        Some(json!({ "argv": ["true"] })),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(proxy_run["host"], "host-warm");

    let (st, _) = http_json(
        hub_addr,
        "GET",
        &format!("{proxy_url}/v1/node/status"),
        Some(&ci_tok),
        None,
    )
    .await;
    assert_eq!(st, 403);
    let (st, _) = http_json(
        hub_addr,
        "POST",
        &format!("{proxy_url}/v1/sandboxes/other-sb/run"),
        Some(&ci_tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, 403);

    let (st, drain_resp) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/hosts/host-warm/drain",
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(drain_resp["state"], "DRAINING");

    let (st, second_lease) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&ci_tok),
        Some(json!({
            "idempotency_key": "run-100-job-2",
            "labels": { "tier": "untrusted-pr" },
            "warm_spec_hash": "sha256:warm-repo-1",
            "workspace_branch": "pr/99",
            "access_mode": "PROXY",
            "mem_mib": 512,
            "vcpu": 2,
            "ttl_secs": 300
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(second_lease["lease"]["host_id"], "host-cold");
    assert!(second_lease["direct"].is_null());
    assert_eq!(cold_st.create_calls.load(Ordering::Relaxed), 1);

    let (st, rel) = http_json(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(&ci_tok),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(rel["state"], "COMPLETED");
    assert!(warm_st.sandboxes.lock().unwrap().is_empty());
    assert!(warm_st.lease_tokens.lock().unwrap().is_empty());

    let _ = hub_tx.send(());
    hub_task.await.unwrap();
}

#[derive(Serialize)]
struct GhTestClaims<'a> {
    iss: &'a str,
    aud: &'a str,
    sub: &'a str,
    exp: u64,
    nbf: u64,
    repository: &'a str,
    event_name: &'a str,
    #[serde(rename = "ref")]
    git_ref: &'a str,
}

#[tokio::test]
async fn oidc_jwks_policy_clamping_quota_and_ttl_reaper() {
    let tmp = TempDir::new().unwrap();
    let tok_ref = write_host_token_file(&tmp, "host-op.tok");
    let host_st = MockHostState::new("host-1", 32_768, 24_000, Vec::new(), Vec::new());
    let (host_addr, _host_tx) = spawn_mock_host(host_st.clone()).await;
    let (jwks_addr, _jwks_tx) = spawn_mock_jwks("gh-k1".to_owned()).await;

    let db_path = tmp.path().join("hub-oidc.db");
    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--db-path",
        db_path.to_str().unwrap(),
        "--bootstrap-admin-token",
        ADMIN_TOK,
        "--oidc-jwks-url",
        &format!("http://{jwks_addr}/.well-known/jwks"),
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
            "host_id": "host-1",
            "endpoint_url": format!("http://{host_addr}"),
            "auth_token_ref": tok_ref,
        })),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);

    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(json!({
            "name": "fork-pr-policy",
            "repo_pattern": "pumice-sh/*",
            "events": ["pull_request"],
            "ref_pattern": "refs/pull/*/merge",
            "target_tier": "untrusted-pr",
            "egress_profile": "strict-pr",
            "cache_mode": "RO",
            "max_concurrent_per_repo": 4,
            "max_concurrent_per_pr": 1,
            "max_lease_ttl_secs": 60,
            "max_vcpu": 2,
            "max_mem_mib": 1024
        })),
    )
    .await;
    assert_eq!(st, 201);

    let der = base64::engine::general_purpose::STANDARD
        .decode(TEST_DER_B64)
        .unwrap();
    let enc_key = EncodingKey::from_rsa_der(&der);
    let now = jsonwebtoken::get_current_timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("gh-k1".to_owned());
    let claims = GhTestClaims {
        iss: DEFAULT_GITHUB_OIDC_ISSUER,
        aud: DEFAULT_GITHUB_OIDC_AUDIENCE,
        sub: "repo:pumice-sh/pumice:pull_request",
        exp: now + 300,
        nbf: now.saturating_sub(5),
        repository: "pumice-sh/pumice",
        event_name: "pull_request",
        git_ref: "refs/pull/42/merge",
    };
    let jwt = encode(&header, &claims, &enc_key).unwrap();

    let (st, oidc_lease) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt),
        Some(json!({
            "idempotency_key": "oidc-run-1",
            "workspace_branch": "pr/42",
            "cache_mode": "RW",
            "vcpu": 16,
            "mem_mib": 8192,
            "ttl_secs": 3600
        })),
    )
    .await;
    assert_eq!(st, 201, "oidc lease={oidc_lease}");
    assert_eq!(oidc_lease["lease"]["cache_mode"], "RO");
    assert_eq!(oidc_lease["lease"]["vcpu"], 2);
    assert_eq!(oidc_lease["lease"]["mem_mib"], 1024);
    assert_eq!(oidc_lease["lease"]["ttl_secs"], 60);
    assert_eq!(oidc_lease["lease"]["pr_number"], 42);

    let (st, quota_err) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt),
        Some(json!({
            "idempotency_key": "oidc-run-2",
            "workspace_branch": "pr/42",
            "ttl_secs": 60
        })),
    )
    .await;
    assert_eq!(st, 429, "expected 429, got {quota_err}");

    let hs_jwt = encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(b"secret").unwrap(),
    )
    .unwrap();
    let (st, _) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&hs_jwt),
        Some(json!({ "idempotency_key": "hs-bad", "allow_cas_sync": false })),
    )
    .await;
    assert_eq!(st, 401);

    let (st, short_lease) = http_json(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "short-ttl-1",
            "labels": { "tier": "untrusted-pr" },
            "allow_cas_sync": false,
            "ttl_secs": 1
        })),
    )
    .await;
    assert_eq!(st, 201);
    let short_id = short_lease["lease"]["lease_id"].as_str().unwrap();

    tokio::time::sleep(Duration::from_millis(1150)).await;
    assert_eq!(reap_expired_leases_once(&hub_state).await, 1);

    let (st, after) = http_json(
        hub_addr,
        "GET",
        &format!("/v1/fleet/leases/{short_id}"),
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(after["state"], "EXPIRED");

    let _ = HostHttpClient::new();
    let _ = hub_tx.send(());
    hub_task.await.unwrap();
}

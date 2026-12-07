#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! Security audit regression suite for `pumice-hub`:
//! - GitHub OIDC algorithm confusion (`none`, `HS256`) and JWKS amplification cooldown (200 & 5xx),
//! - Hub reverse-proxy path smuggling, query injection, digest validation, and cross-org isolation,
//! - `pumice-cas` merge_guard enforcement against host auto-execution surfaces and `.git`.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pumice_cas::{
    BranchName, CasError, CommitOptions, EntryMode, FlatEntry, MergeBackOptions, RelPath,
    WorkspaceStore,
};
use pumice_hub::HubServer;
use pumice_hub::auth::tokens::mint_api_token;
use pumice_hub::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER, HubConfig};
use pumice_hub::poller::poll_once;
use pumice_hub::state::ApiRole;
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-sec-audit-admin-tok-0123456789abcdef";
const HOST_OP_TOK: &str = "host-sec-audit-op-secret-token-0123456789";

const TEST_N_B64: &str = "-RJ3kVoTQmvVTsSC_oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6-MEVU6eEqr3EOaie--jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6_agLJJ-zZdnQ_Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ_50_YS18ipdVdUYhViVIVY30vwcJ_euo5y2jNdrc2Q8h3lbwscNq65_CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI-TPi8RkvTlzFQ";
const TEST_E_B64: &str = "AQAB";
const TEST_DER_B64: &str = "MIIEowIBAAKCAQEA+RJ3kVoTQmvVTsSC/oqMBgnMPZcaV80nKvpq1FOtytMGWj0dQtL2pUaKZ6OwpW6+MEVU6eEqr3EOaie++jmVHkqkslSbANNGAMPB5ddzWKVQgtDqG1KteOPuHXLdTufFzbJNTDEsJOyEf13h4NTyABQ6/agLJJ+zZdnQ/Z0ROKpyRHyyA3Ue98VEFsYCqPo41hZ/50/YS18ipdVdUYhViVIVY30vwcJ/euo5y2jNdrc2Q8h3lbwscNq65/CqHQm61UoAGg6kG2jxziduC6EW7uZUoAXwTkHgKUN1WbybvNf1TvsQdp3uqwG8gV0CpldpS3IiMf4RI+TPi8RkvTlzFQIDAQABAoIBADndPfUBSa8pMS2y/sHW+y/d79qxM5gJW9uiwNXiOOKBgxzMzPL84vtDt5zbTQsp/rplKRSK0KlgqRolcLteTFP0wG2DtV0MOFuuHupgUvZZtaomkfTWEOIghe3GhT6zHuOqVEXquJg9cIzMiVD799rn2Eqc0zXnejyjzWdWKa2RilU+cihUYQSE5yIqsPAdgZah22DfvYlWRovHyzJ4JPX0tw94db0/IRjR3TG5wymkcUVFA7nUrKzX9x/kC1T7xWnCaVgS19iUc/H5S7aCgoupEHxIHa+YzQqhKPSnj/pdajkvyiQTkABD5WPQTupv+3DNqLRVzBlRBLb01pV7uMMCgYEA/SHES8WQDTmt27FdxmOREyB0gMYP9YpFlfYL3y+P13HwiHj8+JUTshNQBoriYTrFq9yFp1a+owbBXOHJCaN8ifdqQYFbbDVZyb0BpFEQ/QNgsUU0Fqv72BKHIUuxIDQojRUI3MtyntMJVi0BJZsRvh+97eYjxYlq8ksL9bBK1k8CgYEA++TsrxEI4q6h5JUYJioDb8W7p4i0Fo5+PdZCjZr/8TkKHi9aeSPxGik3DGTEpySr2137u5fAq50VukR7J5DLhZDx6QKBvIUDRMcnbJmP1vbV/2ewZkDao49HjexKaAXKcUDy6TGXxuwsh1LCGLQ6collzzHGOqLjsL8xle1gK1sCgYAgUxyPFIaFudTi1i6EdBiFmcJm42QMVgD22nm/oYI73/f4ZYLgd6ERP3gbrcak5e1yOfHzYZdsmCM/KjITAgaYU7kE7nDvS4zQv0sjYZrKxJCnco/pSUMa35rT/Kd81kxLX+FG2NAlSgvKLmsUE05bug/1/kqZIig/EqhPUpjr7wKBgQCAMpAqwRaul4YZWbACrFs3ZYEN0Msmt7qUKhmRDBO6Zvc5SYxYHuy0DcnQavCSyF0WtgxJ+v+516aZOAUdq9mIzq3vkrEIiwGQ3XK5GKZWFyXuaI0kXVlo6KDYICv2KQxQ+2clO3ItcUFwVbQm8oLUjAzemEx0xzXuXEAWN8s8BQKBgGB6Q4yO+sSPmwHsv0bAjyx6Wcjkh+gD6JQbIb+e5z72UZsXECmJboEn16e4ILuLycb1MoLp102OmfTLWsg9L0jU1syBOpEZw5Yg8lbifEJlj1hndaslPqHtPnv5u3XHE3o2rRBcBQtGf0htfx06SSNSRV1FHzKqaFCjXNtfI9a2";

fn json_resp(status: StatusCode, val: Value) -> impl IntoResponse {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serde_json::to_vec(&val).unwrap(),
    )
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path_and_query: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or("");
    let mut req =
        format!("{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str(&format!(
        "Content-Length: {}\r\n\r\n{payload}",
        payload.len()
    ));
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, body_str) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let json = serde_json::from_str(body_str).unwrap_or_else(|_| json!({ "raw": body_str }));
    (status, json)
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    repository: String,
    event_name: String,
    #[serde(rename = "ref")]
    git_ref: String,
    exp: usize,
    nbf: usize,
}

fn sign_rs256(kid: &str, repo: &str, pr_num: u64) -> String {
    let now = usize::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_owned());
    let claims = Claims {
        iss: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        aud: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        sub: format!("repo:{repo}:pull_request"),
        repository: repo.to_owned(),
        event_name: "pull_request".to_owned(),
        git_ref: format!("refs/pull/{pr_num}/merge"),
        exp: now + 600,
        nbf: now.saturating_sub(30),
    };
    let der = base64::engine::general_purpose::STANDARD
        .decode(TEST_DER_B64)
        .unwrap();
    let key = EncodingKey::from_rsa_der(&der);
    encode(&header, &claims, &key).unwrap()
}

#[derive(Clone)]
struct CountingJwksState {
    kid: String,
    fetches: Arc<AtomicUsize>,
    return_500: Arc<AtomicBool>,
}

async fn spawn_counting_jwks(
    kid: &str,
    return_500_initially: bool,
) -> (SocketAddr, CountingJwksState, oneshot::Sender<()>) {
    let st = CountingJwksState {
        kid: kid.to_owned(),
        fetches: Arc::new(AtomicUsize::new(0)),
        return_500: Arc::new(AtomicBool::new(return_500_initially)),
    };
    let app = Router::new()
        .route(
            "/.well-known/jwks",
            get(|State(st): State<CountingJwksState>| async move {
                st.fetches.fetch_add(1, Ordering::Relaxed);
                if st.return_500.load(Ordering::Relaxed) {
                    return json_resp(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": "down" }),
                    )
                    .into_response();
                }
                json_resp(
                    StatusCode::OK,
                    json!({
                        "keys": [{
                            "kty": "RSA",
                            "kid": st.kid,
                            "alg": "RS256",
                            "use": "sig",
                            "n": TEST_N_B64,
                            "e": TEST_E_B64
                        }]
                    }),
                )
                .into_response()
            }),
        )
        .with_state(st.clone());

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
    (addr, st, tx)
}

#[derive(Clone)]
struct AuditHostState {
    sandboxes: Arc<Mutex<Vec<String>>>,
    tokens: Arc<Mutex<Vec<String>>>,
    forbidden_hits: Arc<AtomicUsize>,
    seq: Arc<AtomicUsize>,
}

async fn spawn_audit_host() -> (SocketAddr, AuditHostState, oneshot::Sender<()>) {
    let st = AuditHostState {
        sandboxes: Arc::new(Mutex::new(Vec::new())),
        tokens: Arc::new(Mutex::new(Vec::new())),
        forbidden_hits: Arc::new(AtomicUsize::new(0)),
        seq: Arc::new(AtomicUsize::new(0)),
    };

    let app = Router::new()
        .route(
            "/v1/node/status",
            get(
                |State(st): State<AuditHostState>, headers: HeaderMap| async move {
                    let auth = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
                    if auth != Some(&format!("Bearer {HOST_OP_TOK}")) {
                        st.forbidden_hits.fetch_add(1, Ordering::Relaxed);
                        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
                    }
                    json_resp(
                        StatusCode::OK,
                        json!({
                            "node_id": "host-audit",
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
                            "active_sandboxes": st.sandboxes.lock().unwrap().len(),
                            "max_sandboxes": 16,
                            "spare_pool_warm": 1,
                            "warm_checkpoints": [],
                            "cache_keys": []
                        }),
                    )
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/sandboxes",
            post(|State(st): State<AuditHostState>| async move {
                let n = st.seq.fetch_add(1, Ordering::Relaxed) + 1;
                let id = format!("sb-audit-{n}");
                st.sandboxes.lock().unwrap().push(id.clone());
                json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(
                |State(st): State<AuditHostState>, Path(id): Path<String>| async move {
                    st.sandboxes.lock().unwrap().retain(|x| x != &id);
                    json_resp(StatusCode::OK, json!({ "deleted": true }))
                },
            ),
        )
        .route(
            "/v1/lease-tokens",
            post(
                |State(st): State<AuditHostState>, headers: HeaderMap| async move {
                    let auth = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
                    if auth != Some(&format!("Bearer {HOST_OP_TOK}")) {
                        st.forbidden_hits.fetch_add(1, Ordering::Relaxed);
                        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
                    }
                    let n = st.seq.fetch_add(1, Ordering::Relaxed) + 1;
                    let tid = format!("tid-{n}");
                    st.tokens.lock().unwrap().push(tid.clone());
                    json_resp(
                        StatusCode::CREATED,
                        json!({ "token_id": tid, "token": "pm_ls_ok" }),
                    )
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/lease-tokens/{tid}",
            delete(
                |State(st): State<AuditHostState>, Path(tid): Path<String>| async move {
                    st.tokens.lock().unwrap().retain(|x| x != &tid);
                    json_resp(StatusCode::OK, json!({ "deleted": true }))
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}/run",
            post(|| async { json_resp(StatusCode::OK, json!({ "exit_code": 0 })) }),
        )
        .route(
            "/v1/cas/blobs/{digest}",
            get(|| async { json_resp(StatusCode::OK, json!({ "ok": true })) }),
        )
        .with_state(st.clone());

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
    (addr, st, tx)
}

#[tokio::test]
async fn oidc_rejects_alg_confusion_and_throttles_jwks_on_unknown_kid_and_outage() {
    // Part A: outage (HTTP 500) still honors refresh cooldown so flood triggers only 1 JWKS fetch.
    let (jwks_addr, jwks_st, jwks_tx) = spawn_counting_jwks("k-live", true).await;
    let tmp = TempDir::new().unwrap();
    let cfg = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: tmp.path().join("hub-outage.db"),
        bootstrap_admin_token: Some(ADMIN_TOK.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: format!("http://{jwks_addr}/.well-known/jwks"),
        oidc_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        oidc_audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 60,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let srv = HubServer::bind(cfg).await.unwrap();
    let hub_addr = srv.local_addr();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    // Rejects `alg: none`, `HS256`, and missing `kid` without touching JWKS.
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let alg_none = format!(
        "{}.{}.",
        b64.encode(r#"{"alg":"none"}"#),
        b64.encode(r#"{"iss":"https://token.actions.githubusercontent.com","aud":"pumice-hub","sub":"s","exp":4102444800}"#)
    );
    let hs256 = encode(
        &Header {
            alg: Algorithm::HS256,
            kid: Some("k-live".to_owned()),
            ..Header::default()
        },
        &json!({
            "iss": DEFAULT_GITHUB_OIDC_ISSUER,
            "aud": DEFAULT_GITHUB_OIDC_AUDIENCE,
            "sub": "s",
            "exp": 4_102_444_800u64,
        }),
        &EncodingKey::from_secret(b"attacker-secret").unwrap(),
    )
    .unwrap();
    let no_kid = encode(
        &Header::new(Algorithm::RS256),
        &json!({
            "iss": DEFAULT_GITHUB_OIDC_ISSUER,
            "aud": DEFAULT_GITHUB_OIDC_AUDIENCE,
            "sub": "s",
            "exp": 4_102_444_800u64,
        }),
        &EncodingKey::from_rsa_der(
            &base64::engine::general_purpose::STANDARD
                .decode(TEST_DER_B64)
                .unwrap(),
        ),
    )
    .unwrap();

    for bad_tok in [alg_none, hs256, no_kid] {
        let (st, _) = send_http(hub_addr, "GET", "/v1/fleet/leases", Some(&bad_tok), None).await;
        assert_eq!(st, 401);
    }
    assert_eq!(
        jwks_st.fetches.load(Ordering::Relaxed),
        0,
        "alg confusion / missing kid must not fetch JWKS"
    );

    // Flood 5 unknown-kid requests while JWKS returns 500 -> only 1 JWKS fetch allowed.
    for _ in 0..5 {
        let ghost = sign_rs256("ghost-kid", "pumice-sh/pumice", 7);
        let (st, _) = send_http(hub_addr, "GET", "/v1/fleet/leases", Some(&ghost), None).await;
        assert_eq!(st, 401);
    }
    assert_eq!(
        jwks_st.fetches.load(Ordering::Relaxed),
        1,
        "JWKS outage must honor cooldown instead of amplifying 5x"
    );

    let _ = hub_tx.send(());
    let _ = jwks_tx.send(());

    // Part B: healthy JWKS 200 enforces cooldown on unknown kid, while valid kid still works.
    let (jwks_ok_addr, jwks_ok_st, jwks_ok_tx) = spawn_counting_jwks("k-valid", false).await;
    let tmp_ok = TempDir::new().unwrap();
    let cfg_ok = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: tmp_ok.path().join("hub-ok.db"),
        bootstrap_admin_token: Some(ADMIN_TOK.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: format!("http://{jwks_ok_addr}/.well-known/jwks"),
        oidc_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        oidc_audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 60,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let srv_ok = HubServer::bind(cfg_ok).await.unwrap();
    let hub_ok_addr = srv_ok.local_addr();
    let (hub_ok_tx, hub_ok_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv_ok
            .serve_with_shutdown(async {
                let _ = hub_ok_rx.await;
            })
            .await
            .unwrap();
    });

    for _ in 0..5 {
        let bad = sign_rs256("unknown-kid", "pumice-sh/pumice", 8);
        let (st, _) = send_http(hub_ok_addr, "GET", "/v1/fleet/leases", Some(&bad), None).await;
        assert_eq!(st, 401);
    }
    assert_eq!(jwks_ok_st.fetches.load(Ordering::Relaxed), 1);

    let _ = hub_ok_tx.send(());
    let _ = jwks_ok_tx.send(());
}

#[tokio::test]
async fn hub_proxy_blocks_path_smuggling_invalid_digest_operator_routes_and_cross_org_leases() {
    let (host_addr, host_st, host_tx) = spawn_audit_host().await;
    let tmp = TempDir::new().unwrap();
    let cfg = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: tmp.path().join("hub-proxy-audit.db"),
        bootstrap_admin_token: Some(ADMIN_TOK.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: "http://127.0.0.1:9/jwks".to_owned(),
        oidc_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        oidc_audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 30,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let srv = HubServer::bind(cfg).await.unwrap();
    let hub_addr = srv.local_addr();
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let tok_path = tmp.path().join("host-op.tok");
    fs::write(&tok_path, HOST_OP_TOK).unwrap();
    let enroll = json!({
        "host_id": "host-audit",
        "endpoint_url": format!("http://{host_addr}"),
        "auth_token_ref": format!("file:{}", tok_path.display())
    });
    let (st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(&enroll.to_string()),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);

    // Mint isolated default-org (`tok_a`) and separate `org-b` (`tok_b`) developer tokens.
    let (st_a, tok_a_json) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/api-tokens",
        Some(ADMIN_TOK),
        Some(&json!({ "name": "org-a", "role": "DEVELOPER" }).to_string()),
    )
    .await;
    assert_eq!(st_a, 201);
    let tok_a = tok_a_json["token"].as_str().unwrap().to_owned();

    let tok_b = mint_api_token(
        hub_state.store.as_ref(),
        "org-b",
        "org-b".to_owned(),
        ApiRole::Developer,
        vec![],
        None,
    )
    .unwrap()
    .token;

    let (lease_st, lease_json) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&tok_a),
        Some(&json!({ "idempotency_key": "audit-1", "access_mode": "PROXY", "workspace_branch": "pr/1" }).to_string()),
    )
    .await;
    assert_eq!(lease_st, 201);
    let lease_id = lease_json["lease"]["lease_id"].as_str().unwrap();
    let sandbox_id = lease_json["lease"]["sandbox_id"].as_str().unwrap();

    // Valid allowlisted calls succeed.
    let valid_digest = "a".repeat(64);
    let (ok_run, _) = send_http(
        hub_addr,
        "POST",
        &format!("/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/{sandbox_id}/run"),
        Some(&tok_a),
        Some(r#"{"argv":["/bin/echo","ok"]}"#),
    )
    .await;
    assert_eq!(ok_run, 200);
    let (ok_blob, _) = send_http(
        hub_addr,
        "GET",
        &format!("/v1/fleet/leases/{lease_id}/proxy/v1/cas/blobs/{valid_digest}"),
        Some(&tok_a),
        None,
    )
    .await;
    assert_eq!(ok_blob, 200);

    // Every smuggling / cross-sandbox / operator / bad-digest / fragment vector is blocked.
    for (method, tail, expected) in [
        ("GET", "v1/sandboxes/%2e%2e/node/status", 403),
        ("GET", &format!("v1/sandboxes/./{sandbox_id}"), 403),
        ("POST", &format!("v1/sandboxes/{sandbox_id}%2frun"), 403),
        ("POST", "v1/sandboxes/sb-other/run", 403),
        ("GET", "v1/cas/blobs/not-a-sha256", 403),
        ("GET", "v1/node/status", 403),
        ("POST", "v1/lease-tokens", 403),
        (
            "POST",
            &format!("v1/sandboxes/{sandbox_id}/run?x=1 bad"),
            400,
        ),
    ] {
        let (code, _) = send_http(
            hub_addr,
            method,
            &format!("/v1/fleet/leases/{lease_id}/proxy/{tail}"),
            Some(&tok_a),
            (method == "POST").then_some("{}"),
        )
        .await;
        assert_eq!(code, expected, "unexpected status for {method} {tail}");
    }

    // Cross-org isolation: org-b cannot touch org-a's lease or proxy.
    let (cross_proxy, _) = send_http(
        hub_addr,
        "POST",
        &format!("/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/{sandbox_id}/run"),
        Some(&tok_b),
        Some("{}"),
    )
    .await;
    assert_eq!(cross_proxy, 403);
    let (cross_del, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(&tok_b),
        None,
    )
    .await;
    assert_eq!(cross_del, 404);

    assert_eq!(host_st.forbidden_hits.load(Ordering::Relaxed), 0);

    let (rel_st, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(&tok_a),
        None,
    )
    .await;
    assert_eq!(rel_st, 200);
    assert!(host_st.sandboxes.lock().unwrap().is_empty());
    assert!(host_st.tokens.lock().unwrap().is_empty());

    let _ = hub_tx.send(());
    let _ = host_tx.send(());
}

#[test]
fn cas_merge_guard_blocks_high_risk_surfaces_and_git_paths() {
    let cas_dir = TempDir::new().unwrap();
    let host_dir = TempDir::new().unwrap();
    fs::write(host_dir.path().join("lib.rs"), b"pub fn ok() {}\n").unwrap();

    let store = WorkspaceStore::open(cas_dir.path()).unwrap();
    let base_branch = BranchName::parse("main").unwrap();
    let mut base_entries = BTreeMap::new();
    let lib_digest = store.objects().put_blob(b"pub fn ok() {}\n").unwrap();
    base_entries.insert(
        RelPath::parse("lib.rs").unwrap(),
        FlatEntry::File {
            digest: lib_digest,
            size: 15,
            mode: EntryMode::regular_default(),
        },
    );
    let base_commit = store
        .commit_flat_tree(
            &base_branch,
            base_entries.clone(),
            &CommitOptions::new("base"),
        )
        .unwrap();

    // High-risk workflow / editor / envrc changes are blocked under default options.
    let risky_branch = BranchName::parse("pr/risky").unwrap();
    let mut risky_entries = base_entries.clone();
    let ci_digest = store.objects().put_blob(b"name: evil\n").unwrap();
    risky_entries.insert(
        RelPath::parse(".github/workflows/ci.yml").unwrap(),
        FlatEntry::File {
            digest: ci_digest,
            size: 11,
            mode: EntryMode::regular_default(),
        },
    );
    let risky_commit = store
        .commit_flat_tree(&risky_branch, risky_entries, &CommitOptions::new("risky"))
        .unwrap();

    let err = store
        .merge_back_to_directory(
            base_commit.tree,
            risky_commit.tree,
            host_dir.path(),
            &MergeBackOptions::default(),
        )
        .unwrap_err();
    assert!(
        matches!(err, CasError::HighRiskMergeBlocked { .. }),
        "expected HighRiskMergeBlocked, got {err:?}"
    );
    assert!(!host_dir.path().join(".github/workflows/ci.yml").exists());

    // `.git/**` paths are unconditionally rejected even at CAS commit time.
    let git_branch = BranchName::parse("pr/git").unwrap();
    let mut git_entries = base_entries;
    let hook_digest = store.objects().put_blob(b"#!/bin/sh\necho pwn\n").unwrap();
    git_entries.insert(
        RelPath::parse(".git/hooks/post-checkout").unwrap(),
        FlatEntry::File {
            digest: hook_digest,
            size: 19,
            mode: EntryMode::executable_default(),
        },
    );
    let git_err = store
        .commit_flat_tree(&git_branch, git_entries, &CommitOptions::new("git"))
        .unwrap_err();
    assert!(
        matches!(git_err, CasError::ProtectedPath(_)),
        "expected ProtectedPath, got {git_err:?}"
    );
}

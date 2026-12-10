#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pumice_hub::HubServer;
use pumice_hub::auth::tokens::mint_api_token;
use pumice_hub::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER, HubConfig};
use pumice_hub::poller::poll_once;
use pumice_hub::state::{ApiRole, CacheMode};
use pumice_hub::store::{OidcPolicyRecord, now_unix_ms};
use serde::Serialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOK: &str = "pumice-hub-thermos-admin-tok-0123456789abcdef";
const HOST_OP_TOK: &str = "host-thermos-op-secret-token-0123456789";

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
struct RecordingHostState {
    node_id: String,
    tier: String,
    warm_hash: Option<String>,
    cache_key: Option<String>,
    created_bodies: Arc<Mutex<Vec<Value>>>,
    next_id: Arc<AtomicUsize>,
}

async fn start_recording_host(
    node_id: &str,
    tier: &str,
    warm_hash: Option<&str>,
    cache_key: Option<&str>,
) -> (SocketAddr, RecordingHostState, oneshot::Sender<()>) {
    let st = RecordingHostState {
        node_id: node_id.to_owned(),
        tier: tier.to_owned(),
        warm_hash: warm_hash.map(ToOwned::to_owned),
        cache_key: cache_key.map(ToOwned::to_owned),
        created_bodies: Arc::new(Mutex::new(Vec::new())),
        next_id: Arc::new(AtomicUsize::new(1)),
    };

    let app = Router::new()
        .route(
            "/v1/node/status",
            get(|State(s): State<RecordingHostState>| async move {
                let warm_checkpoints = match &s.warm_hash {
                    Some(h) => vec![json!({ "checkpoint_id": "cp-1", "warm_spec_hash": h })],
                    None => vec![],
                };
                let cache_keys = match &s.cache_key {
                    Some(k) => vec![k.clone()],
                    None => vec![],
                };
                json_resp(
                    StatusCode::OK,
                    json!({
                        "node_id": s.node_id,
                        "arch": std::env::consts::ARCH,
                        "labels": { "tier": s.tier },
                        "kvm_available": true,
                        "assets_valid": true,
                        "ficlone_supported": true,
                        "mem_total_mib": 32768,
                        "mem_available_mib": 24000,
                        "mem_reserve_mib": 1024,
                        "active_sandboxes": 0,
                        "max_sandboxes": 32,
                        "spare_pool_warm": 0,
                        "warm_checkpoints": warm_checkpoints,
                        "cache_keys": cache_keys
                    }),
                )
            }),
        )
        .route(
            "/v1/sandboxes",
            post(
                |State(s): State<RecordingHostState>, body: String| async move {
                    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    s.created_bodies.lock().unwrap().push(parsed);
                    let n = s.next_id.fetch_add(1, Ordering::Relaxed);
                    json_resp(
                        StatusCode::CREATED,
                        json!({ "sandbox": { "id": format!("sb-{n}") } }),
                    )
                },
            ),
        )
        .route(
            "/v1/sandboxes/{id}",
            delete(|Path(_id): Path<String>| async move {
                json_resp(StatusCode::OK, json!({ "removed": true }))
            }),
        )
        .route(
            "/v1/sandboxes/{id}/run",
            post(|Path(id): Path<String>| async move {
                json_resp(StatusCode::OK, json!({ "ran_on": id }))
            }),
        )
        .route(
            "/v1/lease-tokens",
            post(|State(s): State<RecordingHostState>| async move {
                let n = s.next_id.fetch_add(1, Ordering::Relaxed);
                json_resp(
                    StatusCode::CREATED,
                    json!({
                        "token_id": format!("lt-{n}"),
                        "token": format!("pm_lease_tok_{n}")
                    }),
                )
            }),
        )
        .route(
            "/v1/lease-tokens/{id}",
            delete(|Path(_id): Path<String>| async move {
                json_resp(StatusCode::OK, json!({ "revoked": true }))
            }),
        )
        .with_state(st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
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

async fn start_jwks_server() -> (String, oneshot::Sender<()>) {
    let app = Router::new().route(
        "/jwks",
        get(|| async move {
            json_resp(
                StatusCode::OK,
                json!({
                    "keys": [{
                        "kty": "RSA",
                        "kid": "k1",
                        "use": "sig",
                        "alg": "RS256",
                        "n": TEST_N_B64,
                        "e": TEST_E_B64
                    }]
                }),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });
    (format!("http://{addr}/jwks"), tx)
}

async fn start_hub(tmp: &TempDir, jwks_url: String) -> (HubServer, SocketAddr) {
    let cfg = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: tmp.path().join("hub.db"),
        bootstrap_admin_token: Some(ADMIN_TOK.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: jwks_url,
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
    let addr = srv.local_addr();
    (srv, addr)
}

#[tokio::test]
async fn oidc_fork_pr_cannot_list_get_proxy_release_or_hijack_other_pr_lease() {
    let tmp = TempDir::new().unwrap();
    let (jwks_url, jwks_tx) = start_jwks_server().await;
    let (host_addr, _host_st, host_tx) =
        start_recording_host("host-oidc", "untrusted-pr", None, None).await;
    let (srv, hub_addr) = start_hub(&tmp, jwks_url).await;
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let (st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "host_id": "host-oidc",
                "endpoint_url": format!("http://{host_addr}"),
                "auth_token_ref": HOST_OP_TOK,
                "labels": { "tier": "untrusted-pr" }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);

    let (pol_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "name": "pr-policy",
                "repo_pattern": "acme/*",
                "events": ["pull_request"],
                "target_tier": "untrusted-pr",
                "egress_profile": "strict-pr",
                "max_concurrent_per_repo": 4,
                "max_concurrent_per_pr": 2
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(pol_st, 201);

    let jwt_pr1 = sign_rs256("k1", "acme/app", 101);
    let jwt_pr2 = sign_rs256("k1", "acme/app", 202);

    // PR #101 creates a lease.
    let (st1, body1) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt_pr1),
        Some(
            &json!({
                "idempotency_key": "shared-run-key",
                "access_mode": "PROXY",
                "allow_cas_sync": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st1, 201);
    let lease1_id = body1["lease"]["lease_id"].as_str().unwrap().to_owned();
    let sb1_id = body1["lease"]["sandbox_id"].as_str().unwrap().to_owned();

    // PR #202 (same org, same repo, same idempotency_key) gets its OWN lease, never hijacks PR #101.
    let (st2, body2) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt_pr2),
        Some(
            &json!({
                "idempotency_key": "shared-run-key",
                "access_mode": "PROXY",
                "allow_cas_sync": false
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st2, 201);
    let lease2_id = body2["lease"]["lease_id"].as_str().unwrap().to_owned();
    assert_ne!(lease1_id, lease2_id);

    // PR #202 listing leases sees only its own lease.
    let (list_st, list_body) =
        send_http(hub_addr, "GET", "/v1/fleet/leases", Some(&jwt_pr2), None).await;
    assert_eq!(list_st, 200);
    let listed = list_body["leases"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["lease_id"].as_str().unwrap(), lease2_id);

    // PR #202 cannot GET, proxy into, or DELETE PR #101's lease.
    let (get_st, _) = send_http(
        hub_addr,
        "GET",
        &format!("/v1/fleet/leases/{lease1_id}"),
        Some(&jwt_pr2),
        None,
    )
    .await;
    assert_eq!(get_st, 403);

    let (proxy_st, _) = send_http(
        hub_addr,
        "POST",
        &format!("/v1/fleet/leases/{lease1_id}/proxy/v1/sandboxes/{sb1_id}/run"),
        Some(&jwt_pr2),
        Some("{}"),
    )
    .await;
    assert_eq!(proxy_st, 403);

    let (del_st, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease1_id}"),
        Some(&jwt_pr2),
        None,
    )
    .await;
    assert_eq!(del_st, 403);

    // Same-org FleetAdmin retains full org-level access to list, get, and release PR #101's lease.
    let (adm_list_st, adm_list) =
        send_http(hub_addr, "GET", "/v1/fleet/leases", Some(ADMIN_TOK), None).await;
    assert_eq!(adm_list_st, 200);
    assert_eq!(adm_list["leases"].as_array().unwrap().len(), 2);

    let (adm_del_st, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/leases/{lease1_id}"),
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(adm_del_st, 200);

    let _ = hub_tx.send(());
    let _ = host_tx.send(());
    let _ = jwks_tx.send(());
}

#[tokio::test]
async fn cross_org_fleet_admin_cannot_drain_delete_revoke_or_read_other_org_artifacts() {
    let tmp = TempDir::new().unwrap();
    let (host_addr, _host_st, host_tx) = start_recording_host(
        "host-org-b",
        "general",
        Some("warm-hash-secret-b"),
        Some("cache-key-secret-b"),
    )
    .await;
    let (srv, hub_addr) = start_hub(&tmp, "http://127.0.0.1:9/jwks".to_owned()).await;
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let admin_a = mint_api_token(
        hub_state.store.as_ref(),
        "org-a",
        "admin-a".to_owned(),
        ApiRole::FleetAdmin,
        vec![],
        None,
    )
    .unwrap();
    let admin_b = mint_api_token(
        hub_state.store.as_ref(),
        "org-b",
        "admin-b".to_owned(),
        ApiRole::FleetAdmin,
        vec![],
        None,
    )
    .unwrap();

    // Org B enrolls a host, creates an OIDC policy, and mints a developer token.
    let (st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(&admin_b.token),
        Some(
            &json!({
                "host_id": "host-org-b",
                "endpoint_url": format!("http://{host_addr}"),
                "auth_token_ref": HOST_OP_TOK
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);

    let (pol_st, pol_body) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(&admin_b.token),
        Some(
            &json!({
                "name": "org-b-pol",
                "repo_pattern": "orgb/*",
                "target_tier": "general",
                "egress_profile": "none"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(pol_st, 201);
    let org_b_policy_id = pol_body["policy_id"].as_str().unwrap().to_owned();

    let (tok_st, tok_body) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/api-tokens",
        Some(&admin_b.token),
        Some(&json!({ "name": "dev-b", "role": "DEVELOPER" }).to_string()),
    )
    .await;
    assert_eq!(tok_st, 201);
    let org_b_token_id = tok_body["token_id"].as_str().unwrap().to_owned();

    // Org A FleetAdmin cannot drain/undrain Org B's host, delete Org B's policy, or revoke Org B's token.
    let (drain_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts/host-org-b/drain",
        Some(&admin_a.token),
        None,
    )
    .await;
    assert_eq!(drain_st, 404);

    let (undrain_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts/host-org-b/undrain",
        Some(&admin_a.token),
        None,
    )
    .await;
    assert_eq!(undrain_st, 404);

    let (del_pol_st, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/oidc-policies/{org_b_policy_id}"),
        Some(&admin_a.token),
        None,
    )
    .await;
    assert_eq!(del_pol_st, 404);

    let (rev_tok_st, _) = send_http(
        hub_addr,
        "DELETE",
        &format!("/v1/fleet/api-tokens/{org_b_token_id}"),
        Some(&admin_a.token),
        None,
    )
    .await;
    assert_eq!(rev_tok_st, 404);

    // Org A fleet status must not aggregate Org B's host artifacts.
    let (status_a_st, status_a) = send_http(
        hub_addr,
        "GET",
        "/v1/fleet/status",
        Some(&admin_a.token),
        None,
    )
    .await;
    assert_eq!(status_a_st, 200);
    assert_eq!(status_a["warm_c0_count"].as_u64().unwrap(), 0);
    assert_eq!(status_a["cache_key_count"].as_u64().unwrap(), 0);

    // Org B fleet status DOES see its own host artifacts.
    let (status_b_st, status_b) = send_http(
        hub_addr,
        "GET",
        "/v1/fleet/status",
        Some(&admin_b.token),
        None,
    )
    .await;
    assert_eq!(status_b_st, 200);
    assert_eq!(status_b["warm_c0_count"].as_u64().unwrap(), 1);
    assert_eq!(status_b["cache_key_count"].as_u64().unwrap(), 1);

    let _ = hub_tx.send(());
    let _ = host_tx.send(());
}

#[tokio::test]
async fn non_bootstrap_fleet_admin_cannot_enroll_file_or_env_auth_token_ref() {
    let tmp = TempDir::new().unwrap();
    let (srv, hub_addr) = start_hub(&tmp, "http://127.0.0.1:9/jwks".to_owned()).await;
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let org_admin = mint_api_token(
        hub_state.store.as_ref(),
        "org-a",
        "org-admin".to_owned(),
        ApiRole::FleetAdmin,
        vec![],
        None,
    )
    .unwrap();

    let (file_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(&org_admin.token),
        Some(
            &json!({
                "host_id": "host-file-exfil",
                "endpoint_url": "http://127.0.0.1:19999",
                "auth_token_ref": "file:/etc/passwd"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(file_st, 400);

    let (env_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(&org_admin.token),
        Some(
            &json!({
                "host_id": "host-env-exfil",
                "endpoint_url": "http://127.0.0.1:19999",
                "auth_token_ref": "env:HOME"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(env_st, 400);

    // Inline secret still works for non-bootstrap FleetAdmin.
    let (inline_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(&org_admin.token),
        Some(
            &json!({
                "host_id": "host-inline-ok",
                "endpoint_url": "http://127.0.0.1:19999",
                "auth_token_ref": "inline-secret-value"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(inline_st, 201);

    // Bootstrap admin retains file: capability.
    let tok_file = tmp.path().join("boot.tok");
    fs::write(&tok_file, HOST_OP_TOK).unwrap();
    let (boot_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "host_id": "host-boot-file",
                "endpoint_url": "http://127.0.0.1:19999",
                "auth_token_ref": format!("file:{}", tok_file.display())
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(boot_st, 201);

    let _ = hub_tx.send(());
}

#[tokio::test]
async fn oidc_egress_profile_is_wired_to_sandbox_request_and_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let (jwks_url, jwks_tx) = start_jwks_server().await;
    let (host_addr, host_st, host_tx) =
        start_recording_host("host-egress", "untrusted-pr", None, None).await;
    let (srv, hub_addr) = start_hub(&tmp, jwks_url).await;
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let (st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "host_id": "host-egress",
                "endpoint_url": format!("http://{host_addr}"),
                "auth_token_ref": HOST_OP_TOK,
                "labels": { "tier": "untrusted-pr" }
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(poll_once(&hub_state).await, 1);

    // Unknown egress_profile is rejected at policy creation.
    let (bad_pol_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "name": "bad-egress",
                "repo_pattern": "acme/bad",
                "events": ["pull_request"],
                "target_tier": "untrusted-pr",
                "egress_profile": "unknown-unrestricted"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(bad_pol_st, 400);

    // Even if a legacy/corrupted unknown egress_profile exists in SQLite, lease creation fails closed.
    hub_state
        .store
        .insert_oidc_policy(OidcPolicyRecord {
            policy_id: "pol-legacy-bad".to_owned(),
            org_id: "default".to_owned(),
            name: "legacy-bad".to_owned(),
            issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
            audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
            repo_pattern: "acme/legacy".to_owned(),
            events: vec!["pull_request".to_owned()],
            ref_pattern: None,
            workflow_ref_pattern: None,
            target_tier: "untrusted-pr".to_owned(),
            egress_profile: "mystery-profile".to_owned(),
            cache_mode: CacheMode::Ro,
            max_concurrent_per_repo: 4,
            max_concurrent_per_pr: 2,
            max_lease_ttl_secs: 600,
            max_vcpu: 2,
            max_mem_mib: 1024,
            enabled: true,
            created_at_ms: now_unix_ms(),
        })
        .unwrap();

    let jwt_legacy = sign_rs256("k1", "acme/legacy", 1);
    let (legacy_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt_legacy),
        Some(&json!({ "idempotency_key": "k-legacy", "allow_cas_sync": false }).to_string()),
    )
    .await;
    assert_eq!(legacy_st, 400);

    // strict-pr policy -> network: { enabled: false }.
    let (p1_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "name": "strict-pol",
                "repo_pattern": "acme/strict",
                "events": ["pull_request"],
                "target_tier": "untrusted-pr",
                "egress_profile": "strict-pr"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(p1_st, 201);

    let jwt_strict = sign_rs256("k1", "acme/strict", 10);
    let (l1_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt_strict),
        Some(&json!({ "idempotency_key": "k-strict", "allow_cas_sync": false }).to_string()),
    )
    .await;
    assert_eq!(l1_st, 201);

    // allow:crates.io,github.com policy -> network: { enabled: true, allowed_hosts: [...] }.
    let (p2_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/oidc-policies",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "name": "allow-pol",
                "repo_pattern": "acme/allow",
                "events": ["pull_request"],
                "target_tier": "untrusted-pr",
                "egress_profile": "allow:crates.io, github.com"
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(p2_st, 201);

    let jwt_allow = sign_rs256("k1", "acme/allow", 20);
    let (l2_st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/leases",
        Some(&jwt_allow),
        Some(&json!({ "idempotency_key": "k-allow", "allow_cas_sync": false }).to_string()),
    )
    .await;
    assert_eq!(l2_st, 201);

    let recorded = host_st.created_bodies.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0]["network"], json!({ "enabled": false }));
    assert_eq!(
        recorded[1]["network"],
        json!({ "enabled": true, "allowed_hosts": ["crates.io", "github.com"] })
    );

    let _ = hub_tx.send(());
    let _ = host_tx.send(());
    let _ = jwks_tx.send(());
}

#[tokio::test]
async fn direct_http_host_rejects_reverse_tunnel_upgrade() {
    let tmp = TempDir::new().unwrap();
    let (srv, hub_addr) = start_hub(&tmp, "http://127.0.0.1:9/jwks".to_owned()).await;
    let (hub_tx, hub_rx) = oneshot::channel();
    tokio::spawn(async move {
        srv.serve_with_shutdown(async {
            let _ = hub_rx.await;
        })
        .await
        .unwrap();
    });

    let (st, _) = send_http(
        hub_addr,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(
            &json!({
                "host_id": "host-direct-only",
                "endpoint_url": "http://127.0.0.1:19998",
                "auth_token_ref": HOST_OP_TOK
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(st, 201);

    // Attempt WebSocket upgrade for a direct HTTP host using valid host credentials -> 403 Forbidden.
    let mut stream = TcpStream::connect(hub_addr).await.unwrap();
    let req = format!(
        "GET /v1/fleet/hosts/host-direct-only/tunnel HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Authorization: Bearer {HOST_OP_TOK}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0_u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    let status_line = resp.lines().next().unwrap_or("");
    assert!(
        status_line.contains("403"),
        "expected 403 Forbidden for direct host tunnel upgrade, got: {status_line}"
    );

    let _ = hub_tx.send(());
}

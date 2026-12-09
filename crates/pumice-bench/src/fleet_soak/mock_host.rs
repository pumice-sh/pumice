//! Lightweight mock `pumiced` host HTTP server for `--fleet-soak` stress validation.

use std::collections::{BTreeMap, HashMap};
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
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

pub(super) const MOCK_HOST_OP_TOKEN: &str = "fleet-soak-host-operator-token-0123456789";

#[derive(Clone)]
struct MockHostState {
    node_id: String,
    warm_c0_hash: String,
    mem_total_mib: u64,
    sandboxes: Arc<Mutex<HashMap<String, String>>>,
    lease_tokens: Arc<Mutex<HashMap<String, String>>>,
    fork_calls: Arc<AtomicUsize>,
    rollback_calls: Arc<AtomicUsize>,
    seq: Arc<AtomicUsize>,
}

pub(super) struct MockHostHandle {
    state: MockHostState,
    addr: SocketAddr,
    shutdown_tx: oneshot::Sender<()>,
}

impl MockHostHandle {
    pub(super) async fn spawn(node_id: &str, warm_c0_hash: &str) -> anyhow::Result<Self> {
        let state = MockHostState {
            node_id: node_id.to_owned(),
            warm_c0_hash: warm_c0_hash.to_owned(),
            mem_total_mib: 32_768,
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            lease_tokens: Arc::new(Mutex::new(HashMap::new())),
            fork_calls: Arc::new(AtomicUsize::new(0)),
            rollback_calls: Arc::new(AtomicUsize::new(0)),
            seq: Arc::new(AtomicUsize::new(0)),
        };

        let app = Router::new()
            .route("/v1/node/status", get(handle_node_status))
            .route("/v1/sandboxes", post(handle_create_sandbox))
            .route("/v1/sandboxes/{id}", delete(handle_delete_sandbox))
            .route("/v1/sandboxes/{id}/run", post(handle_run_command))
            .route("/v1/sandboxes/{id}/rollback", post(handle_rollback))
            .route("/v1/checkpoints/{id}/fork", post(handle_fork_sandbox))
            .route("/v1/lease-tokens", post(handle_mint_lease_token))
            .route("/v1/lease-tokens/{tid}", delete(handle_revoke_lease_token))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            state,
            addr,
            shutdown_tx,
        })
    }

    pub(super) fn node_id(&self) -> &str {
        &self.state.node_id
    }

    pub(super) fn endpoint_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(super) fn active_sandboxes(&self) -> usize {
        self.state.sandboxes.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub(super) fn active_lease_tokens(&self) -> usize {
        self.state.lease_tokens.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub(super) fn total_forks(&self) -> usize {
        self.state.fork_calls.load(Ordering::Relaxed)
    }

    pub(super) fn total_rollbacks(&self) -> usize {
        self.state.rollback_calls.load(Ordering::Relaxed)
    }

    pub(super) fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
    }
}

fn json_resp(status: StatusCode, val: Value) -> impl IntoResponse {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        serde_json::to_vec(&val).unwrap_or_default(),
    )
}

fn is_operator(headers: &HeaderMap) -> bool {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s == format!("Bearer {MOCK_HOST_OP_TOKEN}"))
}

fn has_valid_lease_token(st: &MockHostState, headers: &HeaderMap, sb: &str) -> bool {
    let Some(tok) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return false;
    };
    st.lease_tokens
        .lock()
        .is_ok_and(|g| g.values().any(|v| v == &format!("{tok}:{sb}")))
}

fn next_id(st: &MockHostState, prefix: &str) -> String {
    let n = st.seq.fetch_add(1, Ordering::Relaxed) + 1;
    format!("{prefix}-{}-{n}", st.node_id)
}

async fn handle_node_status(
    State(st): State<MockHostState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }))
            .into_response();
    }
    let active = st.sandboxes.lock().map(|g| g.len()).unwrap_or(0);
    let active_u64 = u64::try_from(active).unwrap_or(u64::MAX);
    let mem_avail = st
        .mem_total_mib
        .saturating_sub(active_u64.saturating_mul(512));
    let labels = BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]);
    json_resp(
        StatusCode::OK,
        json!({
            "node_id": st.node_id,
            "daemon_version": "0.5.0",
            "arch": std::env::consts::ARCH,
            "labels": labels,
            "kvm_available": true,
            "assets_valid": true,
            "rootfs_fs_mode": "ext4",
            "ficlone_supported": true,
            "mem_total_mib": st.mem_total_mib,
            "mem_available_mib": mem_avail,
            "mem_reserve_mib": 1024,
            "active_sandboxes": active_u64,
            "max_sandboxes": 128,
            "spare_pool_warm": 4,
            "warm_checkpoints": [{
                "checkpoint_id": "cp-soak-c0",
                "warm_spec_hash": st.warm_c0_hash,
            }],
            "cache_keys": ["cargo-main"],
        }),
    )
    .into_response()
}

async fn handle_create_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let id = next_id(&st, "sb");
    if let Ok(mut g) = st.sandboxes.lock() {
        g.insert(id.clone(), "cold".to_owned());
    }
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn handle_fork_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(cp): Path<String>,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    st.fork_calls.fetch_add(1, Ordering::Relaxed);
    let id = next_id(&st, "sb");
    if let Ok(mut g) = st.sandboxes.lock() {
        g.insert(id.clone(), cp);
    }
    json_resp(StatusCode::CREATED, json!({ "sandbox": { "id": id } })).into_response()
}

async fn handle_delete_sandbox(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    if let Ok(mut g) = st.sandboxes.lock() {
        g.remove(&id);
    }
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn handle_mint_lease_token(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let tid = next_id(&st, "lstok");
    let raw = format!("pm_ls_soak_{tid}");
    let sb = req["sandbox_id"].as_str().unwrap_or_default().to_owned();
    if let Ok(mut g) = st.lease_tokens.lock() {
        g.insert(tid.clone(), format!("{raw}:{sb}"));
    }
    json_resp(
        StatusCode::CREATED,
        json!({ "token_id": tid, "token": raw }),
    )
    .into_response()
}

async fn handle_revoke_lease_token(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(tid): Path<String>,
) -> impl IntoResponse {
    if !is_operator(&headers) {
        return json_resp(StatusCode::UNAUTHORIZED, json!({})).into_response();
    }
    if let Ok(mut g) = st.lease_tokens.lock() {
        g.remove(&tid);
    }
    json_resp(StatusCode::OK, json!({ "deleted": true })).into_response()
}

async fn handle_run_command(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(sb): Path<String>,
) -> impl IntoResponse {
    if !has_valid_lease_token(&st, &headers, &sb) {
        return json_resp(StatusCode::FORBIDDEN, json!({})).into_response();
    }
    json_resp(StatusCode::OK, json!({ "exit_code": 0, "stdout": "ok\n" })).into_response()
}

async fn handle_rollback(
    State(st): State<MockHostState>,
    headers: HeaderMap,
    Path(sb): Path<String>,
) -> impl IntoResponse {
    if !has_valid_lease_token(&st, &headers, &sb) {
        return json_resp(StatusCode::FORBIDDEN, json!({})).into_response();
    }
    st.rollback_calls.fetch_add(1, Ordering::Relaxed);
    json_resp(StatusCode::OK, json!({ "rollback_us": 320 })).into_response()
}

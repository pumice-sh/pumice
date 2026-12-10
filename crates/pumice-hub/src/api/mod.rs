//! Axum HTTP router, shared `HubState`, bearer/OIDC middleware, and fleet summary endpoint.

mod hosts;
mod leases;
mod policies;
mod warm;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use axum::Extension;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequest, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::auth::HubPrincipal;
use crate::auth::oidc::OidcVerifier;
use crate::auth::tokens::{authenticate_static_token, token_sha256};
use crate::config::HubConfig;
use crate::host_client::HostHttpClient;
use crate::metrics::{HubMetrics, emit_audit_event, render_prometheus_metrics};
use crate::proxy::handle_lease_proxy;
use crate::state::HostState;
use crate::store::{ArtifactKind, FleetStore, StoreError, StoreResult};

/// Shared application state cloned across Axum handlers and background tasks.
#[derive(Clone)]
pub struct HubState {
    pub store: Arc<dyn FleetStore>,
    pub http: HostHttpClient,
    pub oidc: Arc<OidcVerifier>,
    pub config: HubConfig,
    pub bootstrap_digest: Option<[u8; 32]>,
    proxy_tokens: Arc<RwLock<HashMap<String, String>>>,
    artifact_store_hosts: Arc<RwLock<HashSet<String>>>,
    metrics: Arc<HubMetrics>,
}

impl std::fmt::Debug for HubState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubState")
            .field("bind", &self.config.bind)
            .field("bootstrap_configured", &self.bootstrap_digest.is_some())
            .finish_non_exhaustive()
    }
}

impl HubState {
    /// Construct a new [`HubState`].
    #[must_use]
    pub fn new(
        store: Arc<dyn FleetStore>,
        http: HostHttpClient,
        oidc: Arc<OidcVerifier>,
        config: HubConfig,
    ) -> Self {
        let bootstrap_digest = config.bootstrap_admin_token.as_deref().map(token_sha256);
        Self {
            store,
            http,
            oidc,
            config,
            bootstrap_digest,
            proxy_tokens: Arc::new(RwLock::new(HashMap::new())),
            artifact_store_hosts: Arc::new(RwLock::new(HashSet::new())),
            metrics: Arc::new(HubMetrics::default()),
        }
    }

    /// Execute a blocking [`FleetStore`] closure on Tokio's blocking pool.
    ///
    /// # Errors
    /// Propagates [`StoreError`] or join failures.
    pub async fn store_call<F, T>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&dyn FleetStore) -> StoreResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || f(store.as_ref()))
            .await
            .map_err(|e| StoreError::Backend(format!("store worker panicked: {e}")))?
    }

    pub(crate) fn store_proxy_token(&self, lease_id: String, host_token: String) {
        if let Ok(mut guard) = self.proxy_tokens.write() {
            guard.insert(lease_id, host_token);
        }
    }

    pub(crate) fn get_proxy_token(&self, lease_id: &str) -> Option<String> {
        self.proxy_tokens
            .read()
            .ok()
            .and_then(|g| g.get(lease_id).cloned())
    }

    pub(crate) fn evict_proxy_token(&self, lease_id: &str) {
        if let Ok(mut guard) = self.proxy_tokens.write() {
            guard.remove(lease_id);
        }
    }

    /// Record whether `host_id` advertises S3/R2 lazy artifact hydration support.
    pub fn set_host_artifact_store(&self, host_id: &str, enabled: bool) {
        if let Ok(mut guard) = self.artifact_store_hosts.write() {
            if enabled {
                guard.insert(host_id.to_owned());
            } else {
                guard.remove(host_id);
            }
        }
    }

    /// Return `true` when `host_id` recently reported `artifact_store_configured: true`.
    #[must_use]
    pub fn host_has_artifact_store(&self, host_id: &str) -> bool {
        self.artifact_store_hosts
            .read()
            .ok()
            .is_some_and(|g| g.contains(host_id))
    }

    /// Shared Prometheus metrics counters for this hub instance.
    #[must_use]
    pub fn metrics(&self) -> &HubMetrics {
        &self.metrics
    }

    /// Access the shared reverse [`crate::tunnel::TunnelRegistry`].
    #[must_use]
    pub fn tunnels(&self) -> &Arc<crate::tunnel::TunnelRegistry> {
        self.http.tunnels()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

/// Structured HTTP error envelope returned by `pumice-hub`.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_argument", msg)
    }

    #[must_use]
    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", msg)
    }

    #[must_use]
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "permission_denied", msg)
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", msg)
    }

    #[must_use]
    pub fn conflict(code: &'static str, msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, msg)
    }

    #[must_use]
    pub fn bad_gateway(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, "upstream_failed", msg)
    }

    #[must_use]
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", msg)
    }

    #[must_use]
    pub fn from_store(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(m) => Self::not_found(m),
            StoreError::AlreadyExists(m) => Self::conflict("already_exists", m),
            StoreError::InvalidTransition(m) => Self::conflict("invalid_transition", m),
            StoreError::QuotaExceeded(m) => {
                Self::new(StatusCode::TOO_MANY_REQUESTS, "quota_exceeded", m)
            }
            StoreError::InvalidInput(m) => Self::bad_request(m),
            StoreError::Backend(m) => Self::internal(m),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ApiErrorEnvelope {
            error: ApiErrorBody {
                code: self.code.to_owned(),
                message: self.message,
            },
        };
        (self.status, JsonResp(body)).into_response()
    }
}

pub(crate) struct JsonResp<T>(pub T);

impl<T: Serialize> IntoResponse for JsonResp<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => (
                [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                bytes,
            )
                .into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to serialize JSON response: {err}"),
            )
                .into_response(),
        }
    }
}

pub(crate) struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("failed reading JSON body: {e}")))?;
        let val = serde_json::from_slice(&bytes)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
        Ok(Self(val))
    }
}

/// Build the configured Axum [`Router`] for `pumice-hub`.
pub fn build_router(state: HubState) -> Router {
    Router::new()
        .route("/v1/healthz", get(handle_healthz))
        .route("/v1/fleet/status", get(handle_fleet_status))
        .route("/v1/fleet/metrics", get(handle_admin_metrics))
        .route("/v1/fleet/warm", post(warm::handle_warm_fleet))
        .route(
            "/v1/fleet/hosts",
            get(hosts::handle_list_hosts).post(hosts::handle_enroll_host),
        )
        .route(
            "/v1/fleet/hosts/{id}",
            get(hosts::handle_get_host).delete(hosts::handle_delete_host),
        )
        .route(
            "/v1/fleet/hosts/{id}/tunnel",
            get(crate::tunnel::handle_host_tunnel),
        )
        .route("/v1/fleet/hosts/{id}/drain", post(hosts::handle_drain_host))
        .route(
            "/v1/fleet/hosts/{id}/undrain",
            post(hosts::handle_undrain_host),
        )
        .route(
            "/v1/fleet/leases",
            get(leases::handle_list_leases).post(leases::handle_create_lease),
        )
        .route(
            "/v1/fleet/leases/{id}",
            get(leases::handle_get_lease).delete(leases::handle_release_lease),
        )
        .route(
            "/v1/fleet/leases/{id}/proxy/{*tail}",
            any(handle_lease_proxy),
        )
        .route(
            "/v1/fleet/oidc-policies",
            get(policies::handle_list_oidc_policies).post(policies::handle_create_oidc_policy),
        )
        .route(
            "/v1/fleet/oidc-policies/{id}",
            delete(policies::handle_delete_oidc_policy),
        )
        .route(
            "/v1/fleet/api-tokens",
            get(policies::handle_list_api_tokens).post(policies::handle_mint_api_token),
        )
        .route(
            "/v1/fleet/api-tokens/{id}",
            delete(policies::handle_revoke_api_token),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            hub_auth_middleware,
        ))
        .with_state(state)
}

/// Build the dedicated loopback-only router serving unauthenticated Prometheus `/metrics`.
pub fn build_metrics_router(state: HubState) -> Router {
    Router::new()
        .route("/metrics", get(handle_prometheus_scrape))
        .with_state(state)
}

async fn hub_auth_middleware(
    State(state): State<HubState>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/v1/healthz" {
        return next.run(req).await;
    }
    if req.method() == axum::http::Method::GET
        && crate::tunnel::is_host_tunnel_path(req.uri().path())
    {
        return next.run(req).await;
    }

    let mut headers = req.headers().get_all(AUTHORIZATION).iter();
    let Some(hdr_val) = headers.next() else {
        return ApiError::unauthenticated("missing Authorization bearer header").into_response();
    };
    if headers.next().is_some() {
        return ApiError::unauthenticated("multiple Authorization headers").into_response();
    }
    let Ok(hdr_str) = hdr_val.to_str() else {
        return ApiError::unauthenticated("invalid Authorization header").into_response();
    };
    let Some((scheme, provided)) = hdr_str.split_once(' ') else {
        return ApiError::unauthenticated("Authorization must use Bearer scheme").into_response();
    };
    if !scheme.eq_ignore_ascii_case("Bearer") || provided.is_empty() {
        return ApiError::unauthenticated("invalid bearer token").into_response();
    }

    let token_owned = provided.to_owned();
    let bootstrap = state.bootstrap_digest;
    let static_principal = state
        .store_call(move |s| {
            Ok(authenticate_static_token(
                &token_owned,
                bootstrap.as_ref(),
                s,
            ))
        })
        .await
        .ok()
        .flatten();

    let principal = if let Some(p) = static_principal {
        p
    } else if provided.split('.').count() == 3 && !provided.starts_with("pm_hub_") {
        match state
            .oidc
            .verify_and_authorize(provided, state.store.as_ref())
            .await
        {
            Ok(grant) => {
                HubMetrics::inc(&state.metrics().oidc_verified_ok);
                HubPrincipal::OidcWorkflow(grant)
            }
            Err(err) => {
                HubMetrics::inc(&state.metrics().oidc_verified_denied);
                emit_audit_event(
                    "auth.oidc",
                    "anonymous",
                    req.uri().path(),
                    "denied",
                    "oidc_verification_failed",
                );
                return ApiError::unauthenticated(format!("OIDC auth failed: {err}"))
                    .into_response();
            }
        }
    } else {
        emit_audit_event(
            "auth.bearer",
            "anonymous",
            req.uri().path(),
            "denied",
            "invalid_bearer_token",
        );
        return ApiError::unauthenticated("invalid bearer token").into_response();
    };

    req.extensions_mut().insert(principal);
    next.run(req).await
}

async fn handle_healthz() -> impl IntoResponse {
    JsonResp(serde_json::json!({
        "status": "ok",
        "service": "pumice-hub",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn handle_admin_metrics(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<Response, ApiError> {
    if !principal.is_admin() {
        return Err(ApiError::forbidden("FleetAdmin privileges required"));
    }
    serve_metrics(&state).await
}

async fn handle_prometheus_scrape(State(state): State<HubState>) -> Result<Response, ApiError> {
    serve_metrics(&state).await
}

async fn serve_metrics(state: &HubState) -> Result<Response, ApiError> {
    let body = render_prometheus_metrics(state)
        .await
        .map_err(|e| ApiError::internal(format!("rendering metrics: {e}")))?;
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

async fn handle_fleet_status(
    State(state): State<HubState>,
    Extension(principal): Extension<HubPrincipal>,
) -> Result<impl IntoResponse, ApiError> {
    let org = principal.org_id().to_owned();
    let (hosts, artifacts, leases) = state
        .store_call(move |s| {
            Ok((
                s.list_hosts(Some(&org))?,
                s.list_all_host_artifacts()?,
                s.list_leases(Some(&org))?,
            ))
        })
        .await
        .map_err(ApiError::from_store)?;

    let mut ready_hosts = 0_u64;
    let mut mem_total_mib = 0_u64;
    let mut mem_available_mib = 0_u64;
    let mut active_sandboxes = 0_u64;
    for h in &hosts {
        if h.state == HostState::Ready {
            ready_hosts += 1;
        }
        mem_total_mib = mem_total_mib.saturating_add(h.mem_total_mib);
        mem_available_mib = mem_available_mib.saturating_add(h.mem_available_mib);
        active_sandboxes = active_sandboxes.saturating_add(h.active_sandboxes);
    }

    let mut warm_c0_hashes = HashSet::new();
    let mut cache_keys = HashSet::new();
    for h in &hosts {
        if let Some(list) = artifacts.get(&h.host_id) {
            for a in list {
                match a.kind {
                    ArtifactKind::WarmC0 => {
                        warm_c0_hashes.insert(a.artifact_key.clone());
                    }
                    ArtifactKind::CacheKey => {
                        cache_keys.insert(a.artifact_key.clone());
                    }
                }
            }
        }
    }

    let active_leases = leases.iter().filter(|l| l.state.is_active()).count();
    Ok(JsonResp(serde_json::json!({
        "org_id": principal.org_id(),
        "total_hosts": hosts.len(),
        "ready_hosts": ready_hosts,
        "mem_total_mib": mem_total_mib,
        "mem_available_mib": mem_available_mib,
        "active_sandboxes": active_sandboxes,
        "active_leases": active_leases,
        "warm_c0_count": warm_c0_hashes.len(),
        "cache_key_count": cache_keys.len(),
    })))
}

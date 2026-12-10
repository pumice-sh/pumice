//! HTTP/1.1 + OpenAPI 3.1.0 REST/JSON + Streamable HTTP MCP gateway for `pumiced`.
//!
//! Loopback-only by default; remote bind requires explicit `--http-allow-remote` and a >= 32-char
//! operator `--http-auth-token`. Supports dual-role RBAC (Operator `/v1/**` + `/mcp`, Agent `POST /mcp` only).

pub mod auth;
mod convert;
mod handlers_cas_sync;
mod handlers_io;
mod handlers_resources;
mod handlers_sandbox;
pub mod lease_auth;
pub mod mcp;
mod node_status;
pub mod openapi;
mod openapi_schemas;
mod openapi_schemas_resources;
pub mod types;
mod types_endpoints;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::handler::Handler;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use pumice_cas::Digest;
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{
    GetCapabilitiesRequest, ListCheckpointsRequest, ListSandboxesRequest, SandboxState,
};
use tokio::net::TcpListener;
use tonic::Request as TonicRequest;
use tracing::info;

pub use crate::config::{
    validate_http_addr, validate_http_agent_token, validate_http_auth_token, validate_http_bind,
};
use crate::sandbox::SandboxManager;
use crate::service::SandboxServiceImpl;
use auth::{
    AgentTokenScope, AgentTokenStore, AuthPrincipal, constant_time_digest_eq,
    handle_list_agent_tokens, handle_mint_agent_token, handle_revoke_agent_token, token_digest,
};
pub use handlers_cas_sync::MAX_CAS_BLOB_BYTES;
use handlers_cas_sync::{
    handle_commit_flat_tree, handle_export_delta, handle_get_blob, handle_missing_blobs,
    handle_put_blob,
};
pub use handlers_io::MAX_FILE_COPY_UPLOAD_BYTES;
use handlers_io::{handle_copy_from_sandbox, handle_copy_to_sandbox, handle_run_command_stream};
use handlers_resources::{
    handle_clone_disk, handle_create_disk, handle_delete_cache, handle_delete_disk,
    handle_delete_workspace_branch, handle_diff_workspace, handle_fork_workspace_branch,
    handle_get_disk, handle_hydrate_cache, handle_list_caches, handle_list_disks,
    handle_list_workspace_branches, handle_merge_back_workspace, handle_promote_cache,
    handle_publish_cache, handle_rollback_disk, handle_snapshot_disk, handle_snapshot_workspace,
    handle_sync_workspace_from, handle_sync_workspace_to,
};
use handlers_sandbox::{
    handle_close_pty_session, handle_create_checkpoint, handle_create_sandbox, handle_fork_sandbox,
    handle_get_sandbox, handle_list_checkpoints, handle_list_pty_sessions, handle_list_sandboxes,
    handle_reload_secrets, handle_remove_checkpoint, handle_remove_sandbox,
    handle_rollback_sandbox, handle_run_command, handle_update_sandbox_network,
};
use lease_auth::{
    LeaseTokenScope, LeaseTokenStore, handle_list_lease_tokens, handle_mint_lease_token,
    handle_revoke_lease_token,
};
use node_status::{handle_node_status, probe_ficlone_supported, resolve_or_persist_node_id};
use types::{
    CapabilitiesResponseJson, HealthzResponse, HostDiagnosticsJson, HttpGatewayError, JsonResponse,
};

/// Maximum accepted HTTP request body size (4 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
struct GatewayState {
    service: SandboxServiceImpl,
    manager: Arc<SandboxManager>,
    auth_token_digest: Option<([u8; 32], usize)>,
    has_static_agent_token: bool,
    require_auth: bool,
    agent_tokens: Arc<AgentTokenStore>,
    lease_tokens: Arc<LeaseTokenStore>,
    lease_uploaded_blobs: Arc<RwLock<HashMap<String, HashSet<Digest>>>>,
    node_id: String,
    ficlone_supported: bool,
}

impl std::fmt::Debug for GatewayState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayState")
            .field("auth_token_configured", &self.auth_token_digest.is_some())
            .field(
                "static_agent_token_configured",
                &self.has_static_agent_token,
            )
            .field("require_auth", &self.require_auth)
            .finish_non_exhaustive()
    }
}

/// HTTP/OpenAPI + Streamable MCP gateway server.
#[derive(Debug)]
pub struct HttpGatewayServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: GatewayState,
}

impl HttpGatewayServer {
    /// Bind the HTTP gateway listener on `addr` (enforced loopback-only).
    ///
    /// # Errors
    /// Returns an error if `addr` is non-loopback, `auth_token` is empty, or binding fails.
    pub async fn bind(
        addr: SocketAddr,
        manager: Arc<SandboxManager>,
        auth_token: Option<String>,
    ) -> Result<Self> {
        Self::bind_with_options(addr, manager, auth_token, false, None).await
    }

    /// Bind the HTTP gateway listener with explicit remote-bind opt-in and optional static agent token.
    ///
    /// # Errors
    /// Returns an error if bind validation fails, tokens are invalid/identical, or binding fails.
    pub async fn bind_with_options(
        addr: SocketAddr,
        manager: Arc<SandboxManager>,
        auth_token: Option<String>,
        allow_remote: bool,
        agent_token: Option<String>,
    ) -> Result<Self> {
        validate_http_bind(addr, allow_remote, auth_token.as_deref())?;
        validate_http_agent_token(agent_token.as_deref())?;
        if let (Some(op), Some(ag)) = (auth_token.as_deref(), agent_token.as_deref())
            && op == ag
        {
            bail!("--http-agent-token must differ from --http-auth-token");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind HTTP gateway listener on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to query bound HTTP gateway listener address")?;
        let require_auth = allow_remote || auth_token.is_some() || agent_token.is_some();
        let state = Self::build_state(manager, auth_token, agent_token, require_auth)?;
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    fn build_state(
        manager: Arc<SandboxManager>,
        auth_token: Option<String>,
        agent_token: Option<String>,
        require_auth: bool,
    ) -> Result<GatewayState> {
        let agent_tokens = Arc::new(AgentTokenStore::new());
        let has_static_agent_token = agent_token.is_some();
        if let Some(ref raw_agent) = agent_token {
            agent_tokens.seed_static_token(
                raw_agent,
                AgentTokenScope {
                    token_id: "static-agent".to_owned(),
                    sandbox_id: None,
                    workspace_branch: None,
                    expires_at: None,
                },
            )?;
        }
        let node_id = resolve_or_persist_node_id(manager.config())?;
        let ficlone_supported = probe_ficlone_supported(manager.disks().store().root());
        let auth_token_digest = auth_token.as_deref().map(token_digest);
        Ok(GatewayState {
            service: SandboxServiceImpl::new(Arc::clone(&manager)),
            manager,
            auth_token_digest,
            has_static_agent_token,
            require_auth: require_auth || auth_token_digest.is_some() || has_static_agent_token,
            agent_tokens,
            lease_tokens: Arc::new(LeaseTokenStore::new()),
            lease_uploaded_blobs: Arc::new(RwLock::new(HashMap::new())),
            node_id,
            ficlone_supported,
        })
    }

    /// Build a standalone Axum [`Router`] for tunnel-only `pumiced` hosts with no open TCP port.
    ///
    /// Tunnel traffic is always authenticated (fail-closed): `auth_token` must be present and
    /// non-empty, and requests without a valid `Authorization: Bearer ...` header are rejected
    /// with `401 Unauthorized`.
    ///
    /// # Errors
    /// Returns an error if `auth_token` is missing/empty, agent token validation fails, or node
    /// ID resolution fails.
    pub fn tunnel_router(
        manager: Arc<SandboxManager>,
        auth_token: Option<String>,
        agent_token: Option<String>,
    ) -> Result<Router> {
        let auth_token = auth_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("tunnel_router requires a non-empty auth_token"))?;
        validate_http_auth_token(Some(&auth_token))?;
        validate_http_agent_token(agent_token.as_deref())?;
        if let Some(ag) = agent_token.as_deref()
            && auth_token == ag
        {
            bail!("--http-agent-token must differ from --http-auth-token");
        }
        let state = Self::build_state(manager, Some(auth_token), agent_token, true)?;
        Ok(build_router(state))
    }

    /// Return the actual bound socket address (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Access the gateway's [`AgentTokenStore`].
    #[must_use]
    pub fn agent_tokens(&self) -> &Arc<AgentTokenStore> {
        &self.state.agent_tokens
    }

    /// Access the gateway's [`LeaseTokenStore`].
    #[must_use]
    pub fn lease_tokens(&self) -> &Arc<LeaseTokenStore> {
        &self.state.lease_tokens
    }

    /// Clone the live Axum [`Router`] sharing this gateway's [`AgentTokenStore`] and
    /// [`LeaseTokenStore`] (so `--http-addr` and `--hub-tunnel-url` share live lease tokens).
    pub fn axum_router(&self) -> Router {
        build_router(self.state.clone())
    }

    /// Clone the live Axum [`Router`] for reverse-tunnel dispatch, always enforcing fail-closed
    /// bearer authentication even when the loopback HTTP listener has no `--http-auth-token`.
    ///
    /// # Errors
    /// Returns an error if no operator token is configured and `fallback_auth_token` is empty.
    pub fn tunnel_axum_router(&self, fallback_auth_token: &str) -> Result<Router> {
        let mut state = self.state.clone();
        state.require_auth = true;
        if state.auth_token_digest.is_none() {
            if fallback_auth_token.trim().is_empty() {
                bail!("tunnel_axum_router requires a non-empty fallback auth token");
            }
            state.auth_token_digest = Some(token_digest(fallback_auth_token));
        }
        Ok(build_router(state))
    }

    /// Build the configured Axum [`Router`] (useful for in-process `tower::ServiceExt` tests).
    pub fn router(manager: Arc<SandboxManager>, auth_token: Option<String>) -> Router {
        let node_id = resolve_or_persist_node_id(manager.config())
            .unwrap_or_else(|_| uuid::Uuid::new_v4().to_string());
        let ficlone_supported = probe_ficlone_supported(manager.disks().store().root());
        let auth_token_digest = auth_token.as_deref().map(token_digest);
        let state = GatewayState {
            service: SandboxServiceImpl::new(Arc::clone(&manager)),
            manager,
            auth_token_digest,
            has_static_agent_token: false,
            require_auth: auth_token_digest.is_some(),
            agent_tokens: Arc::new(AgentTokenStore::new()),
            lease_tokens: Arc::new(LeaseTokenStore::new()),
            lease_uploaded_blobs: Arc::new(RwLock::new(HashMap::new())),
            node_id,
            ficlone_supported,
        };
        build_router(state)
    }

    /// Serve HTTP requests until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let Self {
            listener,
            local_addr,
            state,
        } = self;
        let auth_enabled = state.auth_token_digest.is_some() || state.has_static_agent_token;
        let bind_scope = if local_addr.ip().is_loopback() {
            "loopback"
        } else {
            "remote"
        };
        info!(
            addr = %local_addr,
            auth_enabled,
            bind_scope,
            "pumiced HTTP/OpenAPI/MCP gateway listening"
        );
        let app = build_router(state);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
            .context("HTTP gateway server failed")
    }
}

fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route("/v1/healthz", get(handle_healthz))
        .route("/openapi.json", get(handle_openapi))
        .route("/v1/capabilities", get(handle_capabilities))
        .route("/v1/node/status", get(handle_node_status))
        .route(
            "/v1/sandboxes",
            get(handle_list_sandboxes).post(handle_create_sandbox),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(handle_get_sandbox).delete(handle_remove_sandbox),
        )
        .route("/v1/sandboxes/{id}/run", post(handle_run_command))
        .route(
            "/v1/sandboxes/{id}/run/stream",
            post(handle_run_command_stream),
        )
        .route(
            "/v1/sandboxes/{id}/files",
            get(handle_copy_from_sandbox)
                .put(handle_copy_to_sandbox.layer(DefaultBodyLimit::disable())),
        )
        .route("/v1/sandboxes/{id}/rollback", post(handle_rollback_sandbox))
        .route(
            "/v1/sandboxes/{id}/checkpoints",
            post(handle_create_checkpoint),
        )
        .route(
            "/v1/sandboxes/{id}/network",
            put(handle_update_sandbox_network),
        )
        .route(
            "/v1/sandboxes/{id}/reload-secrets",
            post(handle_reload_secrets),
        )
        .route(
            "/v1/sandboxes/{id}/pty-sessions",
            get(handle_list_pty_sessions),
        )
        .route(
            "/v1/sandboxes/{id}/pty-sessions/{session_id}",
            delete(handle_close_pty_session),
        )
        .route("/v1/checkpoints", get(handle_list_checkpoints))
        .route("/v1/checkpoints/{id}/fork", post(handle_fork_sandbox))
        .route("/v1/checkpoints/{id}", delete(handle_remove_checkpoint))
        .route("/v1/disks", get(handle_list_disks).post(handle_create_disk))
        .route(
            "/v1/disks/{id}",
            get(handle_get_disk).delete(handle_delete_disk),
        )
        .route("/v1/disks/{id}/snapshot", post(handle_snapshot_disk))
        .route("/v1/disks/{id}/clone", post(handle_clone_disk))
        .route("/v1/disks/{id}/rollback", post(handle_rollback_disk))
        .route(
            "/v1/caches",
            get(handle_list_caches).post(handle_promote_cache),
        )
        .route("/v1/caches/{key}", delete(handle_delete_cache))
        .route("/v1/caches/{key}/hydrate", post(handle_hydrate_cache))
        .route("/v1/caches/{key}/publish", post(handle_publish_cache))
        .route(
            "/v1/workspaces/branches",
            get(handle_list_workspace_branches),
        )
        .route("/v1/workspaces/snapshot", post(handle_snapshot_workspace))
        .route("/v1/workspaces/fork", post(handle_fork_workspace_branch))
        .route(
            "/v1/workspaces/branches/{*branch}",
            delete(handle_delete_workspace_branch),
        )
        .route("/v1/workspaces/diff", post(handle_diff_workspace))
        .route("/v1/workspaces/sync-to", post(handle_sync_workspace_to))
        .route("/v1/workspaces/sync-from", post(handle_sync_workspace_from))
        .route(
            "/v1/workspaces/merge-back",
            post(handle_merge_back_workspace),
        )
        .route(
            "/v1/agent-tokens",
            get(handle_list_agent_tokens).post(handle_mint_agent_token),
        )
        .route("/v1/agent-tokens/{id}", delete(handle_revoke_agent_token))
        .route(
            "/v1/lease-tokens",
            get(handle_list_lease_tokens).post(handle_mint_lease_token),
        )
        .route("/v1/lease-tokens/{id}", delete(handle_revoke_lease_token))
        .route("/v1/cas/missing-blobs", post(handle_missing_blobs))
        .route(
            "/v1/cas/blobs/{digest}",
            put(handle_put_blob.layer(DefaultBodyLimit::disable())).get(handle_get_blob),
        )
        .route("/v1/cas/commits", post(handle_commit_flat_tree))
        .route("/v1/cas/export-delta", post(handle_export_delta))
        .route("/mcp", post(mcp::handle_mcp))
        .fallback(handle_not_found)
        .method_not_allowed_fallback(handle_method_not_allowed)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            bearer_auth_middleware,
        ))
        .with_state(state)
}

#[cfg(test)]
fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let (digest, len) = token_digest(expected);
    constant_time_digest_eq(&digest, len, provided)
}

async fn bearer_auth_middleware(
    State(state): State<GatewayState>,
    mut req: Request,
    next: Next,
) -> Response {
    if req.uri().path() == "/v1/healthz" {
        return next.run(req).await;
    }

    let mut auth_headers = req.headers().get_all(AUTHORIZATION).iter();
    let principal = match auth_headers.next() {
        Some(header_val) => {
            if auth_headers.next().is_some() {
                return HttpGatewayError::unauthenticated("multiple Authorization headers")
                    .into_response();
            }
            let Ok(header_str) = header_val.to_str() else {
                return HttpGatewayError::unauthenticated("invalid Authorization header")
                    .into_response();
            };
            let Some((scheme, provided)) = header_str.split_once(' ') else {
                return HttpGatewayError::unauthenticated(
                    "Authorization header must use Bearer scheme",
                )
                .into_response();
            };
            if !scheme.eq_ignore_ascii_case("Bearer") || provided.is_empty() {
                return HttpGatewayError::unauthenticated("invalid bearer token").into_response();
            }

            if let Some((expected_digest, expected_len)) = state.auth_token_digest
                && constant_time_digest_eq(&expected_digest, expected_len, provided)
            {
                AuthPrincipal::Operator
            } else if let Some(scope) = state.agent_tokens.verify(provided) {
                AuthPrincipal::Agent(scope)
            } else if let Some(scope) = state.lease_tokens.verify(provided) {
                AuthPrincipal::Lease(scope)
            } else {
                return HttpGatewayError::unauthenticated("invalid bearer token").into_response();
            }
        }
        None => {
            if state.require_auth
                || state.auth_token_digest.is_some()
                || state.has_static_agent_token
            {
                return HttpGatewayError::unauthenticated("missing bearer token").into_response();
            }
            AuthPrincipal::Operator
        }
    };

    match &principal {
        AuthPrincipal::Operator => {}
        AuthPrincipal::Agent(_) => {
            if !(req.uri().path() == "/mcp" && req.method() == Method::POST) {
                return HttpGatewayError::forbidden("agent tokens may only access POST /mcp")
                    .into_response();
            }
        }
        AuthPrincipal::Lease(scope) => {
            if let Err(msg) = lease_route_allowed(req.method(), req.uri().path(), scope) {
                return HttpGatewayError::forbidden(msg).into_response();
            }
        }
    }

    req.extensions_mut().insert(principal);
    next.run(req).await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseRoute<'a> {
    GetSandbox { id: &'a str },
    SandboxExec { id: &'a str },
    SandboxRollback { id: &'a str },
    CasSync,
    Mcp,
}

impl<'a> LeaseRoute<'a> {
    fn parse(method: &Method, path: &'a str) -> Option<Self> {
        let rest = path.strip_prefix('/').unwrap_or(path);
        if rest == "mcp" && *method == Method::POST {
            return Some(Self::Mcp);
        }
        let v1 = rest.strip_prefix("v1/")?;
        if let Some(sb) = v1.strip_prefix("sandboxes/") {
            return Self::parse_sandbox_route(method, sb);
        }
        if let Some(cas) = v1.strip_prefix("cas/") {
            return Self::parse_cas_route(method, cas);
        }
        None
    }

    fn parse_sandbox_route(method: &Method, rest: &'a str) -> Option<Self> {
        let (id, tail) = match rest.split_once('/') {
            Some((id, tail)) => (id, Some(tail)),
            None => (rest, None),
        };
        match (method, tail) {
            (&Method::GET, None) => Some(Self::GetSandbox { id }),
            (&Method::POST, Some("run" | "run/stream"))
            | (&Method::GET | &Method::PUT, Some("files")) => Some(Self::SandboxExec { id }),
            (&Method::POST, Some("rollback")) => Some(Self::SandboxRollback { id }),
            _ => None,
        }
    }

    fn parse_cas_route(method: &Method, rest: &'a str) -> Option<Self> {
        match (method, rest) {
            (&Method::POST, "missing-blobs" | "commits" | "export-delta") => Some(Self::CasSync),
            (&Method::GET | &Method::PUT, _) => {
                let blob = rest.strip_prefix("blobs/")?;
                (!blob.contains('/')).then_some(Self::CasSync)
            }
            _ => None,
        }
    }
}

fn lease_route_allowed(
    method: &Method,
    path: &str,
    scope: &LeaseTokenScope,
) -> std::result::Result<(), &'static str> {
    let route = LeaseRoute::parse(method, path)
        .ok_or("lease token is not permitted to access this endpoint")?;

    match route {
        LeaseRoute::GetSandbox { id } => {
            if id == scope.sandbox_id {
                Ok(())
            } else {
                Err("lease token is bound to a different sandbox_id")
            }
        }
        LeaseRoute::SandboxExec { id } => {
            if id != scope.sandbox_id {
                Err("lease token is bound to a different sandbox_id")
            } else if !scope.allow_exec {
                Err("lease token lacks allow_exec capability")
            } else {
                Ok(())
            }
        }
        LeaseRoute::SandboxRollback { id } => {
            if id != scope.sandbox_id {
                Err("lease token is bound to a different sandbox_id")
            } else if !scope.allow_rollback {
                Err("lease token lacks allow_rollback capability")
            } else {
                Ok(())
            }
        }
        LeaseRoute::CasSync => {
            if scope.allow_cas_sync && scope.workspace_branch.is_some() {
                Ok(())
            } else {
                Err("lease token lacks allow_cas_sync capability")
            }
        }
        LeaseRoute::Mcp => {
            if scope.allow_mcp {
                Ok(())
            } else {
                Err("lease token lacks allow_mcp capability")
            }
        }
    }
}

async fn handle_not_found() -> HttpGatewayError {
    HttpGatewayError::not_found("route not found")
}

async fn handle_method_not_allowed() -> HttpGatewayError {
    HttpGatewayError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "invalid_argument",
        "method not allowed",
    )
}

async fn handle_healthz() -> JsonResponse<HealthzResponse> {
    JsonResponse(HealthzResponse { status: "ok" })
}

async fn handle_openapi() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )],
        openapi::openapi_json_str(),
    )
}

async fn handle_capabilities(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<CapabilitiesResponseJson>, HttpGatewayError> {
    let caps = state
        .service
        .get_capabilities(TonicRequest::new(GetCapabilitiesRequest {}))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner();
    let host = state.manager.host_status();
    let cfg = state.manager.config();

    let active_states = [
        SandboxState::Starting as i32,
        SandboxState::Ready as i32,
        SandboxState::Running as i32,
        SandboxState::Checkpointing as i32,
        SandboxState::RollingBack as i32,
    ];
    let active_sandboxes = state
        .service
        .list_sandboxes(TonicRequest::new(ListSandboxesRequest {
            states: active_states.to_vec(),
            label_selector: HashMap::new(),
            parent_checkpoint_id: String::new(),
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .sandboxes
        .len();
    let stored_checkpoints = state
        .service
        .list_checkpoints(TonicRequest::new(ListCheckpointsRequest::default()))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .checkpoints
        .len();
    let spare_pool_warm = state.manager.spare_pool().warm_count().await;

    Ok(JsonResponse(CapabilitiesResponseJson {
        kvm_available: caps.kvm_available,
        kvm_device_path: cfg.kvm_path.display().to_string(),
        vmm_bin: host.vmm_bin.map(|p| p.display().to_string()),
        assets_dir: cfg.assets_dir.display().to_string(),
        assets_valid: caps.assets_ready,
        daemon_version: caps.daemon_version,
        api_version: caps.api_version,
        capability_flags: caps.capabilities.unwrap_or_default().into(),
        active_sandboxes: u64::try_from(active_sandboxes).unwrap_or(u64::MAX),
        stored_checkpoints: u64::try_from(stored_checkpoints).unwrap_or(u64::MAX),
        spare_pool_warm: u64::try_from(spare_pool_warm).unwrap_or(u64::MAX),
        rootfs_fs_mode: cfg.rootfs_fs.as_str().to_string(),
        host: HostDiagnosticsJson {
            host_arch: caps.host_arch,
            wire_protocol_version: caps.wire_protocol_version,
            asset_version: caps.asset_version,
            assets_ready: caps.assets_ready,
            kvm_error: host.kvm_error,
            assets_error: host.assets_error,
            default_vcpu_count: caps.default_vcpu_count,
            default_mem_size_mib: caps.default_mem_size_mib,
            default_command_timeout_ms: caps.default_command_timeout_ms,
            cgroup: host.cgroup,
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use types::encode_base64;

    #[test]
    fn constant_time_token_eq_matches_only_exact_tokens() {
        assert!(constant_time_token_eq(
            "secret-token-123",
            "secret-token-123"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-123",
            "secret-token-124"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-123",
            "secret-token-12"
        ));
        assert!(!constant_time_token_eq("secret-token-123", ""));
    }

    #[test]
    fn base64_encodes_standard_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(&[0xff, 0x00, 0xfe]), "/wD+");
    }

    #[test]
    fn tonic_status_maps_to_expected_http_codes_and_envelopes() {
        let cases = [
            (
                tonic::Status::invalid_argument("bad"),
                StatusCode::BAD_REQUEST,
                "invalid_argument",
            ),
            (
                tonic::Status::unauthenticated("no"),
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
            ),
            (
                tonic::Status::not_found("missing"),
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                tonic::Status::already_exists("dup"),
                StatusCode::CONFLICT,
                "already_exists",
            ),
            (
                tonic::Status::failed_precondition("busy"),
                StatusCode::PRECONDITION_FAILED,
                "failed_precondition",
            ),
            (
                tonic::Status::resource_exhausted("limit"),
                StatusCode::TOO_MANY_REQUESTS,
                "resource_exhausted",
            ),
            (
                tonic::Status::deadline_exceeded("slow"),
                StatusCode::GATEWAY_TIMEOUT,
                "deadline_exceeded",
            ),
            (
                tonic::Status::internal("boom"),
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
            ),
        ];
        for (status, expected_http, expected_code) in cases {
            let err = HttpGatewayError::from(status);
            assert_eq!(err.status, expected_http);
            assert_eq!(err.code, expected_code);
        }
    }

    #[test]
    fn lease_route_allowed_enforces_sandbox_and_capabilities() {
        let mut scope = LeaseTokenScope {
            token_id: "lstok-1".to_owned(),
            lease_id: "lease-1".to_owned(),
            sandbox_id: "sb-1".to_owned(),
            workspace_branch: Some("pr/1".to_owned()),
            allow_exec: true,
            allow_rollback: true,
            allow_cas_sync: true,
            allow_mcp: true,
            expires_at: std::time::SystemTime::now(),
        };

        assert_eq!(
            lease_route_allowed(&Method::GET, "/v1/sandboxes/sb-1", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::GET, "/v1/sandboxes/sb-2", &scope),
            Err("lease token is bound to a different sandbox_id")
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/sandboxes/sb-1/run", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/sandboxes/sb-1/run/stream", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::GET, "/v1/sandboxes/sb-1/files", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::PUT, "/v1/sandboxes/sb-1/files", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/sandboxes/sb-1/rollback", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/cas/missing-blobs", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::GET, "/v1/cas/blobs/abc", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::PUT, "/v1/cas/blobs/abc", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/cas/commits", &scope),
            Ok(())
        );
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/cas/export-delta", &scope),
            Ok(())
        );
        assert_eq!(lease_route_allowed(&Method::POST, "/mcp", &scope), Ok(()));

        // Disallowed endpoints / extra path segments
        assert_eq!(
            lease_route_allowed(&Method::GET, "/v1/cas/blobs/a/b", &scope),
            Err("lease token is not permitted to access this endpoint")
        );
        assert_eq!(
            lease_route_allowed(&Method::DELETE, "/v1/sandboxes/sb-1", &scope),
            Err("lease token is not permitted to access this endpoint")
        );
        assert_eq!(
            lease_route_allowed(&Method::GET, "/mcp", &scope),
            Err("lease token is not permitted to access this endpoint")
        );

        // Capability gates
        scope.allow_exec = false;
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/sandboxes/sb-1/run", &scope),
            Err("lease token lacks allow_exec capability")
        );
        scope.allow_rollback = false;
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/sandboxes/sb-1/rollback", &scope),
            Err("lease token lacks allow_rollback capability")
        );
        scope.allow_mcp = false;
        assert_eq!(
            lease_route_allowed(&Method::POST, "/mcp", &scope),
            Err("lease token lacks allow_mcp capability")
        );
        scope.workspace_branch = None;
        assert_eq!(
            lease_route_allowed(&Method::POST, "/v1/cas/commits", &scope),
            Err("lease token lacks allow_cas_sync capability")
        );
    }
}

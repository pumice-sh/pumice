//! Hub-side WebSocket reverse tunnel registry and Axum upgrade handler (`GET /v1/fleet/hosts/{id}/tunnel`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{Path, Request, State};
use axum::http::header::{
    AUTHORIZATION, CONNECTION, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hyper_util::rt::TokioIo;
use pumice_tunnel::{
    MAX_TUNNEL_BODY_BYTES, TUNNEL_PROTOCOL_VERSION, TunnelMessage, TunnelRequestMeta, WsOpcode,
    compute_ws_accept, decode_message, encode_message, read_ws_frame, write_ws_frame,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::api::{ApiError, HubState};
use crate::auth::tokens::{constant_time_hash_eq, token_sha256};
use crate::host_client::{RawHttpResponse, resolve_host_auth_token};
use crate::metrics::{HubMetrics, emit_audit_event};
use crate::poller::poll_host_once;
use crate::store::HostRecord;

/// Virtual endpoint URL scheme indicating a host connects inbound via reverse WebSocket tunnel.
pub const TUNNEL_ENDPOINT_SCHEME: &str = "tunnel://";
const TUNNEL_QUEUE_DEPTH: usize = 256;
const TUNNEL_PING_INTERVAL: Duration = Duration::from_secs(20);
const MAX_TUNNEL_WS_PAYLOAD: usize = MAX_TUNNEL_BODY_BYTES + 512 * 1024;

/// Return `true` when `endpoint_url` uses the `tunnel://` reverse-tunnel scheme.
#[must_use]
pub fn is_tunnel_endpoint(endpoint_url: &str) -> bool {
    endpoint_url.trim().starts_with(TUNNEL_ENDPOINT_SCHEME)
}

/// Return `true` when `path` matches the host tunnel WebSocket endpoint `/v1/fleet/hosts/{id}/tunnel`.
#[must_use]
pub(crate) fn is_host_tunnel_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/v1/fleet/hosts/") else {
        return false;
    };
    let Some(host_id) = rest.strip_suffix("/tunnel") else {
        return false;
    };
    !host_id.is_empty() && !host_id.contains('/')
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<RawHttpResponse>>>>>;

#[derive(Debug)]
struct ActiveTunnel {
    session_id: u64,
    outbound_tx: mpsc::Sender<Bytes>,
    pending: PendingMap,
}

struct PendingCleanup {
    pending: PendingMap,
    request_id: u64,
}

impl Drop for PendingCleanup {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.remove(&self.request_id);
        }
    }
}

/// Registry tracking active host-initiated WebSocket reverse tunnels keyed by `host_id`.
#[derive(Debug, Default)]
pub struct TunnelRegistry {
    sessions: RwLock<HashMap<String, Arc<ActiveTunnel>>>,
    next_session_id: AtomicU64,
    next_request_id: AtomicU64,
}

impl TunnelRegistry {
    /// Create an empty [`TunnelRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` if `host_id` currently has an active reverse tunnel session.
    #[must_use]
    pub fn is_connected(&self, host_id: &str) -> bool {
        self.sessions
            .read()
            .ok()
            .is_some_and(|map| map.contains_key(host_id))
    }

    fn register(
        &self,
        host_id: String,
        outbound_tx: mpsc::Sender<Bytes>,
        pending: PendingMap,
    ) -> u64 {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed) + 1;
        let session = Arc::new(ActiveTunnel {
            session_id,
            outbound_tx,
            pending,
        });
        if let Ok(mut map) = self.sessions.write() {
            map.insert(host_id, session);
        }
        session_id
    }

    fn unregister(&self, host_id: &str, session_id: u64) {
        let removed = if let Ok(mut map) = self.sessions.write() {
            if map
                .get(host_id)
                .is_some_and(|entry| entry.session_id == session_id)
            {
                map.remove(host_id)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(session) = removed
            && let Ok(mut pending) = session.pending.lock()
        {
            for (_, tx) in pending.drain() {
                let _ = tx.send(Err(anyhow!("host tunnel disconnected")));
            }
        }
    }

    /// Forward an HTTP request over the active reverse tunnel for `host_id`.
    ///
    /// # Errors
    /// Returns an error if the host has no active tunnel, serialization/queueing fails,
    /// the request times out, or the response exceeds `max_response_bytes`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors single-hop send_http_request parameters cleanly"
    )]
    pub async fn send_request(
        &self,
        host_id: &str,
        method: Method,
        path_and_query: &str,
        bearer_token: Option<&str>,
        content_type: Option<&str>,
        body: Option<Bytes>,
        request_timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<RawHttpResponse> {
        let session = self
            .sessions
            .read()
            .ok()
            .and_then(|map| map.get(host_id).cloned())
            .ok_or_else(|| anyhow!("host `{host_id}` tunnel is not connected"))?;

        let mut headers = Vec::new();
        if let Some(tok) = bearer_token {
            headers.push(("authorization".to_owned(), format!("Bearer {tok}")));
        }
        if let Some(ct) = content_type {
            headers.push(("content-type".to_owned(), ct.to_owned()));
        }
        headers.push(("accept".to_owned(), "application/json".to_owned()));

        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1;
        let payload = encode_message(&TunnelMessage::Request {
            request_id,
            meta: TunnelRequestMeta {
                method: method.as_str().to_owned(),
                path_and_query: path_and_query.to_owned(),
                headers,
            },
            body: body.unwrap_or_default(),
        })?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = session
                .pending
                .lock()
                .map_err(|_| anyhow!("tunnel pending map poisoned"))?;
            pending.insert(request_id, resp_tx);
        }
        let _cleanup = PendingCleanup {
            pending: Arc::clone(&session.pending),
            request_id,
        };

        session
            .outbound_tx
            .send(payload)
            .await
            .map_err(|_| anyhow!("host `{host_id}` tunnel closed before dispatch"))?;

        let raw = tokio::time::timeout(request_timeout, resp_rx)
            .await
            .with_context(|| {
                format!("tunnel request {method} {path_and_query} to `{host_id}` timed out")
            })?
            .map_err(|_| anyhow!("host `{host_id}` tunnel dropped before response"))??;

        if raw.body.len() > max_response_bytes {
            bail!(
                "tunneled response body {} exceeds limit {max_response_bytes}",
                raw.body.len()
            );
        }
        Ok(raw)
    }
}

fn header_contains_token(
    headers: &HeaderMap,
    name: axum::http::header::HeaderName,
    expected: &str,
) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case(expected))
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all(AUTHORIZATION).iter();
    let val = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let s = val.to_str().ok()?;
    let (scheme, tok) = s.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || tok.is_empty() {
        return None;
    }
    Some(tok)
}

/// Upgrade an authenticated `pumiced` host connection into a bidirectional reverse tunnel.
pub(crate) async fn handle_host_tunnel(
    State(state): State<HubState>,
    Path(host_id): Path<String>,
    req: Request,
) -> Response {
    let Some(provided_token) = extract_bearer(req.headers()).map(ToOwned::to_owned) else {
        HubMetrics::inc(&state.metrics().tunnels_rejected);
        return ApiError::unauthenticated("missing host Authorization bearer token")
            .into_response();
    };

    let host_res = state
        .store_call({
            let hid = host_id.clone();
            move |s| s.get_host(&hid)
        })
        .await;
    let Ok(host) = host_res else {
        HubMetrics::inc(&state.metrics().tunnels_rejected);
        emit_audit_event("tunnel.connect", "host", &host_id, "denied", "unknown_host");
        return ApiError::unauthenticated("invalid host tunnel credentials").into_response();
    };
    let Ok(expected_token) = resolve_host_auth_token(&host.auth_token_ref) else {
        HubMetrics::inc(&state.metrics().tunnels_rejected);
        return ApiError::unauthenticated("invalid host tunnel credentials").into_response();
    };
    if !constant_time_hash_eq(
        &token_sha256(&provided_token),
        &token_sha256(&expected_token),
    ) {
        HubMetrics::inc(&state.metrics().tunnels_rejected);
        emit_audit_event(
            "tunnel.connect",
            "host",
            &host.host_id,
            "denied",
            "bad_token",
        );
        return ApiError::unauthenticated("invalid host tunnel credentials").into_response();
    }

    if !header_contains_token(req.headers(), CONNECTION, "upgrade")
        || !header_contains_token(req.headers(), UPGRADE, "websocket")
    {
        return ApiError::bad_request("expected WebSocket Connection/Upgrade headers")
            .into_response();
    }
    let version_ok = req
        .headers()
        .get(SEC_WEBSOCKET_VERSION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "13");
    if !version_ok {
        return ApiError::bad_request("expected Sec-WebSocket-Version: 13").into_response();
    }
    let Some(ws_key) = req
        .headers()
        .get(SEC_WEBSOCKET_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return ApiError::bad_request("missing Sec-WebSocket-Key header").into_response();
    };

    let accept_val = compute_ws_accept(&ws_key);
    let Ok(accept_hdr) = HeaderValue::from_str(&accept_val) else {
        return ApiError::internal("failed encoding Sec-WebSocket-Accept").into_response();
    };

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                run_hub_tunnel_session(state, host, upgraded).await;
            }
            Err(err) => {
                warn!(host_id = %host.host_id, error = %err, "host WebSocket upgrade failed");
            }
        }
    });

    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    resp.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    resp.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    resp.headers_mut().insert(SEC_WEBSOCKET_ACCEPT, accept_hdr);
    resp.headers_mut().insert(
        axum::http::header::HeaderName::from_static("x-pumice-tunnel-version"),
        HeaderValue::from_static(if TUNNEL_PROTOCOL_VERSION == 1 {
            "1"
        } else {
            "0"
        }),
    );
    resp
}

fn dispatch_inbound_frame(pending: &PendingMap, payload: Bytes) -> Result<()> {
    let msg = decode_message(payload)?;
    match msg {
        TunnelMessage::Response {
            request_id,
            meta,
            body,
        } => {
            let status = StatusCode::from_u16(meta.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let content_type = meta
                .headers
                .into_iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v);
            let tx = pending.lock().ok().and_then(|mut m| m.remove(&request_id));
            if let Some(tx) = tx {
                let _ = tx.send(Ok(RawHttpResponse {
                    status,
                    content_type,
                    body,
                }));
            }
        }
        TunnelMessage::Error {
            request_id,
            message,
        } => {
            let tx = pending.lock().ok().and_then(|mut m| m.remove(&request_id));
            if let Some(tx) = tx {
                let _ = tx.send(Err(anyhow!("host tunnel error: {message}")));
            }
        }
        TunnelMessage::Request { .. } => {
            bail!("unexpected inbound Request frame received by hub tunnel");
        }
    }
    Ok(())
}

async fn run_hub_tunnel_session(
    state: HubState,
    host: HostRecord,
    upgraded: hyper::upgrade::Upgraded,
) {
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Bytes>(TUNNEL_QUEUE_DEPTH);
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let session_id =
        state
            .tunnels()
            .register(host.host_id.clone(), outbound_tx, Arc::clone(&pending));
    HubMetrics::inc(&state.metrics().tunnels_connected);
    emit_audit_event("tunnel.connect", "host", &host.host_id, "ok", "");
    info!(host_id = %host.host_id, session_id, "host reverse tunnel connected");

    let poll_state = state.clone();
    let poll_host = host.clone();
    tokio::spawn(async move {
        if let Err(err) = poll_host_once(&poll_state, &poll_host).await {
            debug!(host_id = %poll_host.host_id, error = %err, "initial tunnel status probe failed");
        }
    });

    let io = TokioIo::new(upgraded);
    let (mut reader, mut writer) = tokio::io::split(io);
    let mut ping_tick = tokio::time::interval(TUNNEL_PING_INTERVAL);
    ping_tick.reset();

    loop {
        tokio::select! {
            frame_res = read_ws_frame(&mut reader, true, MAX_TUNNEL_WS_PAYLOAD) => {
                match frame_res {
                    Ok(Some(frame)) => match frame.opcode {
                        WsOpcode::Binary => {
                            if let Err(err) = dispatch_inbound_frame(&pending, frame.payload) {
                                warn!(host_id = %host.host_id, session_id, error = %err, "invalid tunnel frame from host");
                                break;
                            }
                        }
                        WsOpcode::Ping => {
                            if let Err(err) = write_ws_frame(&mut writer, WsOpcode::Pong, &frame.payload, false).await {
                                debug!(host_id = %host.host_id, error = %err, "failed writing pong");
                                break;
                            }
                        }
                        WsOpcode::Pong => {}
                        WsOpcode::Close => {
                            let _ = write_ws_frame(&mut writer, WsOpcode::Close, &[], false).await;
                            break;
                        }
                    },
                    Ok(None) => break,
                    Err(err) => {
                        debug!(host_id = %host.host_id, session_id, error = %err, "host tunnel read closed");
                        break;
                    }
                }
            }
            maybe_out = outbound_rx.recv() => {
                match maybe_out {
                    Some(bytes) => {
                        if let Err(err) = write_ws_frame(&mut writer, WsOpcode::Binary, &bytes, false).await {
                            warn!(host_id = %host.host_id, session_id, error = %err, "host tunnel write failed");
                            break;
                        }
                    }
                    None => break,
                }
            }
            _ = ping_tick.tick() => {
                if let Err(err) = write_ws_frame(&mut writer, WsOpcode::Ping, b"hb", false).await {
                    debug!(host_id = %host.host_id, session_id, error = %err, "host tunnel keepalive ping failed");
                    break;
                }
            }
        }
    }

    state.tunnels().unregister(&host.host_id, session_id);
    HubMetrics::inc(&state.metrics().tunnels_disconnected);
    emit_audit_event("tunnel.disconnect", "host", &host.host_id, "ok", "");
    info!(host_id = %host.host_id, session_id, "host reverse tunnel disconnected");
}

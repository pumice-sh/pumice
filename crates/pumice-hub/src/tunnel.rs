//! Hub-side WebSocket reverse tunnel registry and Axum upgrade handler (`GET /v1/fleet/hosts/{id}/tunnel`).

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::body::Body;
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
    MAX_TUNNEL_BODY_BYTES, TUNNEL_PROTOCOL_VERSION, TunnelMessage, TunnelRequestMeta,
    TunnelResponseMeta, WsOpcode, compute_ws_accept, decode_message, encode_message, read_ws_frame,
    write_ws_frame,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::api::{ApiError, HubState};
use crate::auth::tokens::{constant_time_hash_eq, token_sha256};
use crate::host_client::{RawHttpResponse, resolve_host_auth_token};
use crate::metrics::{HubMetrics, emit_audit_event};
use crate::poller::poll_host_once;
use crate::proxy_body::{
    StreamChunkRx, StreamProxyBody, StreamingHttpResponse, is_safe_proxy_response_header,
};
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

type PendingMap = Arc<Mutex<HashMap<u64, PendingDispatch>>>;

#[derive(Debug)]
struct BufferedStreamState {
    status: StatusCode,
    content_type: Option<String>,
    buf: Vec<u8>,
}

#[derive(Debug)]
enum PendingDispatch {
    Buffered {
        tx: oneshot::Sender<Result<RawHttpResponse>>,
        max_response_bytes: usize,
        started: Option<BufferedStreamState>,
    },
    StreamAwaitingHead {
        tx: oneshot::Sender<Result<StreamingHttpResponse>>,
        max_response_bytes: usize,
        outbound_tx: mpsc::Sender<Bytes>,
    },
    Streaming {
        chunk_tx: mpsc::UnboundedSender<std::result::Result<Bytes, io::Error>>,
        bytes_received: usize,
        max_response_bytes: usize,
    },
}

impl PendingDispatch {
    fn fail(self, msg: &str) {
        match self {
            Self::Buffered { tx, .. } => {
                let _ = tx.send(Err(anyhow!("{msg}")));
            }
            Self::StreamAwaitingHead { tx, .. } => {
                let _ = tx.send(Err(anyhow!("{msg}")));
            }
            Self::Streaming { chunk_tx, .. } => {
                let _ = chunk_tx.send(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg)));
            }
        }
    }
}

#[derive(Debug)]
struct ActiveTunnel {
    session_id: u64,
    outbound_tx: mpsc::Sender<Bytes>,
    pending: PendingMap,
}

struct PendingCleanup {
    pending: PendingMap,
    request_id: u64,
    disarmed: bool,
}

impl PendingCleanup {
    fn disarm(mut self) {
        self.disarmed = true;
    }
}

impl Drop for PendingCleanup {
    fn drop(&mut self) {
        if !self.disarmed
            && let Ok(mut guard) = self.pending.lock()
        {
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
        let replaced = if let Ok(mut map) = self.sessions.write() {
            map.insert(host_id, session)
        } else {
            None
        };
        if let Some(old_session) = replaced
            && let Ok(mut old_pending) = old_session.pending.lock()
        {
            for (_, entry) in old_pending.drain() {
                entry.fail("tunnel replaced by newer host session");
            }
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
            for (_, entry) in pending.drain() {
                entry.fail("host tunnel disconnected");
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

        let (request_id, payload) = build_request_payload(
            self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1,
            &method,
            path_and_query,
            bearer_token,
            content_type,
            body,
        )?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = session
                .pending
                .lock()
                .map_err(|_| anyhow!("tunnel pending map poisoned"))?;
            pending.insert(
                request_id,
                PendingDispatch::Buffered {
                    tx: resp_tx,
                    max_response_bytes,
                    started: None,
                },
            );
        }
        let _cleanup = PendingCleanup {
            pending: Arc::clone(&session.pending),
            request_id,
            disarmed: false,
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

    /// Forward an HTTP request over the active reverse tunnel, returning headers and a live stream.
    ///
    /// # Errors
    /// Returns an error if the host has no active tunnel, serialization/queueing fails,
    /// or waiting for initial response headers times out.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors send_request parameters with streaming response body"
    )]
    pub async fn send_request_stream(
        &self,
        host_id: &str,
        method: Method,
        path_and_query: &str,
        bearer_token: Option<&str>,
        content_type: Option<&str>,
        body: Option<Bytes>,
        header_timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<StreamingHttpResponse> {
        let session = self
            .sessions
            .read()
            .ok()
            .and_then(|map| map.get(host_id).cloned())
            .ok_or_else(|| anyhow!("host `{host_id}` tunnel is not connected"))?;

        let (request_id, payload) = build_request_payload(
            self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1,
            &method,
            path_and_query,
            bearer_token,
            content_type,
            body,
        )?;

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = session
                .pending
                .lock()
                .map_err(|_| anyhow!("tunnel pending map poisoned"))?;
            pending.insert(
                request_id,
                PendingDispatch::StreamAwaitingHead {
                    tx: resp_tx,
                    max_response_bytes,
                    outbound_tx: session.outbound_tx.clone(),
                },
            );
        }
        let cleanup = PendingCleanup {
            pending: Arc::clone(&session.pending),
            request_id,
            disarmed: false,
        };

        session
            .outbound_tx
            .send(payload)
            .await
            .map_err(|_| anyhow!("host `{host_id}` tunnel closed before dispatch"))?;

        let resp = tokio::time::timeout(header_timeout, resp_rx)
            .await
            .with_context(|| {
                format!("tunnel request {method} {path_and_query} to `{host_id}` timed out")
            })?
            .map_err(|_| anyhow!("host `{host_id}` tunnel dropped before response headers"))??;

        cleanup.disarm();
        Ok(resp)
    }
}

fn build_request_payload(
    request_id: u64,
    method: &Method,
    path_and_query: &str,
    bearer_token: Option<&str>,
    content_type: Option<&str>,
    body: Option<Bytes>,
) -> Result<(u64, Bytes)> {
    let mut headers = Vec::new();
    if let Some(tok) = bearer_token {
        headers.push(("authorization".to_owned(), format!("Bearer {tok}")));
    }
    if let Some(ct) = content_type {
        headers.push(("content-type".to_owned(), ct.to_owned()));
    }
    headers.push(("accept".to_owned(), "*/*".to_owned()));

    let payload = encode_message(&TunnelMessage::Request {
        request_id,
        meta: TunnelRequestMeta {
            method: method.as_str().to_owned(),
            path_and_query: path_and_query.to_owned(),
            headers,
        },
        body: body.unwrap_or_default(),
    })?;
    Ok((request_id, payload))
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
    if !is_tunnel_endpoint(&host.endpoint_url) {
        HubMetrics::inc(&state.metrics().tunnels_rejected);
        emit_audit_event(
            "tunnel.connect",
            "host",
            &host.host_id,
            "denied",
            "not_tunnel_host",
        );
        return ApiError::forbidden(
            "host is not configured for reverse tunnel (`tunnel://` endpoint required)",
        )
        .into_response();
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

fn extract_content_type(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
}

fn filter_safe_headers(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(k, _)| is_safe_proxy_response_header(k))
        .collect()
}

fn build_streaming_body(
    request_id: u64,
    pending: &PendingMap,
    outbound_tx: &mpsc::Sender<Bytes>,
) -> (
    mpsc::UnboundedSender<std::result::Result<Bytes, io::Error>>,
    Body,
) {
    let (chunk_tx, chunk_rx) = mpsc::unbounded_channel();
    let pending_cancel = Arc::clone(pending);
    let outbound_cancel = outbound_tx.clone();
    let on_cancel: Box<dyn FnOnce() + Send> = Box::new(move || {
        if let Ok(mut guard) = pending_cancel.lock() {
            guard.remove(&request_id);
        }
        if let Ok(encoded) = encode_message(&TunnelMessage::Cancel { request_id }) {
            let _ = outbound_cancel.try_send(encoded);
        }
    });
    let body =
        StreamProxyBody::new(StreamChunkRx::Unbounded(chunk_rx), None, on_cancel).into_axum_body();
    (chunk_tx, body)
}

fn handle_unary_response(entry: PendingDispatch, meta: TunnelResponseMeta, body: Bytes) {
    let status = StatusCode::from_u16(meta.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let headers = filter_safe_headers(meta.headers);
    let content_type = extract_content_type(&headers);
    match entry {
        PendingDispatch::Buffered { tx, .. } => {
            let _ = tx.send(Ok(RawHttpResponse {
                status,
                content_type,
                body,
            }));
        }
        PendingDispatch::StreamAwaitingHead {
            tx,
            max_response_bytes,
            ..
        } => {
            if body.len() > max_response_bytes {
                let _ = tx.send(Err(anyhow!(
                    "tunneled response body {} exceeds limit {max_response_bytes}",
                    body.len()
                )));
            } else {
                let _ = tx.send(Ok(StreamingHttpResponse {
                    status,
                    headers,
                    body: Body::from(body),
                }));
            }
        }
        PendingDispatch::Streaming { chunk_tx, .. } => {
            let _ = chunk_tx.send(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected unary Response frame mid-stream",
            )));
        }
    }
}

fn dispatch_inbound_frame(
    pending: &PendingMap,
    outbound_tx: &mpsc::Sender<Bytes>,
    payload: Bytes,
) -> Result<()> {
    let msg = decode_message(payload)?;
    match msg {
        TunnelMessage::Response {
            request_id,
            meta,
            body,
        } => {
            if let Some(entry) = pending.lock().ok().and_then(|mut m| m.remove(&request_id)) {
                handle_unary_response(entry, meta, body);
            }
        }
        TunnelMessage::ResponseStart { request_id, meta } => {
            let status = StatusCode::from_u16(meta.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let headers = filter_safe_headers(meta.headers);
            let Ok(mut map) = pending.lock() else {
                return Ok(());
            };
            let Some(entry) = map.remove(&request_id) else {
                return Ok(());
            };
            match entry {
                PendingDispatch::Buffered {
                    tx,
                    max_response_bytes,
                    ..
                } => {
                    let content_type = extract_content_type(&headers);
                    map.insert(
                        request_id,
                        PendingDispatch::Buffered {
                            tx,
                            max_response_bytes,
                            started: Some(BufferedStreamState {
                                status,
                                content_type,
                                buf: Vec::new(),
                            }),
                        },
                    );
                }
                PendingDispatch::StreamAwaitingHead {
                    tx,
                    max_response_bytes,
                    outbound_tx: stream_outbound,
                } => {
                    let (chunk_tx, body) =
                        build_streaming_body(request_id, pending, &stream_outbound);
                    map.insert(
                        request_id,
                        PendingDispatch::Streaming {
                            chunk_tx,
                            bytes_received: 0,
                            max_response_bytes,
                        },
                    );
                    let _ = tx.send(Ok(StreamingHttpResponse {
                        status,
                        headers,
                        body,
                    }));
                }
                PendingDispatch::Streaming { chunk_tx, .. } => {
                    let _ = chunk_tx.send(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate ResponseStart frame",
                    )));
                }
            }
        }
        TunnelMessage::ResponseChunk { request_id, data } => {
            let Ok(mut map) = pending.lock() else {
                return Ok(());
            };
            let Some(entry) = map.get_mut(&request_id) else {
                return Ok(());
            };
            match entry {
                PendingDispatch::Buffered {
                    max_response_bytes,
                    started: Some(state),
                    ..
                } => {
                    let next = state.buf.len().saturating_add(data.len());
                    if next > *max_response_bytes {
                        let limit = *max_response_bytes;
                        if let Some(removed) = map.remove(&request_id) {
                            removed.fail(&format!(
                                "tunneled streaming body exceeded {limit} byte limit"
                            ));
                        }
                        if let Ok(enc) = encode_message(&TunnelMessage::Cancel { request_id }) {
                            let _ = outbound_tx.try_send(enc);
                        }
                    } else {
                        state.buf.extend_from_slice(&data);
                    }
                }
                PendingDispatch::Buffered { started: None, .. }
                | PendingDispatch::StreamAwaitingHead { .. } => {
                    if let Some(removed) = map.remove(&request_id) {
                        removed.fail("received ResponseChunk before ResponseStart");
                    }
                }
                PendingDispatch::Streaming {
                    chunk_tx,
                    bytes_received,
                    max_response_bytes,
                } => {
                    let next = bytes_received.saturating_add(data.len());
                    if next > *max_response_bytes {
                        let limit = *max_response_bytes;
                        if let Some(removed) = map.remove(&request_id) {
                            removed.fail(&format!(
                                "tunneled streaming body exceeded {limit} byte limit"
                            ));
                        }
                        if let Ok(enc) = encode_message(&TunnelMessage::Cancel { request_id }) {
                            let _ = outbound_tx.try_send(enc);
                        }
                    } else {
                        *bytes_received = next;
                        if chunk_tx.send(Ok(data)).is_err() {
                            map.remove(&request_id);
                            if let Ok(enc) = encode_message(&TunnelMessage::Cancel { request_id }) {
                                let _ = outbound_tx.try_send(enc);
                            }
                        }
                    }
                }
            }
        }
        TunnelMessage::ResponseEnd { request_id } => {
            let Some(entry) = pending.lock().ok().and_then(|mut m| m.remove(&request_id)) else {
                return Ok(());
            };
            match entry {
                PendingDispatch::Buffered {
                    tx,
                    started: Some(state),
                    ..
                } => {
                    let _ = tx.send(Ok(RawHttpResponse {
                        status: state.status,
                        content_type: state.content_type,
                        body: Bytes::from(state.buf),
                    }));
                }
                PendingDispatch::Buffered {
                    started: None, tx, ..
                } => {
                    let _ = tx.send(Err(anyhow!("received ResponseEnd without ResponseStart")));
                }
                PendingDispatch::StreamAwaitingHead { tx, .. } => {
                    let _ = tx.send(Err(anyhow!("received ResponseEnd without ResponseStart")));
                }
                PendingDispatch::Streaming { chunk_tx, .. } => {
                    drop(chunk_tx);
                }
            }
        }
        TunnelMessage::Error {
            request_id,
            message,
        } => {
            if let Some(entry) = pending.lock().ok().and_then(|mut m| m.remove(&request_id)) {
                entry.fail(&format!("host tunnel error: {message}"));
            }
        }
        TunnelMessage::Request { .. } | TunnelMessage::Cancel { .. } => {
            bail!("unexpected inbound control frame received by hub tunnel");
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
    let session_id = state.tunnels().register(
        host.host_id.clone(),
        outbound_tx.clone(),
        Arc::clone(&pending),
    );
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
                            if let Err(err) =
                                dispatch_inbound_frame(&pending, &outbound_tx, frame.payload)
                            {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn register_replacement_fails_pending_dispatches_instead_of_silent_eof() {
        let registry = TunnelRegistry::new();
        let (tx1, _rx1) = mpsc::channel(8);
        let pending1: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let (buf_tx, buf_rx) = oneshot::channel();
        let (stream_tx, mut stream_rx) = mpsc::unbounded_channel();
        {
            let mut guard = pending1.lock().unwrap();
            guard.insert(
                1,
                PendingDispatch::Buffered {
                    tx: buf_tx,
                    max_response_bytes: 1024,
                    started: None,
                },
            );
            guard.insert(
                2,
                PendingDispatch::Streaming {
                    chunk_tx: stream_tx,
                    bytes_received: 0,
                    max_response_bytes: 1024,
                },
            );
        }

        let _s1 = registry.register("host-1".to_owned(), tx1, Arc::clone(&pending1));

        let (tx2, _rx2) = mpsc::channel(8);
        let pending2: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let _s2 = registry.register("host-1".to_owned(), tx2, pending2);

        let buf_err = buf_rx.await.unwrap().unwrap_err();
        assert!(
            buf_err.to_string().contains("tunnel replaced"),
            "unexpected buffered error: {buf_err}"
        );

        let stream_item = stream_rx
            .recv()
            .await
            .expect("replaced tunnel must deliver explicit stream error, not clean EOF");
        let stream_err = stream_item.unwrap_err();
        assert_eq!(stream_err.kind(), io::ErrorKind::BrokenPipe);
        assert!(
            stream_err.to_string().contains("tunnel replaced"),
            "unexpected stream error: {stream_err}"
        );
    }
}

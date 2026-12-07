//! Outbound WebSocket NAT reverse tunnel agent for `pumiced` connecting to `pumice-hub`.

use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use axum::Router;
use axum::body::{Body, HttpBody as _};
use bytes::Bytes;
use http::header::{
    CONNECTION, CONTENT_TYPE, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY, SEC_WEBSOCKET_VERSION,
    UPGRADE,
};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use pumice_tunnel::{
    MAX_TUNNEL_BODY_BYTES, MAX_TUNNEL_STREAM_CHUNK_BYTES, TunnelMessage, TunnelResponseMeta,
    WsOpcode, compute_ws_accept, decode_message, encode_message, generate_ws_key, read_ws_frame,
    write_ws_frame,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tower::ServiceExt;
use tracing::{debug, info, warn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(20);
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;
const OUTBOUND_QUEUE_DEPTH: usize = 256;
const MAX_TUNNEL_WS_PAYLOAD: usize = MAX_TUNNEL_BODY_BYTES + 512 * 1024;

trait TunnelStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> TunnelStream for T {}

/// Explicit lifecycle state of the `pumiced` -> `pumice-hub` reverse tunnel agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelConnState {
    Disconnected,
    Connecting,
    Connected { attempt: u32 },
    Reconnecting { attempt: u32, backoff_ms: u64 },
    Stopped,
}

/// Configuration for [`HubTunnelAgent`].
#[derive(Clone)]
pub struct HubTunnelConfig {
    pub hub_url: String,
    pub host_id: String,
    pub auth_token: String,
    pub ca_cert_pem: Option<String>,
    pub ping_interval: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_concurrent_requests: usize,
}

impl HubTunnelConfig {
    /// Construct a configuration with standard keepalive and backoff defaults.
    #[must_use]
    pub fn new(
        hub_url: String,
        host_id: String,
        auth_token: String,
        ca_cert_pem: Option<String>,
    ) -> Self {
        Self {
            hub_url,
            host_id,
            auth_token,
            ca_cert_pem,
            ping_interval: DEFAULT_PING_INTERVAL,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        }
    }
}

impl fmt::Debug for HubTunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubTunnelConfig")
            .field("hub_url", &self.hub_url)
            .field("host_id", &self.host_id)
            .field("auth_token", &"[REDACTED]")
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("ping_interval", &self.ping_interval)
            .finish()
    }
}

/// Outbound WebSocket NAT reverse tunnel runner for `pumiced`.
#[derive(Debug)]
pub struct HubTunnelAgent;

impl HubTunnelAgent {
    /// Connect to `pumice-hub` with exponential backoff and serve tunneled HTTP requests
    /// against `router` until `shutdown` becomes `true`.
    pub async fn run_until_shutdown(
        config: HubTunnelConfig,
        router: Router,
        mut shutdown: watch::Receiver<bool>,
        state_tx: Option<watch::Sender<TunnelConnState>>,
    ) {
        let mut backoff = config.initial_backoff;
        let mut attempt = 0_u32;

        loop {
            if *shutdown.borrow() {
                break;
            }
            attempt = attempt.saturating_add(1);
            emit_state(&state_tx, TunnelConnState::Connecting);

            match connect_and_serve(&config, &router, &mut shutdown, &state_tx, attempt).await {
                Ok(()) => {
                    backoff = config.initial_backoff;
                }
                Err(err) => {
                    warn!(
                        hub_url = %config.hub_url,
                        host_id = %config.host_id,
                        attempt,
                        error = %err,
                        "pumiced hub reverse tunnel disconnected"
                    );
                }
            }

            if *shutdown.borrow() {
                break;
            }

            let wait_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX);
            emit_state(
                &state_tx,
                TunnelConnState::Reconnecting {
                    attempt,
                    backoff_ms: wait_ms,
                },
            );
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
            backoff = backoff.saturating_mul(2).min(config.max_backoff);
        }

        emit_state(&state_tx, TunnelConnState::Stopped);
    }
}

fn emit_state(tx: &Option<watch::Sender<TunnelConnState>>, state: TunnelConnState) {
    if let Some(tx) = tx {
        let _ = tx.send(state);
    }
}

fn build_tls_connector(ca_cert_pem: Option<&str>) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_cert_pem {
        let mut found = false;
        for cert_res in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = cert_res.context("invalid PEM certificate in hub CA cert")?;
            roots
                .add(cert)
                .context("failed adding hub CA certificate")?;
            found = true;
        }
        if !found {
            bail!("hub CA cert PEM contained no valid certificates");
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("select TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(tls_cfg)))
}

async fn connect_stream(
    url_str: &str,
    ca_cert_pem: Option<&str>,
) -> Result<(Pin<Box<dyn TunnelStream>>, Uri)> {
    let uri: Uri = url_str.parse().context("invalid --hub-tunnel-url URI")?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("missing URL scheme in `{url_str}`"))?;
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("missing host in `{url_str}`"))?
        .to_owned();
    let use_tls = match scheme {
        "https" | "wss" => true,
        "http" | "ws" => false,
        other => bail!("unsupported hub tunnel scheme `{other}`"),
    };
    let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host.as_str(), port)))
        .await
        .with_context(|| format!("timed out connecting to hub {host}:{port}"))?
        .with_context(|| format!("failed connecting to hub {host}:{port}"))?;

    if use_tls {
        let connector = build_tls_connector(ca_cert_pem)?;
        let server_name =
            ServerName::try_from(host).context("invalid TLS SNI server name for hub")?;
        let tls = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .context("hub TLS handshake timed out")?
            .context("hub TLS handshake failed")?;
        Ok((Box::pin(tls), uri))
    } else {
        Ok((Box::pin(tcp), uri))
    }
}

async fn connect_and_serve(
    config: &HubTunnelConfig,
    router: &Router,
    shutdown: &mut watch::Receiver<bool>,
    state_tx: &Option<watch::Sender<TunnelConnState>>,
    attempt: u32,
) -> Result<()> {
    let base_trimmed = config.hub_url.trim().trim_end_matches('/');
    let (stream, uri) = connect_stream(base_trimmed, config.ca_cert_pem.as_deref()).await?;

    let base_path = uri.path().trim_end_matches('/');
    let req_path = format!("{base_path}/v1/fleet/hosts/{}/tunnel", config.host_id);
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("missing hub authority"))?
        .as_str()
        .to_owned();
    let ws_key = generate_ws_key()?;
    let expected_accept = compute_ws_accept(&ws_key);

    let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
        .await
        .context("HTTP/1.1 handshake with hub failed")?;
    let conn_task = tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            debug!(error = %err, "hub HTTP/1.1 upgrade connection task ended");
        }
    });

    let mut req = Request::builder()
        .method(Method::GET)
        .uri(&req_path)
        .body(Empty::<Bytes>::new())
        .context("build tunnel upgrade request")?;
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(&authority)?);
    req.headers_mut().insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", config.auth_token))?,
    );
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    req.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_KEY, HeaderValue::from_str(&ws_key)?);

    let resp = timeout(CONNECT_TIMEOUT, sender.send_request(req))
        .await
        .context("hub tunnel upgrade request timed out")?
        .context("hub tunnel upgrade request failed")?;
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        bail!(
            "hub rejected reverse tunnel upgrade with HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    let accept_ok = resp
        .headers()
        .get(SEC_WEBSOCKET_ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == expected_accept);
    if !accept_ok {
        bail!("hub returned mismatched Sec-WebSocket-Accept header");
    }

    let upgraded = hyper::upgrade::on(resp)
        .await
        .context("hub WebSocket upgrade completion failed")?;

    emit_state(state_tx, TunnelConnState::Connected { attempt });
    info!(hub_url = %config.hub_url, host_id = %config.host_id, "established hub reverse tunnel");

    let io = TokioIo::new(upgraded);
    let (mut reader, mut writer) = tokio::io::split(io);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Bytes>(OUTBOUND_QUEUE_DEPTH);
    let cancel_map: CancelMap = Arc::new(Mutex::new(HashMap::new()));
    let semaphore = Arc::new(Semaphore::new(config.max_concurrent_requests.max(1)));
    let mut ping_tick = tokio::time::interval(config.ping_interval);
    ping_tick.reset();

    let loop_res: Result<()> = loop {
        tokio::select! {
            frame_res = read_ws_frame(&mut reader, false, MAX_TUNNEL_WS_PAYLOAD) => {
                match frame_res {
                    Ok(Some(frame)) => match frame.opcode {
                        WsOpcode::Binary => {
                            let msg = decode_message(frame.payload)?;
                            match msg {
                                TunnelMessage::Request { request_id, meta, body } => {
                                    let permit = Arc::clone(&semaphore)
                                        .acquire_owned()
                                        .await
                                        .map_err(|_| anyhow!("tunnel semaphore closed"))?;
                                    let (cancel_tx, cancel_rx) = oneshot::channel();
                                    if let Ok(mut guard) = cancel_map.lock() {
                                        guard.insert(request_id, cancel_tx);
                                    }
                                    let guard_cleanup = CancelGuard {
                                        map: Arc::clone(&cancel_map),
                                        request_id,
                                    };
                                    let router_cloned = router.clone();
                                    let out_tx = outbound_tx.clone();
                                    tokio::spawn(async move {
                                        let _permit = permit;
                                        let _cleanup = guard_cleanup;
                                        dispatch_local_request(
                                            router_cloned,
                                            request_id,
                                            meta,
                                            body,
                                            out_tx,
                                            cancel_rx,
                                        )
                                        .await;
                                    });
                                }
                                TunnelMessage::Cancel { request_id } => {
                                    if let Some(cancel_tx) = cancel_map
                                        .lock()
                                        .ok()
                                        .and_then(|mut guard| guard.remove(&request_id))
                                    {
                                        let _ = cancel_tx.send(());
                                    }
                                }
                                _ => {}
                            }
                        }
                        WsOpcode::Ping => {
                            write_ws_frame(&mut writer, WsOpcode::Pong, &frame.payload, true).await?;
                        }
                        WsOpcode::Pong => {}
                        WsOpcode::Close => {
                            let _ = write_ws_frame(&mut writer, WsOpcode::Close, &[], true).await;
                            break Ok(());
                        }
                    },
                    Ok(None) => break Ok(()),
                    Err(err) => break Err(err),
                }
            }
            maybe_out = outbound_rx.recv() => {
                match maybe_out {
                    Some(encoded) => {
                        write_ws_frame(&mut writer, WsOpcode::Binary, &encoded, true).await?;
                    }
                    None => break Ok(()),
                }
            }
            _ = ping_tick.tick() => {
                write_ws_frame(&mut writer, WsOpcode::Ping, b"hb", true).await?;
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = write_ws_frame(&mut writer, WsOpcode::Close, &[], true).await;
                    break Ok(());
                }
            }
        }
    };

    drop(outbound_tx);
    conn_task.abort();
    loop_res
}

type CancelMap = Arc<Mutex<HashMap<u64, oneshot::Sender<()>>>>;

struct CancelGuard {
    map: CancelMap,
    request_id: u64,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.request_id);
        }
    }
}

fn extract_safe_response_headers(headers: &http::HeaderMap) -> Vec<(String, String)> {
    const SAFE_HEADERS: [&str; 5] = [
        "content-type",
        "cache-control",
        "x-pumice-copy-format",
        "x-pumice-file-mode",
        "x-pumice-total-bytes",
    ];
    let mut out = Vec::new();
    for name in SAFE_HEADERS {
        if let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) {
            out.push((name.to_owned(), val.to_owned()));
        }
    }
    out
}

fn should_stream_response(headers: &http::HeaderMap, body: &Body) -> bool {
    if let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
        let lower = ct.to_ascii_lowercase();
        if lower.starts_with("application/x-ndjson") || lower.starts_with("text/event-stream") {
            return true;
        }
    }
    body.size_hint().exact().is_none()
}

async fn send_tunnel_msg(
    out_tx: &mpsc::Sender<Bytes>,
    request_id: u64,
    msg: &TunnelMessage,
) -> bool {
    match encode_message(msg) {
        Ok(encoded) => out_tx.send(encoded).await.is_ok(),
        Err(err) => {
            if let Ok(fallback) = encode_message(&TunnelMessage::Error {
                request_id,
                message: format!("failed encoding response: {err}"),
            }) {
                let _ = out_tx.send(fallback).await;
            }
            false
        }
    }
}

async fn dispatch_local_request(
    router: Router,
    request_id: u64,
    meta: pumice_tunnel::TunnelRequestMeta,
    body: Bytes,
    out_tx: mpsc::Sender<Bytes>,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    let method = match Method::from_bytes(meta.method.as_bytes()) {
        Ok(m) => m,
        Err(err) => {
            let _ = send_tunnel_msg(
                &out_tx,
                request_id,
                &TunnelMessage::Error {
                    request_id,
                    message: format!("invalid HTTP method `{}`: {err}", meta.method),
                },
            )
            .await;
            return;
        }
    };
    let mut builder = Request::builder().method(method).uri(&meta.path_and_query);
    if let Some(hdrs) = builder.headers_mut() {
        for (name, value) in meta.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(&value),
            ) {
                hdrs.append(hn, hv);
            }
        }
    }
    let req = match builder.body(Body::from(body)) {
        Ok(r) => r,
        Err(err) => {
            let _ = send_tunnel_msg(
                &out_tx,
                request_id,
                &TunnelMessage::Error {
                    request_id,
                    message: format!("failed constructing local request: {err}"),
                },
            )
            .await;
            return;
        }
    };

    let resp = tokio::select! {
        biased;
        _ = &mut cancel_rx => return,
        res = router.oneshot(req) => match res {
            Ok(r) => r,
            Err(err) => {
                let _ = send_tunnel_msg(
                    &out_tx,
                    request_id,
                    &TunnelMessage::Error {
                        request_id,
                        message: format!("local gateway dispatch failed: {err}"),
                    },
                )
                .await;
                return;
            }
        }
    };

    let status = resp.status().as_u16();
    let headers = extract_safe_response_headers(resp.headers());
    let stream_mode = should_stream_response(resp.headers(), resp.body());
    let mut limited = http_body_util::Limited::new(resp.into_body(), MAX_TUNNEL_BODY_BYTES);

    if !stream_mode {
        let collected = tokio::select! {
            biased;
            _ = &mut cancel_rx => return,
            res = limited.collect() => res,
        };
        let reply = match collected {
            Ok(c) => TunnelMessage::Response {
                request_id,
                meta: TunnelResponseMeta { status, headers },
                body: c.to_bytes(),
            },
            Err(err) => TunnelMessage::Error {
                request_id,
                message: format!("failed reading local response body: {err}"),
            },
        };
        let _ = send_tunnel_msg(&out_tx, request_id, &reply).await;
        return;
    }

    if !send_tunnel_msg(
        &out_tx,
        request_id,
        &TunnelMessage::ResponseStart {
            request_id,
            meta: TunnelResponseMeta { status, headers },
        },
    )
    .await
    {
        return;
    }

    loop {
        let frame_opt = tokio::select! {
            biased;
            _ = &mut cancel_rx => return,
            res = limited.frame() => res,
        };
        match frame_opt {
            None => {
                let _ = send_tunnel_msg(
                    &out_tx,
                    request_id,
                    &TunnelMessage::ResponseEnd { request_id },
                )
                .await;
                return;
            }
            Some(Err(err)) => {
                let _ = send_tunnel_msg(
                    &out_tx,
                    request_id,
                    &TunnelMessage::Error {
                        request_id,
                        message: format!("failed reading streaming local response: {err}"),
                    },
                )
                .await;
                return;
            }
            Some(Ok(frame)) => {
                let Ok(mut chunk) = frame.into_data() else {
                    continue;
                };
                while !chunk.is_empty() {
                    let take = chunk.len().min(MAX_TUNNEL_STREAM_CHUNK_BYTES);
                    let piece = chunk.split_to(take);
                    if !send_tunnel_msg(
                        &out_tx,
                        request_id,
                        &TunnelMessage::ResponseChunk {
                            request_id,
                            data: piece,
                        },
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
    }
}

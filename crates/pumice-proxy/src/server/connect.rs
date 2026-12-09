use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, OwnedSemaphorePermit, watch};
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tracing::debug;

use crate::audit::AuditDecision;
use crate::error::ValidationError;
use crate::policy::{ConnectMode, PolicyDecision};
use crate::resolver::resolve_and_validate;
use crate::sandbox::SandboxProfile;
use crate::tls::EphemeralMitmCa;

use super::ProxyState;
use super::http_forward::{
    enforce_http_capability, execute_upstream_http_exchange, read_limited_request_body,
};
use super::http_parse::{
    parse_connect_target, parse_mitm_inner_target, strip_hop_by_hop_headers, text_response,
    validation_error_response,
};
use super::transport::{ActivityTrackIo, connect_pinned, copy_bidirectional_with_idle_timeout};

pub(super) async fn handle_connect(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    profile: Arc<SandboxProfile>,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    if profile.policy().connect_mode() == ConnectMode::Denied {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            req.method(),
            req.uri().host().unwrap_or(""),
            req.uri().port_u16().unwrap_or(0),
            AuditDecision::DeniedPolicy {
                reason: "CONNECT tunneling disabled by policy".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "CONNECT tunneling denied by policy");
    }

    let (host, port) = match parse_connect_target(&req) {
        Ok(target) => target,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                req.method(),
                req.uri().host().unwrap_or(""),
                req.uri().port_u16().unwrap_or(0),
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    match profile.policy().evaluate_host(&host, port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            return validation_error_response(
                &state,
                req.method(),
                &host,
                port,
                ValidationError::PolicyDenied {
                    host: host.clone(),
                    port,
                    reason,
                },
            );
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            return validation_error_response(
                &state,
                req.method(),
                &host,
                port,
                ValidationError::SsrfBlocked {
                    host: host.clone(),
                    ip,
                    reason,
                },
            );
        }
    }

    let mitm_requested = profile.tls().mitm.matches_target(&host, port);
    if mitm_requested && state.mitm_ca.is_none() {
        state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &Method::CONNECT,
            &host,
            port,
            AuditDecision::DeniedPolicy {
                reason: "MITM enabled for host but proxy MITM CA is not configured".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "MITM policy requires proxy CA");
    }

    let validated_addrs =
        match resolve_and_validate(state.resolver.as_ref(), profile.policy(), &host, port).await {
            Ok(addrs) => addrs,
            Err(err) => return validation_error_response(&state, req.method(), &host, port, err),
        };

    let (upstream, connected_addr) =
        match connect_pinned(&validated_addrs, state.limits.connect_timeout).await {
            Ok(pair) => pair,
            Err(reason) => {
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(
                    req.method(),
                    &host,
                    port,
                    AuditDecision::UpstreamError { reason },
                );
                return text_response(StatusCode::BAD_GATEWAY, "failed to connect to upstream");
            }
        };

    if mitm_requested && let Some(mitm_ca) = state.mitm_ca.clone() {
        return handle_connect_mitm(
            req,
            state,
            mitm_ca,
            host,
            port,
            upstream,
            connected_addr,
            permit,
            shutdown_rx,
        )
        .await;
    }

    let idle_timeout = state.limits.tunnel_idle_timeout;
    let connect_timeout = state.limits.connect_timeout;
    let tunnel_permit = Arc::clone(&permit);
    tokio::spawn(async move {
        let _permit = tunnel_permit;
        match timeout(connect_timeout, hyper::upgrade::on(req)).await {
            Ok(Ok(upgraded)) => {
                let client_io = TokioIo::new(upgraded);
                copy_bidirectional_with_idle_timeout(
                    client_io,
                    upstream,
                    idle_timeout,
                    shutdown_rx,
                )
                .await;
            }
            Ok(Err(err)) => {
                debug!(error = %err, "CONNECT upgrade failed");
            }
            Err(_) => {
                debug!("CONNECT upgrade timed out");
            }
        }
    });

    state
        .metrics
        .connect_allowed
        .fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        &Method::CONNECT,
        &host,
        port,
        AuditDecision::AllowedConnect {
            resolved_ip: connected_addr.ip(),
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid empty 200 CONNECT response")
}

#[expect(
    clippy::too_many_arguments,
    reason = "MITM CONNECT handler wires validated upstream socket, CA, permit, and shutdown signal"
)]
async fn handle_connect_mitm(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    mitm_ca: EphemeralMitmCa,
    host: String,
    port: u16,
    upstream_tcp: TcpStream,
    connected_addr: SocketAddr,
    permit: Arc<OwnedSemaphorePermit>,
    shutdown_rx: watch::Receiver<bool>,
) -> Response<Full<Bytes>> {
    let connect_timeout = state.limits.connect_timeout;
    let upstream_tls = match state
        .upstream_tls
        .connect_stream(upstream_tcp, &host, connect_timeout)
        .await
    {
        Ok(stream) => stream,
        Err(err) => {
            state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &Method::CONNECT,
                &host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            return text_response(StatusCode::BAD_GATEWAY, "upstream TLS handshake failed");
        }
    };

    let server_config = match mitm_ca.server_config_for_host(&host) {
        Ok(cfg) => cfg,
        Err(err) => {
            state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &Method::CONNECT,
                &host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            return text_response(StatusCode::BAD_GATEWAY, "MITM certificate setup failed");
        }
    };

    let idle_timeout = state.limits.tunnel_idle_timeout;
    let tunnel_permit = Arc::clone(&permit);
    let task_state = Arc::clone(&state);
    let task_host = host.clone();
    tokio::spawn(async move {
        let _permit = tunnel_permit;
        if *shutdown_rx.borrow() || idle_timeout.is_zero() {
            return;
        }
        let upgraded = match timeout(connect_timeout, hyper::upgrade::on(req)).await {
            Ok(Ok(upgraded)) => upgraded,
            Ok(Err(err)) => {
                debug!(error = %err, "CONNECT MITM upgrade failed");
                return;
            }
            Err(_) => {
                debug!("CONNECT MITM upgrade timed out");
                return;
            }
        };

        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let guest_tls =
            match timeout(connect_timeout, acceptor.accept(TokioIo::new(upgraded))).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    task_state
                        .metrics
                        .tls_errors
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(host = %task_host, error = %err, "guest MITM TLS handshake failed");
                    return;
                }
                Err(_) => {
                    task_state
                        .metrics
                        .tls_errors
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(host = %task_host, "guest MITM TLS handshake timed out");
                    return;
                }
            };

        serve_mitm_http_connection(
            guest_tls,
            upstream_tls,
            task_host,
            port,
            task_state,
            idle_timeout,
            shutdown_rx,
        )
        .await;
    });

    state
        .metrics
        .connect_allowed
        .fetch_add(1, Ordering::Relaxed);
    state.metrics.mitm_connects.fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        &Method::CONNECT,
        &host,
        port,
        AuditDecision::AllowedMitmConnect {
            resolved_ip: connected_addr.ip(),
        },
    );

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .expect("valid empty 200 CONNECT response")
}

async fn serve_mitm_http_connection<S>(
    guest_tls: tokio_rustls::server::TlsStream<S>,
    first_upstream: ClientTlsStream<TcpStream>,
    connect_host: String,
    connect_port: u16,
    state: Arc<ProxyState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let tracked_guest = ActivityTrackIo {
        inner: guest_tls,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };

    let first_upstream = Arc::new(Mutex::new(Some(first_upstream)));
    let header_timeout = state.limits.request_timeout;
    let service = service_fn(move |inner_req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        let req_first = Arc::clone(&first_upstream);
        let req_host = connect_host.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_mitm_http_request(inner_req, req_state, req_first, req_host, connect_port)
                    .await,
            )
        }
    });

    let conn = server_http1::Builder::new()
        .half_close(true)
        .preserve_header_case(true)
        .title_case_headers(true)
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .serve_connection(TokioIo::new(tracked_guest), service);

    let idle_ms = u64::try_from(idle_timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let idle_watchdog = async {
        loop {
            let last = last_activity_ms.load(Ordering::Relaxed);
            let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let idle_for = now.saturating_sub(last);
            if idle_for >= idle_ms {
                break;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - idle_for)).await;
        }
    };

    tokio::select! {
        res = conn => {
            if let Err(err) = res {
                debug!(error = %err, "MITM inner HTTP connection closed with error");
            }
        }
        () = idle_watchdog => {}
        _ = shutdown_rx.changed() => {}
    }
}

async fn handle_mitm_http_request(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    first_upstream: Arc<Mutex<Option<ClientTlsStream<TcpStream>>>>,
    connect_host: String,
    connect_port: u16,
) -> Response<Full<Bytes>> {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let method = req.method().clone();
    let preconnected = first_upstream.lock().await.take();

    let Some(profile) = state.profile_source.resolve(&state.sandbox_id) else {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &connect_host,
            connect_port,
            AuditDecision::DeniedPolicy {
                reason: "sandbox profile revoked or missing".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "sandbox egress profile not active");
    };

    match profile.policy().evaluate_host(&connect_host, connect_port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            return validation_error_response(
                &state,
                &method,
                &connect_host,
                connect_port,
                ValidationError::PolicyDenied {
                    host: connect_host.clone(),
                    port: connect_port,
                    reason,
                },
            );
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            return validation_error_response(
                &state,
                &method,
                &connect_host,
                connect_port,
                ValidationError::SsrfBlocked {
                    host: connect_host.clone(),
                    ip,
                    reason,
                },
            );
        }
    }

    if !profile
        .tls()
        .mitm
        .matches_target(&connect_host, connect_port)
    {
        state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &connect_host,
            connect_port,
            AuditDecision::DeniedPolicy {
                reason: "MITM policy revoked for host".to_owned(),
            },
        );
        return text_response(StatusCode::FORBIDDEN, "egress denied by policy");
    }

    let origin_uri = match parse_mitm_inner_target(&req, &connect_host, connect_port) {
        Ok(uri) => uri,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &connect_host,
                connect_port,
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    if let Some(denied) = enforce_http_capability(
        &state,
        &profile,
        &method,
        &connect_host,
        connect_port,
        &origin_uri,
    ) {
        return denied;
    }

    let (parts, incoming_body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop_headers(&mut headers);

    let body = match read_limited_request_body(
        incoming_body,
        &state,
        &method,
        &connect_host,
        connect_port,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(resp) => return *resp,
    };

    execute_upstream_http_exchange(
        &state,
        &profile,
        method,
        connect_host,
        connect_port,
        origin_uri,
        headers,
        body,
        true,
        true,
        preconnected,
    )
    .await
}

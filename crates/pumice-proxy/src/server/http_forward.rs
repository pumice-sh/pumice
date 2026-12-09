use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, HOST, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;

use crate::audit::AuditDecision;
use crate::error::{PolicyError, SecretInjectionError};
use crate::policy::{PolicyDecision, sanitize_path_for_error};
use crate::sandbox::SandboxProfile;

use super::ProxyState;
use super::http_parse::{
    compressed_content_encoding_scrubbed, format_host_header, parse_http_target,
    strip_hop_by_hop_headers, text_response,
};
use super::transport::{
    AbortOnDrop, BodyLimitFailure, UpstreamStream, collect_limited_body, dial_upstream_stream,
    is_tcp_stream_closed,
};

pub(super) async fn handle_http_forward(
    req: Request<Incoming>,
    state: Arc<ProxyState>,
    profile: Arc<SandboxProfile>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let (host, guest_port, origin_uri) = match parse_http_target(&req) {
        Ok(parsed) => parsed,
        Err(reason) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                req.uri().host().unwrap_or(""),
                req.uri().port_u16().unwrap_or(0),
                AuditDecision::RejectedMalformed {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::BAD_REQUEST, reason);
        }
    };

    let (port, use_upstream_tls) = match profile
        .tls()
        .upstream_tls
        .resolve_upgrade(&host, guest_port)
    {
        Some(tls_port) => (tls_port, true),
        None => (guest_port, false),
    };

    match profile.policy().evaluate_host(&host, port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &host,
                port,
                AuditDecision::DeniedPolicy {
                    reason: reason.to_owned(),
                },
            );
            return text_response(StatusCode::FORBIDDEN, "egress denied by policy");
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            state.metrics.denied_ssrf.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                &method,
                &host,
                port,
                AuditDecision::DeniedSsrf {
                    blocked_ip: ip,
                    reason: reason.to_string(),
                },
            );
            return text_response(StatusCode::FORBIDDEN, "egress blocked by SSRF guard");
        }
    }

    if let Some(denied) =
        enforce_http_capability(&state, &profile, &method, &host, port, &origin_uri)
    {
        return denied;
    }

    let (parts, incoming_body) = req.into_parts();
    let mut headers = parts.headers;
    strip_hop_by_hop_headers(&mut headers);

    let body = match read_limited_request_body(incoming_body, &state, &method, &host, port).await {
        Ok(bytes) => bytes,
        Err(resp) => return *resp,
    };

    execute_upstream_http_exchange(
        &state,
        &profile,
        method,
        host,
        port,
        origin_uri,
        headers,
        body,
        use_upstream_tls,
        false,
        None,
    )
    .await
}

pub(super) async fn read_limited_request_body(
    incoming_body: Incoming,
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
) -> Result<Bytes, Box<Response<Full<Bytes>>>> {
    match timeout(
        state.limits.request_timeout,
        collect_limited_body(incoming_body, state.limits.max_request_body_bytes),
    )
    .await
    {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(BodyLimitFailure::TooLarge)) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed {
                    reason: "request body exceeded proxy limit".to_owned(),
                },
            );
            Err(Box::new(text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds proxy limit",
            )))
        }
        Ok(Err(BodyLimitFailure::Transport(msg))) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed { reason: msg },
            );
            Err(Box::new(text_response(
                StatusCode::BAD_REQUEST,
                "failed to read request body",
            )))
        }
        Err(_) => {
            state
                .metrics
                .rejected_malformed
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::RejectedMalformed {
                    reason: "request body read timed out".to_owned(),
                },
            );
            Err(Box::new(text_response(
                StatusCode::REQUEST_TIMEOUT,
                "request body read timed out",
            )))
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "upstream HTTP exchange takes parsed request parts, TLS mode, and optional preconnected stream"
)]
pub(super) async fn execute_upstream_http_exchange(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: Method,
    host: String,
    port: u16,
    mut origin_uri: Uri,
    mut headers: HeaderMap,
    mut body: Bytes,
    use_tls: bool,
    is_mitm: bool,
    preconnected_tls: Option<ClientTlsStream<TcpStream>>,
) -> Response<Full<Bytes>> {
    if let Err(err) = profile.vault().validate_request_for_method(
        &host,
        method.as_str(),
        &headers,
        &origin_uri,
        body.as_ref(),
    ) {
        return secret_injection_error_response(state, &method, &host, port, err);
    }

    let usable_preconnected = preconnected_tls.filter(|tls| !is_tcp_stream_closed(tls.get_ref().0));
    let mut used_preconnected = usable_preconnected.is_some();
    let mut upstream_stream = match usable_preconnected {
        Some(tls_stream) => UpstreamStream::Tls(Box::new(tls_stream)),
        None => match dial_upstream_stream(state, profile, &method, &host, port, use_tls).await {
            Ok(stream) => stream,
            Err(resp) => return *resp,
        },
    };

    let injection_report = match profile.vault().inject_request_for_method(
        &host,
        method.as_str(),
        &mut headers,
        &mut origin_uri,
        &mut body,
    ) {
        Ok(report) => report,
        Err(err) => return secret_injection_error_response(state, &method, &host, port, err),
    };

    if !injection_report.injected_secret_names.is_empty() {
        state.metrics.secrets_injected.fetch_add(
            u64::try_from(injection_report.injected_secret_names.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    let force_identity_encoding = !injection_report.injected_secret_names.is_empty()
        || profile.vault().has_secrets_for_host(&host);
    if force_identity_encoding {
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }

    let host_header = format_host_header(&host, port, use_tls);
    if let Ok(hv) = HeaderValue::from_str(&host_header) {
        headers.insert(HOST, hv);
    }
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    if (!body.is_empty() || headers.contains_key(CONTENT_LENGTH))
        && let Ok(hv) = HeaderValue::from_str(&body.len().to_string())
    {
        headers.insert(CONTENT_LENGTH, hv);
    }

    let upstream_resp = loop {
        let attempt = forward_http1(
            upstream_stream,
            method.clone(),
            origin_uri.clone(),
            headers.clone(),
            body.clone(),
            state.limits.request_timeout,
            state.limits.max_response_body_bytes,
        )
        .await;

        match attempt {
            Ok(resp) => break resp,
            Err(ForwardFailure::Transport(_)) if used_preconnected && method.is_idempotent() => {
                used_preconnected = false;
                upstream_stream =
                    match dial_upstream_stream(state, profile, &method, &host, port, use_tls).await
                    {
                        Ok(stream) => stream,
                        Err(resp) => return *resp,
                    };
            }
            Err(err) => {
                let reason = err.into_message();
                let scrubbed_reason = profile.vault().scrub_text(&injection_report, &reason);
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(
                    &method,
                    &host,
                    port,
                    AuditDecision::UpstreamError {
                        reason: scrubbed_reason,
                    },
                );
                return text_response(StatusCode::BAD_GATEWAY, "upstream HTTP forwarding failed");
            }
        }
    };

    let (status, mut resp_headers, mut resp_body) = upstream_resp;
    strip_hop_by_hop_headers(&mut resp_headers);

    if force_identity_encoding
        && let Some(compressed_encoding) =
            compressed_content_encoding_scrubbed(&resp_headers, |raw| {
                Cow::Owned(profile.vault().scrub_text(&injection_report, raw))
            })
    {
        let reason = format!(
            "upstream ignored Accept-Encoding: identity and returned compressed Content-Encoding \
             `{compressed_encoding}` on secret-bound request"
        );
        let scrubbed_reason = profile.vault().scrub_text(&injection_report, &reason);
        state
            .metrics
            .upstream_errors
            .fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::UpstreamError {
                reason: scrubbed_reason,
            },
        );
        return text_response(
            StatusCode::BAD_GATEWAY,
            "upstream returned compressed response on secret-bound request",
        );
    }

    let scrub_report = profile.vault().scrub_response_with_report(
        &injection_report,
        &mut resp_headers,
        &mut resp_body,
    );
    if scrub_report.occurrences > 0 {
        state
            .metrics
            .responses_scrubbed
            .fetch_add(1, Ordering::Relaxed);
    }

    // Preserve HTTP/1.1 framing semantics: 1xx and 204 MUST NOT carry Content-Length; HEAD and 304
    // preserve upstream metadata Content-Length rather than overwriting it with 0.
    if status.is_informational() || status == StatusCode::NO_CONTENT {
        resp_headers.remove(CONTENT_LENGTH);
    } else if method != Method::HEAD
        && status != StatusCode::NOT_MODIFIED
        && let Ok(hv) = HeaderValue::from_str(&resp_body.len().to_string())
    {
        resp_headers.insert(CONTENT_LENGTH, hv);
    }

    state.metrics.http_allowed.fetch_add(1, Ordering::Relaxed);
    if use_tls && !is_mitm {
        state.metrics.tls_upgrades.fetch_add(1, Ordering::Relaxed);
    }
    if is_mitm {
        state.metrics.mitm_requests.fetch_add(1, Ordering::Relaxed);
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::AllowedMitmHttp {
                status_code: status.as_u16(),
                injected_secrets: injection_report.injected_secret_names,
                scrubbed_secrets: scrub_report.scrubbed_secret_names,
            },
        );
    } else {
        state.record_audit(
            &method,
            &host,
            port,
            AuditDecision::AllowedHttp {
                status_code: status.as_u16(),
                injected_secrets: injection_report.injected_secret_names,
                scrubbed_secrets: scrub_report.scrubbed_secret_names,
            },
        );
    }

    let mut builder = Response::builder().status(status);
    if let Some(map) = builder.headers_mut() {
        *map = resp_headers;
    }
    builder
        .body(Full::new(resp_body))
        .unwrap_or_else(|_| text_response(StatusCode::BAD_GATEWAY, "failed to encode response"))
}

pub(super) fn enforce_http_capability(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: &Method,
    host: &str,
    port: u16,
    origin_uri: &Uri,
) -> Option<Response<Full<Bytes>>> {
    let raw_path = origin_uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let Err(err) = profile
        .policy()
        .check_http_capability(host, method.as_str(), raw_path)
    else {
        return None;
    };

    let (audit_path, reason) = match err {
        PolicyError::CapabilityDenied { path, reason, .. } => (path, reason.to_owned()),
        other => (sanitize_path_for_error(raw_path), other.to_string()),
    };

    state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
    state.record_audit(
        method,
        host,
        port,
        AuditDecision::CapabilityDenied {
            path: audit_path,
            reason,
        },
    );
    Some(text_response(
        StatusCode::FORBIDDEN,
        "egress denied by HTTP capability policy",
    ))
}

fn secret_injection_error_response(
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
    err: SecretInjectionError,
) -> Response<Full<Bytes>> {
    state
        .metrics
        .denied_secret_leak
        .fetch_add(1, Ordering::Relaxed);
    match &err {
        SecretInjectionError::ScopeDenied {
            secret_name, path, ..
        } => {
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::SecretScopeDenied {
                    secret_name: secret_name.clone(),
                    path: path.clone(),
                    reason: err.to_string(),
                },
            );
            text_response(
                StatusCode::FORBIDDEN,
                "secret placeholder rejected for request method or path",
            )
        }
        SecretInjectionError::HostMismatch { secret_name, .. }
        | SecretInjectionError::TargetDisallowed { secret_name, .. }
        | SecretInjectionError::InvalidRewrittenHttp { secret_name, .. } => {
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedSecretLeak {
                    secret_name: secret_name.clone(),
                    reason: err.to_string(),
                },
            );
            text_response(
                StatusCode::FORBIDDEN,
                "secret placeholder rejected for destination",
            )
        }
    }
}

enum ForwardFailure {
    Transport(String),
    Other(String),
}

impl ForwardFailure {
    fn into_message(self) -> String {
        match self {
            Self::Transport(msg) | Self::Other(msg) => msg,
        }
    }
}

async fn forward_http1<S>(
    stream: S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    request_timeout: std::time::Duration,
    max_response_body_bytes: usize,
) -> Result<(StatusCode, HeaderMap, Bytes), ForwardFailure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let fut = async move {
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|err| {
                    ForwardFailure::Transport(format!("upstream HTTP/1 handshake failed: {err}"))
                })?;

        let _conn_guard = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let mut req_builder = Request::builder().method(method).uri(uri);
        if let Some(map) = req_builder.headers_mut() {
            *map = headers;
        }
        let upstream_req = req_builder.body(Full::new(body)).map_err(|err| {
            ForwardFailure::Other(format!("failed to build upstream request: {err}"))
        })?;

        let resp = sender
            .send_request(upstream_req)
            .await
            .map_err(|err| ForwardFailure::Transport(format!("upstream request failed: {err}")))?;

        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let resp_body = collect_limited_body(resp.into_body(), max_response_body_bytes)
            .await
            .map_err(|err| match err {
                BodyLimitFailure::TooLarge => {
                    ForwardFailure::Other("upstream response body exceeded limit".to_owned())
                }
                BodyLimitFailure::Transport(msg) => {
                    ForwardFailure::Other(format!("failed reading upstream response body: {msg}"))
                }
            })?;

        Ok((status, resp_headers, resp_body))
    };

    timeout(request_timeout, fut)
        .await
        .map_err(|_| ForwardFailure::Other("upstream request timed out".to_owned()))?
}

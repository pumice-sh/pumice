use std::borrow::Cow;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderName};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body_util::Full;
use hyper::body::Incoming;

use crate::audit::AuditDecision;
use crate::error::ValidationError;
use crate::policy::normalize_host;

use super::ProxyState;

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(super) fn validation_error_response(
    state: &ProxyState,
    method: &Method,
    host: &str,
    port: u16,
    err: ValidationError,
) -> Response<Full<Bytes>> {
    match err {
        ValidationError::PolicyDenied { reason, .. } => {
            state.metrics.denied_policy.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedPolicy {
                    reason: reason.to_owned(),
                },
            );
            text_response(StatusCode::FORBIDDEN, "egress denied by policy")
        }
        ValidationError::SsrfBlocked { ip, reason, .. } => {
            state.metrics.denied_ssrf.fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::DeniedSsrf {
                    blocked_ip: ip,
                    reason: reason.to_string(),
                },
            );
            text_response(StatusCode::FORBIDDEN, "egress blocked by SSRF guard")
        }
        ValidationError::Resolve(err) => {
            state
                .metrics
                .upstream_errors
                .fetch_add(1, Ordering::Relaxed);
            state.record_audit(
                method,
                host,
                port,
                AuditDecision::UpstreamError {
                    reason: err.to_string(),
                },
            );
            text_response(StatusCode::BAD_GATEWAY, "upstream DNS resolution failed")
        }
    }
}

pub(super) fn parse_http_target(
    req: &Request<Incoming>,
) -> Result<(String, u16, Uri), &'static str> {
    let uri = req.uri();
    let Some(scheme) = uri.scheme_str() else {
        return Err("proxy request URI must be absolute-form with http scheme");
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return Err("only http scheme is supported for forward proxy requests");
    }
    let Some(authority) = uri.authority() else {
        return Err("missing authority in proxy request URI");
    };
    if authority.as_str().contains('@') {
        return Err("userinfo in proxy request URI is forbidden");
    }

    let host = normalize_host(authority.host()).map_err(|_| "malformed host in request URI")?;
    let port = authority.port_u16().unwrap_or(80);
    if port == 0 {
        return Err("port 0 is forbidden");
    }

    validate_host_header(req, &host, port)?;

    let pq = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let origin_uri: Uri = pq
        .parse()
        .map_err(|_| "failed to construct origin-form URI")?;
    Ok((host, port, origin_uri))
}

pub(super) fn parse_connect_target(req: &Request<Incoming>) -> Result<(String, u16), &'static str> {
    let uri = req.uri();
    if uri.scheme().is_some() || uri.path_and_query().is_some() {
        return Err("CONNECT target must be authority-form `host:port`");
    }
    let Some(authority) = uri.authority() else {
        return Err("CONNECT request missing `host:port` authority");
    };
    if authority.as_str().contains('@') {
        return Err("userinfo in CONNECT authority is forbidden");
    }
    let Some(port) = authority.port_u16() else {
        return Err("CONNECT authority must specify an explicit numeric port");
    };
    if port == 0 {
        return Err("CONNECT port 0 is forbidden");
    }
    let host = normalize_host(authority.host()).map_err(|_| "malformed host in CONNECT target")?;

    validate_host_header(req, &host, port)?;
    Ok((host, port))
}

pub(super) fn parse_mitm_inner_target(
    req: &Request<Incoming>,
    expected_host: &str,
    expected_port: u16,
) -> Result<Uri, &'static str> {
    if req.method() == Method::CONNECT {
        return Err("nested CONNECT inside MITM tunnel is forbidden");
    }
    let uri = req.uri();
    if let Some(scheme) = uri.scheme_str()
        && !scheme.eq_ignore_ascii_case("https")
    {
        return Err("MITM request URI scheme must be https when specified");
    }
    if let Some(authority) = uri.authority() {
        if authority.as_str().contains('@') {
            return Err("userinfo in MITM request URI is forbidden");
        }
        let host =
            normalize_host(authority.host()).map_err(|_| "malformed host in MITM request URI")?;
        if host != expected_host {
            return Err("MITM request URI host does not match CONNECT target");
        }
        let port = authority.port_u16().unwrap_or(443);
        if port != expected_port {
            return Err("MITM request URI port does not match CONNECT target");
        }
    } else if uri.scheme_str().is_some() {
        return Err("MITM request URI with scheme must include authority");
    }

    validate_host_header(req, expected_host, expected_port)?;

    let pq = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    pq.parse()
        .map_err(|_| "failed to construct origin-form URI")
}

fn validate_host_header(
    req: &Request<Incoming>,
    expected_host: &str,
    expected_port: u16,
) -> Result<(), &'static str> {
    let mut host_headers = req.headers().get_all(HOST).iter();
    let Some(first) = host_headers.next() else {
        if req.version() == Version::HTTP_11 {
            return Err("HTTP/1.1 request missing Host header");
        }
        return Ok(());
    };
    if host_headers.next().is_some() {
        return Err("multiple Host headers are forbidden");
    }

    let raw = first
        .to_str()
        .map_err(|_| "Host header contains non-ASCII bytes")?
        .trim();
    if raw.is_empty() || raw.contains('@') {
        return Err("malformed Host header");
    }

    let (hdr_host_raw, hdr_port) = split_host_header(raw)?;
    let hdr_host = normalize_host(hdr_host_raw).map_err(|_| "malformed Host header host")?;
    if hdr_host != expected_host {
        return Err("Host header does not match request URI host");
    }
    if let Some(port) = hdr_port
        && port != expected_port
    {
        return Err("Host header port does not match request URI port");
    }
    Ok(())
}

fn split_host_header(raw: &str) -> Result<(&str, Option<u16>), &'static str> {
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err("unclosed IPv6 bracket in Host header");
        };
        if after.is_empty() {
            return Ok((ip_part, None));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err("invalid suffix after IPv6 Host header");
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in Host header")?;
        return Ok((ip_part, Some(port)));
    }

    if let Some((host, port_str)) = raw.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port in Host header")?;
        return Ok((host, Some(port)));
    }
    Ok((raw, None))
}

pub(super) fn format_host_header(host: &str, port: u16, is_tls: bool) -> String {
    let default_port = if is_tls { 443 } else { 80 };
    let needs_brackets = matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(_)));
    match (needs_brackets, port == default_port) {
        (true, true) => format!("[{host}]"),
        (true, false) => format!("[{host}]:{port}"),
        (false, true) => host.to_owned(),
        (false, false) => format!("{host}:{port}"),
    }
}

pub(super) fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut dynamic_tokens: BTreeSet<String> = BTreeSet::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    dynamic_tokens.insert(trimmed);
                }
            }
        }
    }

    for &name in HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }
    for name in dynamic_tokens {
        if let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(header_name);
        }
    }
}

#[cfg(test)]
fn compressed_content_encoding(headers: &HeaderMap) -> Option<String> {
    compressed_content_encoding_scrubbed(headers, Cow::Borrowed)
}

pub(super) fn compressed_content_encoding_scrubbed<'a>(
    headers: &'a HeaderMap,
    scrub: impl Fn(&'a str) -> Cow<'a, str>,
) -> Option<String> {
    let mut encodings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(raw) = value.to_str() else {
            return Some("<non-ascii>".to_owned());
        };
        let scrubbed = scrub(raw);
        for token in scrubbed.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.eq_ignore_ascii_case("identity") {
                encodings.push(trimmed.to_ascii_lowercase());
            }
        }
    }
    if encodings.is_empty() {
        None
    } else {
        Some(encodings.join(", "))
    }
}

pub(super) fn text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, body.len().to_string())
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("valid static error response")
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn compressed_content_encoding_detects_codings_and_allows_identity() {
        let mut headers = HeaderMap::new();
        assert_eq!(compressed_content_encoding(&headers), None);

        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        assert_eq!(compressed_content_encoding(&headers), None);

        headers.append(CONTENT_ENCODING, HeaderValue::from_static("Identity, "));
        assert_eq!(compressed_content_encoding(&headers), None);

        for coding in ["gzip", "DEFLATE", "br", "zstd", "x-gzip"] {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_ENCODING, HeaderValue::from_static(coding));
            assert_eq!(
                compressed_content_encoding(&h),
                Some(coding.to_ascii_lowercase())
            );
        }

        let mut stacked = HeaderMap::new();
        stacked.append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        stacked.append(CONTENT_ENCODING, HeaderValue::from_static("gzip, br"));
        assert_eq!(
            compressed_content_encoding(&stacked),
            Some("gzip, br".to_owned())
        );

        let mut non_ascii = HeaderMap::new();
        non_ascii.insert(
            CONTENT_ENCODING,
            HeaderValue::from_bytes(b"gzip\x80").expect("header bytes"),
        );
        assert_eq!(
            compressed_content_encoding(&non_ascii),
            Some("<non-ascii>".to_owned())
        );
    }
}

//! Shared lightweight HTTP/1.1 + `rustls` client transport utilities for Pumice.
//!
//! Unifies TLS `ClientConfig` construction, custom PEM CA trust-store loading, TCP/TLS stream
//! dialing with explicit timeouts, and bounded single-hop HTTP/1.1 requests with automatic
//! redirect following intentionally disabled.

use std::fmt;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Marker trait for boxed async byte streams (plain TCP or TLS).
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Heap-allocated async transport stream returned by [`connect_stream`].
pub type BoxedStream = Pin<Box<dyn AsyncStream>>;

/// Raw bounded HTTP/1.1 response returned by [`send_http1_request`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code (including `3xx`; redirects are never followed).
    pub status: StatusCode,
    /// Optional `Content-Type` header value.
    pub content_type: Option<String>,
    /// Bounded response body bytes.
    pub body: Bytes,
}

/// Parameters for a single-hop bounded HTTP/1.1 request via [`send_http1_request`].
#[derive(Clone)]
pub struct HttpRequestOptions<'a> {
    pub method: Method,
    pub authority: &'a str,
    pub path_and_query: &'a str,
    pub accept: &'a str,
    pub content_type: Option<&'a str>,
    pub bearer_token: Option<&'a str>,
    pub body: Option<Bytes>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_response_bytes: usize,
}

impl fmt::Debug for HttpRequestOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequestOptions")
            .field("method", &self.method)
            .field("authority", &self.authority)
            .field("path_and_query", &self.path_and_query)
            .field("accept", &self.accept)
            .field("content_type", &self.content_type)
            .field("bearer_token", &self.bearer_token.map(|_| "[REDACTED]"))
            .field("body_len", &self.body.as_ref().map(Bytes::len))
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

/// Append all X.509 `CERTIFICATE` PEM blocks from `pem_bytes` into `root_store`.
///
/// # Errors
/// Returns an error if `pem_bytes` contains malformed PEM/X.509 data or zero certificate blocks.
pub fn add_custom_ca_certs_from_pem_bytes(
    root_store: &mut RootCertStore,
    pem_bytes: &[u8],
    source_label: &str,
) -> Result<()> {
    let mut count = 0_usize;
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert =
            item.with_context(|| format!("failed to parse PEM certificate from `{source_label}`"))?;
        root_store.add(cert).map_err(|err| {
            anyhow!("rejected invalid X.509 CA certificate in `{source_label}`: {err}")
        })?;
        count += 1;
    }
    if count == 0 {
        bail!("custom CA certificate `{source_label}` contained no X.509 CERTIFICATE PEM blocks");
    }
    Ok(())
}

/// Read a PEM CA certificate file from disk and append its X.509 certificates to `root_store`.
///
/// # Errors
/// Returns an error if `ca_path` is empty, unreadable, or contains no valid X.509 certificates.
pub fn add_custom_ca_certs_from_pem(root_store: &mut RootCertStore, ca_path: &Path) -> Result<()> {
    if ca_path.as_os_str().is_empty() {
        bail!("custom CA certificate path must not be empty");
    }
    let pem_bytes = std::fs::read(ca_path).with_context(|| {
        format!(
            "failed to read custom CA certificate file `{}`",
            ca_path.display()
        )
    })?;
    add_custom_ca_certs_from_pem_bytes(root_store, &pem_bytes, &ca_path.display().to_string())
}

/// Build a `rustls` [`ClientConfig`] backed by `webpki-roots` plus an optional custom PEM CA file.
///
/// # Errors
/// Returns an error if `ca_cert_pem` cannot be read/parsed or TLS protocol initialization fails.
pub fn build_tls_client_config(ca_cert_pem: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_path) = ca_cert_pem {
        add_custom_ca_certs_from_pem(&mut root_store, ca_path)?;
    }

    finalize_tls_client_config(root_store)
}

/// Build a `rustls` [`ClientConfig`] from an optional inline PEM CA bundle string.
///
/// When `include_webpki_roots` is `true`, `webpki-roots` are loaded in addition to `ca_cert_pem`.
/// When `false` and `ca_cert_pem` is `Some(_)`, only the supplied CA certificates are trusted.
/// When `ca_cert_pem` is `None`, `webpki-roots` are always loaded.
///
/// # Errors
/// Returns an error if `ca_cert_pem` contains invalid/empty PEM data or TLS initialization fails.
pub fn build_tls_client_config_from_pem(
    ca_cert_pem: Option<&str>,
    include_webpki_roots: bool,
) -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    if include_webpki_roots || ca_cert_pem.is_none() {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(pem_str) = ca_cert_pem {
        add_custom_ca_certs_from_pem_bytes(
            &mut root_store,
            pem_str.as_bytes(),
            "inline ca_cert_pem",
        )?;
    }
    finalize_tls_client_config(root_store)
}

fn finalize_tls_client_config(root_store: RootCertStore) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| anyhow!("failed to initialize TLS protocol versions: {err}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Open a TCP (and optional TLS) stream to `host:port` with an explicit connect/handshake timeout.
///
/// # Errors
/// Returns an error if TCP dialing, TLS SNI parsing, or the TLS handshake fails or times out.
pub async fn connect_stream(
    host: &str,
    port: u16,
    use_tls: bool,
    tls_config: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
) -> Result<BoxedStream> {
    let tcp = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("TCP connect to {host}:{port} timed out"))?
        .with_context(|| format!("failed to connect to {host}:{port}"))?;

    if use_tls {
        let cfg = match tls_config {
            Some(c) => c,
            None => build_tls_client_config(None)?,
        };
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| anyhow!("remote HTTPS host `{host}` is not a valid TLS server name"))?;
        let connector = TlsConnector::from(cfg);
        let tls_stream = timeout(connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake with {host}:{port} timed out"))?
            .with_context(|| format!("TLS handshake with {host}:{port} failed"))?;
        Ok(Box::pin(tls_stream))
    } else {
        Ok(Box::pin(tcp))
    }
}

/// Send a single-hop HTTP/1.1 request over `stream`, collecting up to `opts.max_response_bytes`.
///
/// Automatic HTTP redirect following (`301`/`302`/`303`/`307`/`308`) is intentionally disabled so
/// `Authorization: Bearer` credentials are never forwarded to a redirect target.
///
/// # Errors
/// Returns an error on header construction, HTTP/1.1 handshake, timeout, protocol error, or when
/// the response exceeds `opts.max_response_bytes`.
pub async fn send_http1_request(
    stream: BoxedStream,
    opts: HttpRequestOptions<'_>,
) -> Result<HttpResponse> {
    let mut builder = Request::builder()
        .method(opts.method)
        .uri(opts.path_and_query)
        .header(HOST, opts.authority)
        .header(ACCEPT, opts.accept);

    if let Some(ct) = opts.content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    if let Some(token) = opts.bearer_token {
        let auth_header = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| anyhow!("bearer token contains invalid HTTP header characters"))?;
        builder = builder.header(AUTHORIZATION, auth_header);
    }

    let req = builder
        .body(Full::new(opts.body.unwrap_or_default()))
        .context("failed to construct HTTP request")?;

    let (mut sender, conn) = timeout(opts.connect_timeout, http1::handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| anyhow!("HTTP/1.1 handshake with {} timed out", opts.authority))?
        .with_context(|| format!("HTTP/1.1 handshake with {} failed", opts.authority))?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = opts.authority;
    let max_response_bytes = opts.max_response_bytes;
    let response_fut = async {
        let resp = sender
            .send_request(req)
            .await
            .with_context(|| format!("HTTP request to {authority} failed"))?;

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        if let Some(declared_len) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && declared_len > max_response_bytes
        {
            bail!(
                "remote response Content-Length ({declared_len} bytes) exceeds {max_response_bytes} byte limit"
            );
        }

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.context("failed reading HTTP response body")?;
            if let Some(chunk) = frame.data_ref() {
                let next_len = collected
                    .len()
                    .checked_add(chunk.len())
                    .ok_or_else(|| anyhow!("remote response size overflowed usize"))?;
                if next_len > max_response_bytes {
                    bail!("remote response body exceeds {max_response_bytes} byte limit");
                }
                collected.extend_from_slice(chunk);
            }
        }

        Ok(HttpResponse {
            status,
            content_type,
            body: Bytes::from(collected),
        })
    };

    let result = timeout(opts.request_timeout, response_fut)
        .await
        .map_err(|_| anyhow!("HTTP request to {authority} timed out"))?;
    conn_task.abort();
    result
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn options_debug_redacts_bearer_token() {
        let opts = HttpRequestOptions {
            method: Method::GET,
            authority: "127.0.0.1:8080",
            path_and_query: "/v1/healthz",
            accept: "application/json",
            content_type: None,
            bearer_token: Some("super-secret-token"),
            body: None,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_response_bytes: 1024,
        };
        let rendered = format!("{opts:?}");
        assert!(!rendered.contains("super-secret-token"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_missing_or_empty_custom_ca_pem() {
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("missing.pem");
        let err = build_tls_client_config(Some(&missing)).unwrap_err();
        assert!(err.to_string().contains("failed to read custom CA"));

        let empty = tmp.path().join("empty.pem");
        std::fs::write(&empty, b"not a cert\n").unwrap();
        let err = build_tls_client_config(Some(&empty)).unwrap_err();
        assert!(err.to_string().contains("no X.509 CERTIFICATE PEM blocks"));

        let err = build_tls_client_config(Some(Path::new(""))).unwrap_err();
        assert!(err.to_string().contains("must not be empty"));

        let err = build_tls_client_config_from_pem(Some("invalid"), false).unwrap_err();
        assert!(err.to_string().contains("no X.509 CERTIFICATE PEM blocks"));
    }

    #[tokio::test]
    async fn send_http1_request_enforces_size_limit_and_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0_u8; 512];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/nope\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0_u8; 512];
                let _ = sock.read(&mut buf).await;
                let body = "x".repeat(64);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let authority = addr.to_string();
        let stream = connect_stream(
            "127.0.0.1",
            addr.port(),
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let resp = send_http1_request(
            stream,
            HttpRequestOptions {
                method: Method::GET,
                authority: &authority,
                path_and_query: "/v1/healthz",
                accept: "*/*",
                content_type: None,
                bearer_token: Some("tok"),
                body: None,
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(2),
                max_response_bytes: 1024,
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.status, StatusCode::FOUND);
        assert_eq!(&resp.body[..], b"ok");

        let stream = connect_stream(
            "127.0.0.1",
            addr.port(),
            false,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let err = send_http1_request(
            stream,
            HttpRequestOptions {
                method: Method::GET,
                authority: &authority,
                path_and_query: "/v1/healthz",
                accept: "*/*",
                content_type: None,
                bearer_token: None,
                body: None,
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(2),
                max_response_bytes: 32,
            },
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("exceeds 32 byte limit"));
    }
}

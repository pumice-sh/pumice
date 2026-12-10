//! Lightweight HTTP/1.1 + TLS client for remote `pumiced` gateway endpoints.
//!
//! Supports `http://` and `https://` (via `tokio-rustls` + `webpki-roots`), explicit connect and
//! request timeouts, bounded response bodies, and `Authorization: Bearer <token>` injection
//! without ever logging or exposing bearer token material.

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

/// Default TCP + TLS handshake timeout for remote gateway requests.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-request round-trip timeout for remote gateway calls.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Default maximum HTTP response body size (64 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum HTTP response body size for `POST /v1/cas/export-delta` (128 MiB for base64 bundles).
pub const EXPORT_DELTA_MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Raw HTTP response returned by [`RemoteHttpClient::send_raw`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: StatusCode,
    /// Bounded response body bytes.
    pub body: Bytes,
}

/// Reusable HTTP/HTTPS client targeting a remote `pumiced` HTTP gateway.
#[derive(Clone)]
pub struct RemoteHttpClient {
    scheme: String,
    host: String,
    port: u16,
    authority: String,
    base_path: String,
    token: Option<String>,
    ca_cert_pem: Option<PathBuf>,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl fmt::Debug for RemoteHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteHttpClient")
            .field("scheme", &self.scheme)
            .field("authority", &self.authority)
            .field("base_path", &self.base_path)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert_pem", &self.ca_cert_pem)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

struct ParsedRemoteUrl {
    scheme: String,
    host: String,
    port: u16,
    authority: String,
    base_path: String,
}

/// Validate a remote `pumiced` HTTP/HTTPS base URL without establishing a connection or reading
/// TLS trust files.
///
/// # Errors
/// Returns an error if `base_url` is empty, uses an unsupported scheme, includes query parameters,
/// embeds credentials, or lacks a host.
pub fn validate_remote_url(base_url: &str) -> Result<()> {
    parse_remote_url(base_url).map(|_| ())
}

/// Normalize and validate an optional HTTP bearer token without echoing secret material in errors.
///
/// # Errors
/// Returns an error if an explicitly provided token is empty/whitespace-only or contains invalid
/// HTTP header characters.
pub fn normalize_bearer_token(token: Option<String>) -> Result<Option<String>> {
    match token {
        Some(t) => {
            let trimmed = t.trim().to_owned();
            if trimmed.is_empty() {
                bail!("bearer token must not be empty");
            }
            let auth_str = format!("Bearer {trimmed}");
            if HeaderValue::from_str(&auth_str).is_err() {
                bail!("bearer token contains invalid HTTP header characters");
            }
            Ok(Some(trimmed))
        }
        None => Ok(None),
    }
}

fn parse_remote_url(base_url: &str) -> Result<ParsedRemoteUrl> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        bail!("remote URL must not be empty");
    }
    let uri: Uri = trimmed
        .parse()
        .with_context(|| format!("invalid remote URL `{trimmed}`"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("remote URL `{trimmed}` must specify http:// or https://"))?
        .to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80_u16,
        "https" => 443_u16,
        other => bail!("unsupported remote URL scheme `{other}` (expected http or https)"),
    };
    if uri.query().is_some() {
        bail!("remote base URL must not contain a query string");
    }

    let authority_part = uri
        .authority()
        .ok_or_else(|| anyhow!("remote URL `{trimmed}` is missing host authority"))?;
    if authority_part.as_str().contains('@') {
        bail!("remote URL must not embed credentials in authority");
    }
    let raw_host = authority_part.host();
    if raw_host.is_empty() {
        bail!("remote URL `{trimmed}` has an empty host");
    }
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = authority_part.port_u16().unwrap_or(default_port);
    let authority = authority_part.as_str().to_owned();

    let raw_path = uri.path();
    let base_path = if raw_path == "/" {
        String::new()
    } else {
        raw_path.trim_end_matches('/').to_owned()
    };

    Ok(ParsedRemoteUrl {
        scheme,
        host,
        port,
        authority,
        base_path,
    })
}

impl RemoteHttpClient {
    /// Construct a new [`RemoteHttpClient`] from a base URL (`http://...` or `https://...`) and an
    /// optional bearer token.
    ///
    /// # Errors
    /// Returns an error if `base_url` is malformed, uses an unsupported scheme, omits a host,
    /// contains a query/fragment, or if an explicitly supplied `token` is empty/invalid.
    pub fn new(base_url: &str, token: Option<String>) -> Result<Self> {
        Self::new_with_ca_cert(base_url, token, None)
    }

    /// Construct a new [`RemoteHttpClient`] with an optional custom PEM root CA certificate file
    /// appended to the `webpki-roots` trust store for `https://` verification.
    ///
    /// # Errors
    /// Returns an error if `base_url` is malformed, `token` is empty/invalid, or `ca_cert_pem`
    /// cannot be read or contains no valid X.509 certificates.
    pub fn new_with_ca_cert(
        base_url: &str,
        token: Option<String>,
        ca_cert_pem: Option<PathBuf>,
    ) -> Result<Self> {
        let parsed = parse_remote_url(base_url)?;
        let normalized_token = normalize_bearer_token(token)?;
        let tls_config = build_tls_client_config(ca_cert_pem.as_deref())?;

        Ok(Self {
            scheme: parsed.scheme,
            host: parsed.host,
            port: parsed.port,
            authority: parsed.authority,
            base_path: parsed.base_path,
            token: normalized_token,
            ca_cert_pem,
            tls_config,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Override default connect and request timeouts.
    #[must_use]
    pub fn with_timeouts(mut self, connect_timeout: Duration, request_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        self
    }

    /// Return `true` if the target host is loopback (`localhost`, `127.0.0.0/8`, `::1`).
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }

    /// Return `true` if the client uses `https://`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// Return `true` if a bearer token is configured.
    #[must_use]
    pub const fn has_token(&self) -> bool {
        self.token.is_some()
    }

    /// Return the target host and port formatted for diagnostics (without credentials).
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    /// Resolve a relative API path (such as `"/v1/cas/commits"`) against the configured base URL.
    ///
    /// # Errors
    /// Returns an error if the resulting URI is invalid.
    pub fn resolve_endpoint(&self, suffix: &str) -> Result<Uri> {
        let normalized_suffix = if suffix.is_empty() {
            ""
        } else if suffix.starts_with('/') {
            suffix
        } else {
            bail!("endpoint suffix `{suffix}` must start with '/'");
        };
        let full_path = if self.base_path.is_empty() && normalized_suffix.is_empty() {
            "/".to_owned()
        } else {
            format!("{}{}", self.base_path, normalized_suffix)
        };
        Uri::builder()
            .scheme(self.scheme.as_str())
            .authority(self.authority.as_str())
            .path_and_query(full_path)
            .build()
            .context("failed to build remote endpoint URI")
    }

    /// Resolve the MCP endpoint URI, accepting base URLs with or without a trailing `/mcp` or `/`.
    ///
    /// # Errors
    /// Returns an error if the resulting URI is invalid.
    pub fn resolve_mcp_endpoint(&self) -> Result<Uri> {
        if self.base_path == "/mcp" || self.base_path.ends_with("/mcp") {
            self.resolve_endpoint("")
        } else {
            self.resolve_endpoint("/mcp")
        }
    }

    /// Send an HTTP/1.1 request to `uri`, collecting up to `max_response_bytes`.
    ///
    /// Automatic HTTP redirect following (`301`/`302`/`303`/`307`/`308`) is intentionally disabled
    /// so `Authorization: Bearer` headers are never forwarded to a redirect target.
    ///
    /// # Errors
    /// Returns an error on connection failure, TLS handshake failure, timeout, HTTP protocol
    /// error, or when the response exceeds `max_response_bytes`.
    pub async fn send_raw(
        &self,
        method: Method,
        uri: Uri,
        content_type: Option<&str>,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<HttpResponse> {
        let path_and_query = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);

        let mut builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(HOST, self.authority.as_str())
            .header(ACCEPT, "application/json");

        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        if let Some(ref token) = self.token {
            let auth_header = HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| anyhow!("bearer token contains invalid HTTP header characters"))?;
            builder = builder.header(AUTHORIZATION, auth_header);
        }

        let req_body = Full::new(body.unwrap_or_default());
        let req = builder
            .body(req_body)
            .context("failed to construct HTTP request")?;

        let stream = self.connect_stream().await?;
        let (mut sender, conn) =
            timeout(self.connect_timeout, http1::handshake(TokioIo::new(stream)))
                .await
                .map_err(|_| anyhow!("HTTP/1.1 handshake with {} timed out", self.authority))?
                .with_context(|| format!("HTTP/1.1 handshake with {} failed", self.authority))?;

        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let response_fut = async {
            let resp = sender
                .send_request(req)
                .await
                .with_context(|| format!("HTTP request to {} failed", self.authority))?;

            let status = resp.status();
            if let Some(declared_len) = resp
                .headers()
                .get(http::header::CONTENT_LENGTH)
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
                body: Bytes::from(collected),
            })
        };

        let result = timeout(self.request_timeout, response_fut)
            .await
            .map_err(|_| anyhow!("HTTP request to {} timed out", self.authority))?;

        conn_task.abort();
        result
    }

    /// Send a `GET` request to `endpoint` and deserialize the 2xx JSON response.
    ///
    /// # Errors
    /// Returns an error if transport, HTTP status (non-2xx), or JSON decoding fails.
    pub async fn get_json<Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        self.request_json(Method::GET, endpoint, None, None, max_response_bytes)
            .await
    }

    /// Send a `DELETE` request to `endpoint` and deserialize the 2xx JSON response.
    ///
    /// # Errors
    /// Returns an error if transport, HTTP status (non-2xx), or JSON decoding fails.
    pub async fn delete_json<Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        self.request_json(Method::DELETE, endpoint, None, None, max_response_bytes)
            .await
    }

    /// Send a JSON `POST` request to `endpoint` and deserialize the 2xx JSON response.
    ///
    /// # Errors
    /// Returns an error if serialization, transport, HTTP status (non-2xx), or JSON decoding fails.
    pub async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        payload: &Req,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        let raw = serde_json::to_vec(payload).context("failed to serialize JSON request")?;
        self.request_json(
            Method::POST,
            endpoint,
            Some("application/json"),
            Some(Bytes::from(raw)),
            max_response_bytes,
        )
        .await
    }

    /// Send an empty `POST` request to `endpoint` and deserialize the 2xx JSON response.
    ///
    /// # Errors
    /// Returns an error if transport, HTTP status (non-2xx), or JSON decoding fails.
    pub async fn post_empty_json<Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        self.request_json(Method::POST, endpoint, None, None, max_response_bytes)
            .await
    }

    /// Send a binary `PUT` request to `endpoint` and deserialize the 2xx JSON response.
    ///
    /// # Errors
    /// Returns an error if transport, HTTP status (non-2xx), or JSON decoding fails.
    pub async fn put_bytes<Resp: DeserializeOwned>(
        &self,
        endpoint: &str,
        content_type: &str,
        body: Bytes,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        self.request_json(
            Method::PUT,
            endpoint,
            Some(content_type),
            Some(body),
            max_response_bytes,
        )
        .await
    }

    async fn request_json<Resp: DeserializeOwned>(
        &self,
        method: Method,
        endpoint: &str,
        content_type: Option<&str>,
        body: Option<Bytes>,
        max_response_bytes: usize,
    ) -> Result<Resp> {
        let uri = self.resolve_endpoint(endpoint)?;
        let resp = self
            .send_raw(method, uri, content_type, body, max_response_bytes)
            .await?;

        if !resp.status.is_success() {
            return Err(format_gateway_http_error(endpoint, resp.status, &resp.body));
        }
        serde_json::from_slice(&resp.body)
            .with_context(|| format!("failed to decode JSON response from {endpoint}"))
    }

    async fn connect_stream(&self) -> Result<Box<dyn AsyncStream>> {
        let tcp = timeout(
            self.connect_timeout,
            TcpStream::connect((self.host.as_str(), self.port)),
        )
        .await
        .map_err(|_| anyhow!("TCP connect to {} timed out", self.authority))?
        .with_context(|| format!("failed to connect to {}", self.authority))?;

        if self.scheme == "https" {
            let server_name = ServerName::try_from(self.host.clone()).map_err(|_| {
                anyhow!(
                    "remote HTTPS host `{}` is not a valid TLS server name",
                    self.host
                )
            })?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = timeout(self.connect_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake with {} timed out", self.authority))?
                .with_context(|| format!("TLS handshake with {} failed", self.authority))?;
            Ok(Box::new(tls_stream))
        } else {
            Ok(Box::new(tcp))
        }
    }
}

/// Extract a concise diagnostic from a non-2xx HTTP gateway response without leaking secrets.
#[must_use]
pub fn extract_gateway_error_detail(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(err_obj) = val.get("error") {
            let code = err_obj.get("code").and_then(serde_json::Value::as_str);
            let msg = err_obj.get("message").and_then(serde_json::Value::as_str);
            match (code, msg) {
                (Some(c), Some(m)) => return format!("{c}: {m}"),
                (None, Some(m)) => return m.to_owned(),
                _ => {}
            }
        }
        if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
            return msg.to_owned();
        }
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        "empty response body".to_owned()
    } else if trimmed.chars().count() > 512 {
        let prefix: String = trimmed.chars().take(512).collect();
        format!("{prefix}...")
    } else {
        trimmed.to_owned()
    }
}

fn format_gateway_http_error(endpoint: &str, status: StatusCode, body: &[u8]) -> anyhow::Error {
    let detail = extract_gateway_error_detail(body);
    anyhow!("remote {endpoint} failed with HTTP {status}: {detail}")
}

/// Return `true` when `host` identifies a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim().trim_start_matches('[').trim_end_matches(']');
    if normalized.eq_ignore_ascii_case("localhost") {
        return true;
    }
    normalized
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn build_tls_client_config(ca_cert_pem: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_path) = ca_cert_pem {
        add_custom_ca_certs_from_pem(&mut root_store, ca_path)?;
    }

    let provider = Arc::new(default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| anyhow!("failed to initialize TLS protocol versions: {err}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn add_custom_ca_certs_from_pem(root_store: &mut RootCertStore, ca_path: &Path) -> Result<()> {
    if ca_path.as_os_str().is_empty() {
        bail!("custom CA certificate path must not be empty");
    }
    let pem_bytes = std::fs::read(ca_path).with_context(|| {
        format!(
            "failed to read custom CA certificate file `{}`",
            ca_path.display()
        )
    })?;
    let mut count = 0usize;
    for item in CertificateDer::pem_slice_iter(&pem_bytes) {
        let cert = item.with_context(|| {
            format!(
                "failed to parse PEM certificate from `{}`",
                ca_path.display()
            )
        })?;
        root_store.add(cert).map_err(|err| {
            anyhow!(
                "rejected invalid X.509 CA certificate in `{}`: {err}",
                ca_path.display()
            )
        })?;
        count += 1;
    }
    if count == 0 {
        bail!(
            "custom CA certificate file `{}` contained no X.509 CERTIFICATE PEM blocks",
            ca_path.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn debug_redacts_bearer_token() {
        let client = RemoteHttpClient::new(
            "https://example.com:8443/",
            Some("super-secret-token-value".to_owned()),
        )
        .expect("build client");
        let debug_str = format!("{client:?}");
        assert!(!debug_str.contains("super-secret-token-value"));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(client.is_https());
        assert!(!client.is_loopback());
    }

    #[test]
    fn resolves_endpoints_and_mcp_trailing_slash() {
        let bare = RemoteHttpClient::new("http://127.0.0.1:8080", None).unwrap();
        assert!(bare.is_loopback());
        assert!(!bare.is_https());
        assert_eq!(
            bare.resolve_mcp_endpoint().unwrap().to_string(),
            "http://127.0.0.1:8080/mcp"
        );
        assert_eq!(
            bare.resolve_endpoint("/v1/cas/commits")
                .unwrap()
                .to_string(),
            "http://127.0.0.1:8080/v1/cas/commits"
        );

        let with_slash = RemoteHttpClient::new("http://127.0.0.1:8080/", None).unwrap();
        assert_eq!(
            with_slash.resolve_mcp_endpoint().unwrap().to_string(),
            "http://127.0.0.1:8080/mcp"
        );

        let with_mcp = RemoteHttpClient::new("http://127.0.0.1:8080/mcp/", None).unwrap();
        assert_eq!(
            with_mcp.resolve_mcp_endpoint().unwrap().to_string(),
            "http://127.0.0.1:8080/mcp"
        );

        let ipv6 = RemoteHttpClient::new("http://[::1]:9090/mcp", None).unwrap();
        assert!(ipv6.is_loopback());
        assert_eq!(
            ipv6.resolve_mcp_endpoint().unwrap().to_string(),
            "http://[::1]:9090/mcp"
        );
    }

    #[test]
    fn rejects_empty_token_and_invalid_schemes() {
        let _ = RemoteHttpClient::new("ftp://127.0.0.1:8080", None).unwrap_err();
        let _ = RemoteHttpClient::new("http://127.0.0.1:8080", Some("   ".to_owned())).unwrap_err();
        let _ = RemoteHttpClient::new("http://127.0.0.1:8080?x=1", None).unwrap_err();
        let _ = RemoteHttpClient::new("http://user:pass@127.0.0.1:8080", None).unwrap_err();
    }

    #[tokio::test]
    async fn https_handshake_fails_cleanly_on_non_tls_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });

        let client = RemoteHttpClient::new(&format!("https://{addr}"), None)
            .unwrap()
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(2));
        let uri = client.resolve_endpoint("/v1/healthz").unwrap();
        let err = client
            .send_raw(Method::GET, uri, None, None, 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TLS handshake"));
    }

    #[tokio::test]
    async fn enforces_max_response_bytes_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&[b'x'; 100]).await;
            }
        });

        let client = RemoteHttpClient::new(&format!("http://{addr}"), None).unwrap();
        let uri = client.resolve_endpoint("/v1/healthz").unwrap();
        let err = client
            .send_raw(Method::GET, uri, None, None, 32)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeds 32 byte limit"));
    }

    #[test]
    fn rejects_missing_or_empty_custom_ca_cert_pem() {
        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("missing-ca.pem");
        let missing_err =
            RemoteHttpClient::new_with_ca_cert("https://127.0.0.1:8443", None, Some(missing))
                .unwrap_err();
        assert!(missing_err.to_string().contains("failed to read custom CA"));

        let empty_pem = tmp.path().join("empty.pem");
        std::fs::write(&empty_pem, b"not a pem certificate\n").unwrap();
        let empty_err =
            RemoteHttpClient::new_with_ca_cert("https://127.0.0.1:8443", None, Some(empty_pem))
                .unwrap_err();
        assert!(
            empty_err
                .to_string()
                .contains("contained no X.509 CERTIFICATE PEM blocks")
        );

        let blank_path_err = RemoteHttpClient::new_with_ca_cert(
            "https://127.0.0.1:8443",
            None,
            Some(PathBuf::new()),
        )
        .unwrap_err();
        assert!(blank_path_err.to_string().contains("must not be empty"));
    }

    #[tokio::test]
    async fn does_not_follow_redirects_or_leak_bearer_token() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_bg = Arc::clone(&target_hit);
        let target_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = target_listener.accept().await {
                target_hit_bg.store(true, Ordering::SeqCst);
            }
        });

        let secret_token = "super-secret-redirect-bearer-token";
        for (code, reason) in [
            (301_u16, "Moved Permanently"),
            (302_u16, "Found"),
            (307_u16, "Temporary Redirect"),
            (308_u16, "Permanent Redirect"),
        ] {
            let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let primary_addr = primary_listener.local_addr().unwrap();
            let location = format!("http://{target_addr}/steal");
            tokio::spawn(async move {
                for _ in 0..2 {
                    if let Ok((mut sock, _)) = primary_listener.accept().await {
                        let mut buf = [0u8; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 {code} {reason}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            });

            let client = RemoteHttpClient::new(
                &format!("http://{primary_addr}"),
                Some(secret_token.to_owned()),
            )
            .unwrap();
            let uri = client.resolve_endpoint("/v1/healthz").unwrap();
            let raw = client
                .send_raw(Method::GET, uri, None, None, 1024)
                .await
                .unwrap();
            assert_eq!(raw.status.as_u16(), code);

            let err = client
                .get_json::<serde_json::Value>("/v1/healthz", 1024)
                .await
                .unwrap_err();
            let err_msg = err.to_string();
            assert!(err_msg.contains(&code.to_string()), "err={err_msg}");
            assert!(!err_msg.contains(secret_token), "bearer token leaked");
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        target_task.abort();
        assert!(
            !target_hit.load(Ordering::SeqCst),
            "redirect target must never be contacted"
        );
    }
}

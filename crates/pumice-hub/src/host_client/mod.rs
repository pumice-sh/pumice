//! Outbound HTTP/1.1 + rustls client for `pumiced` host calls, proxy forwarding, and JWKS fetch.

mod warm;

pub use warm::{HostHydrateCacheResp, HostRunCommandReq, HostRunCommandResp};

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::ServerName;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use std::io;
use tokio::sync::mpsc;

use crate::proxy_body::{
    StreamChunkRx, StreamProxyBody, StreamingHttpResponse, is_safe_proxy_response_header,
};
use crate::store::HostRecord;
use crate::tunnel::{TunnelRegistry, is_tunnel_endpoint};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const MAX_CONTROL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Raw upstream HTTP response returned to callers or proxy clients.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: StatusCode,
    pub content_type: Option<String>,
    pub body: Bytes,
}

/// Typed `GET /v1/node/status` telemetry payload from `pumiced`.
#[derive(Debug, Clone, Deserialize)]
pub struct DaemonNodeStatus {
    pub node_id: String,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub kvm_available: bool,
    pub assets_valid: bool,
    pub ficlone_supported: bool,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    #[serde(default)]
    pub warm_checkpoints: Vec<DaemonWarmCheckpoint>,
    #[serde(default)]
    pub cache_keys: Vec<String>,
    #[serde(default)]
    pub artifact_store_configured: bool,
}

/// Warm checkpoint summary returned inside [`DaemonNodeStatus`].
#[derive(Debug, Clone, Deserialize)]
pub struct DaemonWarmCheckpoint {
    pub checkpoint_id: String,
    pub warm_spec_hash: String,
}

/// Persistent or cache disk attachment included in [`CreateHostSandboxReq`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct HostSandboxDiskReq {
    pub disk_id: String,
    pub mount_path: String,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

/// Network egress policy included in [`CreateHostSandboxReq`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostSandboxNetworkReq {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_connect: bool,
}

/// Request sent to `pumiced` `POST /v1/sandboxes` or `POST /v1/checkpoints/{id}/fork`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CreateHostSandboxReq {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_size_mib: Option<u64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<HostSandboxNetworkReq>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<HostSandboxDiskReq>,
}

#[derive(Debug, Deserialize)]
struct SandboxEnvelopeResp {
    sandbox: SandboxSummaryResp,
}

#[derive(Debug, Deserialize)]
struct SandboxSummaryResp {
    id: String,
}

/// Request sent to `pumiced` `POST /v1/lease-tokens`.
#[derive(Debug, Clone, Serialize)]
pub struct MintHostLeaseTokenReq {
    pub lease_id: String,
    pub sandbox_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub ttl_secs: u64,
}

/// Minted host lease token response from `pumiced` `POST /v1/lease-tokens`.
#[derive(Clone, Deserialize)]
pub struct MintHostLeaseTokenResp {
    pub token_id: String,
    pub token: String,
}

impl fmt::Debug for MintHostLeaseTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintHostLeaseTokenResp")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Resolve a stored `auth_token_ref` (`env:VAR`, `file:/path`, or inline secret).
///
/// # Errors
/// Returns an error if the env var or file cannot be read or resolves to an empty string.
pub fn resolve_host_auth_token(spec: &str) -> Result<String> {
    let raw = if let Some(var_name) = spec.strip_prefix("env:") {
        std::env::var(var_name)
            .with_context(|| format!("missing host auth env var `{var_name}`"))?
    } else if let Some(path_str) = spec.strip_prefix("file:") {
        fs::read_to_string(Path::new(path_str))
            .with_context(|| format!("failed reading host auth token file `{path_str}`"))?
    } else {
        spec.to_owned()
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("resolved host auth token must not be empty");
    }
    Ok(trimmed.to_owned())
}

/// Reusable async HTTP/1.1 + rustls client for host management and OIDC JWKS fetching.
#[derive(Debug, Clone)]
pub struct HostHttpClient {
    connect_timeout: Duration,
    request_timeout: Duration,
    tunnels: Arc<TunnelRegistry>,
}

impl Default for HostHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HostHttpClient {
    /// Create a client with default connect (10s) and request (120s) timeouts.
    #[must_use]
    pub fn new() -> Self {
        Self::with_tunnels(Arc::new(TunnelRegistry::new()))
    }

    /// Create a client sharing an existing [`TunnelRegistry`].
    #[must_use]
    pub fn with_tunnels(tunnels: Arc<TunnelRegistry>) -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            tunnels,
        }
    }

    /// Access the shared reverse [`TunnelRegistry`].
    #[must_use]
    pub const fn tunnels(&self) -> &Arc<TunnelRegistry> {
        &self.tunnels
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single canonical transport dispatcher supporting direct HTTP(S) and reverse tunnels"
    )]
    pub(super) async fn send_to_host(
        &self,
        host: &HostRecord,
        method: Method,
        path_and_query: &str,
        bearer_override: Option<&str>,
        content_type: Option<&str>,
        body: Option<Bytes>,
        request_timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<RawHttpResponse> {
        let token_owned;
        let bearer = match bearer_override {
            Some(tok) => tok,
            None => {
                token_owned = resolve_host_auth_token(&host.auth_token_ref)?;
                &token_owned
            }
        };

        if is_tunnel_endpoint(&host.endpoint_url) {
            return self
                .tunnels
                .send_request(
                    &host.host_id,
                    method,
                    path_and_query,
                    Some(bearer),
                    content_type,
                    body,
                    request_timeout,
                    max_response_bytes,
                )
                .await;
        }

        let url = join_endpoint(&host.endpoint_url, path_and_query)?;
        send_http_request(
            &url,
            method,
            Some(bearer),
            host.ca_cert_pem.as_deref(),
            content_type,
            body,
            self.connect_timeout,
            request_timeout,
            max_response_bytes,
        )
        .await
    }

    /// Fetch text/JSON from an HTTP(S) URL using system webpki roots.
    ///
    /// # Errors
    /// Returns an error on connection, TLS, timeout, or size-limit failures.
    pub async fn fetch_url(&self, url: &str) -> Result<RawHttpResponse> {
        send_http_request(
            url,
            Method::GET,
            None,
            None,
            None,
            None,
            self.connect_timeout,
            self.request_timeout,
            MAX_CONTROL_RESPONSE_BYTES,
        )
        .await
    }

    /// Poll `GET /v1/node/status` on an enrolled `pumiced` host.
    ///
    /// # Errors
    /// Returns an error if token resolution, transport, or JSON decoding fails.
    pub async fn get_node_status(&self, host: &HostRecord) -> Result<DaemonNodeStatus> {
        let resp = self
            .send_to_host(
                host,
                Method::GET,
                "/v1/node/status",
                None,
                None,
                None,
                Duration::from_secs(15),
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "GET /v1/node/status on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        serde_json::from_slice(&resp.body)
            .with_context(|| format!("decode /v1/node/status from `{}`", host.host_id))
    }

    /// Fork a sandbox from a locally warm checkpoint (`POST /v1/checkpoints/{id}/fork`).
    ///
    /// # Errors
    /// Returns an error on HTTP or decoding failure.
    pub async fn fork_sandbox(
        &self,
        host: &HostRecord,
        checkpoint_id: &str,
        req: &CreateHostSandboxReq,
    ) -> Result<String> {
        let path = format!("/v1/checkpoints/{checkpoint_id}/fork");
        let body = serde_json::to_vec(req)?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                &path,
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "fork sandbox on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let env: SandboxEnvelopeResp = serde_json::from_slice(&resp.body)?;
        Ok(env.sandbox.id)
    }

    /// Create a fresh sandbox on a cold host (`POST /v1/sandboxes`).
    ///
    /// # Errors
    /// Returns an error on HTTP or decoding failure.
    pub async fn create_sandbox(
        &self,
        host: &HostRecord,
        req: &CreateHostSandboxReq,
    ) -> Result<String> {
        let body = serde_json::to_vec(req)?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                "/v1/sandboxes",
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "create sandbox on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let env: SandboxEnvelopeResp = serde_json::from_slice(&resp.body)?;
        Ok(env.sandbox.id)
    }

    /// Delete a sandbox (`DELETE /v1/sandboxes/{id}`) for rollback compensation or expiry cleanup.
    ///
    /// # Errors
    /// Returns an error if the request fails with a non-404 status.
    pub async fn remove_sandbox(&self, host: &HostRecord, sandbox_id: &str) -> Result<()> {
        let resp = self
            .send_to_host(
                host,
                Method::DELETE,
                &format!("/v1/sandboxes/{sandbox_id}"),
                None,
                None,
                None,
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
            bail!(
                "DELETE sandbox `{sandbox_id}` on `{}` failed with HTTP {}",
                host.host_id,
                resp.status
            );
        }
        Ok(())
    }

    /// Mint a lease-scoped bearer token (`POST /v1/lease-tokens`) on `host`.
    ///
    /// # Errors
    /// Returns an error on HTTP or decoding failure.
    pub async fn mint_lease_token(
        &self,
        host: &HostRecord,
        req: &MintHostLeaseTokenReq,
    ) -> Result<MintHostLeaseTokenResp> {
        let body = serde_json::to_vec(req)?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                "/v1/lease-tokens",
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/lease-tokens on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        serde_json::from_slice(&resp.body).context("decode MintLeaseTokenResponseJson")
    }

    /// Revoke a host lease token (`DELETE /v1/lease-tokens/{id}`).
    ///
    /// # Errors
    /// Returns an error on HTTP failure other than `404`.
    pub async fn revoke_lease_token(&self, host: &HostRecord, token_id: &str) -> Result<()> {
        let resp = self
            .send_to_host(
                host,
                Method::DELETE,
                &format!("/v1/lease-tokens/{token_id}"),
                None,
                None,
                None,
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
            bail!(
                "DELETE lease token `{token_id}` on `{}` failed with HTTP {}",
                host.host_id,
                resp.status
            );
        }
        Ok(())
    }

    /// Proxy a validated lease request to `host` preserving streaming responses incrementally.
    ///
    /// # Errors
    /// Returns an error on connection, TLS, or initial-header timeout failures.
    pub async fn forward_proxy_stream(
        &self,
        host: &HostRecord,
        method: Method,
        path_and_query: &str,
        lease_bearer: &str,
        content_type: Option<&str>,
        body: Bytes,
    ) -> Result<StreamingHttpResponse> {
        if is_tunnel_endpoint(&host.endpoint_url) {
            return self
                .tunnels
                .send_request_stream(
                    &host.host_id,
                    method,
                    path_and_query,
                    Some(lease_bearer),
                    content_type,
                    Some(body),
                    self.request_timeout,
                    MAX_PROXY_RESPONSE_BYTES,
                )
                .await;
        }

        let url = join_endpoint(&host.endpoint_url, path_and_query)?;
        send_http_request_stream(
            &url,
            method,
            Some(lease_bearer),
            host.ca_cert_pem.as_deref(),
            content_type,
            Some(body),
            self.connect_timeout,
            self.request_timeout,
            MAX_PROXY_RESPONSE_BYTES,
        )
        .await
    }
}

pub(super) fn join_endpoint(base: &str, suffix: &str) -> Result<String> {
    let trimmed = base.trim_end_matches('/');
    let path = if suffix.starts_with('/') {
        suffix.to_owned()
    } else {
        format!("/{suffix}")
    };
    let uri: Uri = format!("{trimmed}{path}")
        .parse()
        .context("invalid combined host endpoint URI")?;
    Ok(uri.to_string())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-hop transport helper shared across control and proxy paths"
)]
pub(super) async fn send_http_request(
    url: &str,
    method: Method,
    bearer_token: Option<&str>,
    ca_cert_pem: Option<&str>,
    content_type: Option<&str>,
    body: Option<Bytes>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_response_bytes: usize,
) -> Result<RawHttpResponse> {
    let uri: Uri = url
        .parse()
        .with_context(|| format!("invalid URL `{url}`"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("URL `{url}` missing scheme"))?;
    if scheme != "http" && scheme != "https" {
        bail!("unsupported URL scheme `{scheme}`");
    }
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("URL `{url}` missing authority"))?;
    if authority.as_str().contains('@') {
        bail!("URL `{url}` must not embed credentials");
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        bail!("URL `{url}` has an empty host");
    }
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = authority.port_u16().unwrap_or(default_port);
    let authority_str = authority.as_str().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, authority_str.as_str())
        .header(ACCEPT, "*/*");
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    if let Some(tok) = bearer_token {
        let hdr = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|_| anyhow!("bearer token contains invalid header characters"))?;
        builder = builder.header(AUTHORIZATION, hdr);
    }

    let req = builder
        .body(Full::new(body.unwrap_or_default()))
        .context("build HTTP request")?;

    let stream = connect_stream(scheme, &host, port, ca_cert_pem, connect_timeout).await?;
    let (mut sender, conn) = timeout(connect_timeout, http1::handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| anyhow!("HTTP/1.1 handshake with {authority_str} timed out"))?
        .with_context(|| format!("HTTP/1.1 handshake with {authority_str} failed"))?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let fut = async {
        let resp = sender
            .send_request(req)
            .await
            .with_context(|| format!("HTTP request to {authority_str} failed"))?;
        let status = resp.status();
        let resp_ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        if let Some(declared) = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            && declared > max_response_bytes
        {
            bail!("upstream response length {declared} exceeds {max_response_bytes} bytes");
        }

        let mut body_stream = resp.into_body();
        let mut collected = Vec::new();
        while let Some(frame_res) = body_stream.frame().await {
            let frame = frame_res.context("reading upstream response body")?;
            if let Some(chunk) = frame.data_ref() {
                if collected.len().saturating_add(chunk.len()) > max_response_bytes {
                    bail!("upstream response exceeded {max_response_bytes} bytes");
                }
                collected.extend_from_slice(chunk);
            }
        }
        Ok(RawHttpResponse {
            status,
            content_type: resp_ct,
            body: Bytes::from(collected),
        })
    };

    let res = timeout(request_timeout, fut)
        .await
        .map_err(|_| anyhow!("HTTP request to {authority_str} timed out"))?;
    conn_task.abort();
    res
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-hop streaming transport helper shared across proxy paths"
)]
async fn send_http_request_stream(
    url: &str,
    method: Method,
    bearer_token: Option<&str>,
    ca_cert_pem: Option<&str>,
    content_type: Option<&str>,
    body: Option<Bytes>,
    connect_timeout: Duration,
    header_timeout: Duration,
    max_response_bytes: usize,
) -> Result<StreamingHttpResponse> {
    let uri: Uri = url
        .parse()
        .with_context(|| format!("invalid URL `{url}`"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| anyhow!("URL `{url}` missing scheme"))?;
    if scheme != "http" && scheme != "https" {
        bail!("unsupported URL scheme `{scheme}`");
    }
    let authority = uri
        .authority()
        .ok_or_else(|| anyhow!("URL `{url}` missing authority"))?;
    if authority.as_str().contains('@') {
        bail!("URL `{url}` must not embed credentials");
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        bail!("URL `{url}` has an empty host");
    }
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = authority.port_u16().unwrap_or(default_port);
    let authority_str = authority.as_str().to_owned();
    let path_and_query = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, authority_str.as_str())
        .header(ACCEPT, "*/*");
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    if let Some(tok) = bearer_token {
        let hdr = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|_| anyhow!("bearer token contains invalid header characters"))?;
        builder = builder.header(AUTHORIZATION, hdr);
    }
    let req = builder
        .body(Full::new(body.unwrap_or_default()))
        .context("build HTTP request")?;

    let stream = connect_stream(scheme, &host, port, ca_cert_pem, connect_timeout).await?;
    let (mut sender, conn) = timeout(connect_timeout, http1::handshake(TokioIo::new(stream)))
        .await
        .map_err(|_| anyhow!("HTTP/1.1 handshake with {authority_str} timed out"))?
        .with_context(|| format!("HTTP/1.1 handshake with {authority_str} failed"))?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let conn_abort = conn_task.abort_handle();

    let resp = match timeout(header_timeout, sender.send_request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            conn_abort.abort();
            return Err(err).with_context(|| format!("HTTP request to {authority_str} failed"));
        }
        Err(_) => {
            conn_abort.abort();
            bail!("HTTP request to {authority_str} timed out waiting for response headers");
        }
    };

    let status = resp.status();
    let declared_len = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    if let Some(declared) = declared_len
        && usize::try_from(declared).is_ok_and(|n| n > max_response_bytes)
    {
        conn_abort.abort();
        bail!("upstream response length {declared} exceeds {max_response_bytes} bytes");
    }

    let mut headers = Vec::new();
    for (name, val) in resp.headers() {
        if is_safe_proxy_response_header(name.as_str())
            && let Ok(s) = val.to_str()
        {
            headers.push((name.as_str().to_owned(), s.to_owned()));
        }
    }

    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, io::Error>>(32);
    let mut body_stream = resp.into_body();
    let conn_abort_pump = conn_abort.clone();
    let pump_task = tokio::spawn(async move {
        let _sender = sender;
        let mut total = 0_usize;
        while let Some(frame_res) = body_stream.frame().await {
            match frame_res {
                Ok(frame) => {
                    if let Some(chunk) = frame.data_ref() {
                        total = total.saturating_add(chunk.len());
                        if total > max_response_bytes {
                            let _ = tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "upstream response exceeded {max_response_bytes} bytes"
                                    ),
                                )))
                                .await;
                            break;
                        }
                        if !chunk.is_empty() && tx.send(Ok(chunk.clone())).await.is_err() {
                            break;
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(io::Error::other(err))).await;
                    break;
                }
            }
        }
        conn_abort_pump.abort();
    });
    let pump_abort = pump_task.abort_handle();
    let on_cancel: Box<dyn FnOnce() + Send> = Box::new(move || {
        pump_abort.abort();
        conn_abort.abort();
    });
    let body =
        StreamProxyBody::new(StreamChunkRx::Bounded(rx), declared_len, on_cancel).into_axum_body();
    Ok(StreamingHttpResponse {
        status,
        headers,
        body,
    })
}

async fn connect_stream(
    scheme: &str,
    host: &str,
    port: u16,
    ca_cert_pem: Option<&str>,
    connect_timeout: Duration,
) -> Result<Pin<Box<dyn AsyncStream>>> {
    let tcp = timeout(connect_timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("TCP connect to {host}:{port} timed out"))?
        .with_context(|| format!("TCP connect to {host}:{port} failed"))?;

    if scheme == "https" {
        let tls_cfg = build_tls_config(ca_cert_pem)?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| anyhow!("invalid TLS server name `{host}`"))?;
        let connector = TlsConnector::from(tls_cfg);
        let tls = timeout(connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake with {host}:{port} timed out"))?
            .with_context(|| format!("TLS handshake with {host}:{port} failed"))?;
        Ok(Box::pin(tls))
    } else {
        Ok(Box::pin(tcp))
    }
}

fn build_tls_config(ca_cert_pem: Option<&str>) -> Result<Arc<ClientConfig>> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem_str) = ca_cert_pem {
        let mut count = 0_usize;
        for item in CertificateDer::pem_slice_iter(pem_str.as_bytes()) {
            let cert = item.context("invalid PEM certificate in host ca_cert_pem")?;
            root_store
                .add(cert)
                .map_err(|e| anyhow!("invalid X.509 CA cert: {e}"))?;
            count += 1;
        }
        if count == 0 {
            bail!("host ca_cert_pem contained no CERTIFICATE PEM blocks");
        }
    }
    let provider = Arc::new(default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("init TLS versions: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_inline_and_file_host_tokens_and_rejects_empty() {
        assert_eq!(resolve_host_auth_token("raw-tok").unwrap(), "raw-tok");
        let _ = resolve_host_auth_token("   ").unwrap_err();

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tok");
        fs::write(&path, "file-secret-token\n").unwrap();
        let ref_str = format!("file:{}", path.display());
        assert_eq!(
            resolve_host_auth_token(&ref_str).unwrap(),
            "file-secret-token"
        );
    }
}

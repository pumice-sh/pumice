//! Outbound HTTP/1.1 + rustls client for `pumiced` host calls, proxy forwarding, and JWKS fetch.

mod warm;

pub use warm::{HostHydrateCacheResp, HostRunCommandReq, HostRunCommandResp};

use std::fs;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
pub use pumice_api::{
    CreateHostSandboxReq, HostSandboxDiskReq, HostSandboxNetworkReq, MintHostLeaseTokenReq,
    MintHostLeaseTokenResp, NodeStatusResponse as DaemonNodeStatus,
    WarmCheckpointSummary as DaemonWarmCheckpoint,
};
pub use pumice_http::HttpResponse as RawHttpResponse;
use pumice_http::{
    BoxedStream, HttpRequestOptions, build_tls_client_config_from_pem,
    connect_stream as dial_stream, send_http1_request,
};
use serde::Deserialize;
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::proxy_body::{
    StreamChunkRx, StreamProxyBody, StreamingHttpResponse, is_safe_proxy_response_header,
};
use crate::store::HostRecord;
use crate::tunnel::{TunnelRegistry, is_tunnel_endpoint};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const MAX_CONTROL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_PROXY_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct SandboxEnvelopeResp {
    sandbox: SandboxSummaryResp,
}

#[derive(Debug, Deserialize)]
struct SandboxSummaryResp {
    id: String,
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

    let stream = connect_stream(scheme, &host, port, ca_cert_pem, connect_timeout).await?;
    send_http1_request(
        stream,
        HttpRequestOptions {
            method,
            authority: &authority_str,
            path_and_query,
            accept: "*/*",
            content_type,
            bearer_token,
            body,
            connect_timeout,
            request_timeout,
            max_response_bytes,
        },
    )
    .await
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
) -> Result<BoxedStream> {
    let use_tls = scheme == "https";
    let tls_cfg = if use_tls {
        Some(build_tls_client_config_from_pem(ca_cert_pem, true)?)
    } else {
        None
    };
    dial_stream(host, port, use_tls, tls_cfg, connect_timeout).await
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

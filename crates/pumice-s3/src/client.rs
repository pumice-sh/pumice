//! Async path-style S3/R2 HTTP+TLS client with streaming file transfer and bounded retries.

use std::fmt;
use std::fs::{self, File as StdFile};
use std::io::{self, Read as _};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, ETAG, HOST};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

use crate::sigv4::{SigV4Credentials, hex_encode, sha256_hex, sign_request, uri_encode};

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ATTEMPTS: usize = 3;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const STREAM_CHANNEL_CAPACITY: usize = 4;

trait S3Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> S3Stream for T {}

struct StreamedBody {
    rx: mpsc::Receiver<Result<Frame<Bytes>, io::Error>>,
    total_len: u64,
}

impl Body for StreamedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.total_len)
    }
}

/// Metadata returned for an existing S3/R2 object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size_bytes: u64,
    pub etag: Option<String>,
    pub sha256: Option<String>,
}

/// Validated S3/R2 endpoint and credential configuration.
#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: Option<String>,
    pub credentials: SigV4Credentials,
    pub ca_cert_pem: Option<String>,
    pub allow_http: bool,
    pub timeout: Duration,
}

impl S3Config {
    /// Validate S3 endpoint, bucket, region, and TLS constraints.
    ///
    /// # Errors
    /// Returns an error if endpoint/bucket/region are malformed or plain `http://` is used on
    /// non-loopback hosts without `allow_http = true`.
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
        prefix: Option<String>,
        credentials: SigV4Credentials,
        ca_cert_pem: Option<String>,
        allow_http: bool,
    ) -> Result<Self> {
        let endpoint = endpoint.into().trim().trim_end_matches('/').to_owned();
        let bucket = bucket.into().trim().trim_matches('/').to_owned();
        let region = region.into().trim().to_owned();
        if endpoint.is_empty() || bucket.is_empty() || region.is_empty() {
            bail!("S3 endpoint, bucket, and region must be non-empty");
        }
        if bucket.contains('/') || bucket == "." || bucket == ".." {
            bail!("invalid S3 bucket name '{bucket}'");
        }
        let uri: Uri = endpoint
            .parse()
            .with_context(|| format!("invalid S3 endpoint URL '{endpoint}'"))?;
        let scheme = uri.scheme_str().unwrap_or("");
        let host = uri
            .host()
            .ok_or_else(|| anyhow!("missing host in S3 endpoint '{endpoint}'"))?;
        match scheme {
            "https" => {}
            "http" => {
                let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1" | "[::1]");
                if !is_loopback && !allow_http {
                    bail!(
                        "plain HTTP S3 endpoint '{endpoint}' rejected for non-loopback host without allow_http"
                    );
                }
            }
            other => bail!("unsupported S3 endpoint scheme '{other}' (expected https or http)"),
        }
        let prefix = prefix
            .map(|p| p.trim().trim_matches('/').to_owned())
            .filter(|p| !p.is_empty());
        Ok(Self {
            endpoint,
            bucket,
            region,
            prefix,
            credentials,
            ca_cert_pem,
            allow_http,
            timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("credentials", &self.credentials)
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("allow_http", &self.allow_http)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Path-style SigV4 S3/R2 client.
#[derive(Clone, Debug)]
pub struct S3Client {
    inner: Arc<S3ClientInner>,
}

struct S3ClientInner {
    config: S3Config,
    endpoint_uri: Uri,
    host_header: String,
    tls: TlsConnector,
}

impl fmt::Debug for S3ClientInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3ClientInner")
            .field("config", &self.config)
            .field("host_header", &self.host_header)
            .finish()
    }
}

impl S3Client {
    /// Construct a validated path-style [`S3Client`].
    ///
    /// # Errors
    /// Returns an error if the endpoint URI or CA PEM bundle is invalid.
    pub fn new(config: S3Config) -> Result<Self> {
        let endpoint_uri: Uri = config
            .endpoint
            .parse()
            .with_context(|| format!("invalid S3 endpoint URI '{}'", config.endpoint))?;
        let authority = endpoint_uri
            .authority()
            .ok_or_else(|| anyhow!("missing authority in S3 endpoint"))?
            .as_str()
            .to_owned();
        let tls = build_tls_connector(config.ca_cert_pem.as_deref())?;
        Ok(Self {
            inner: Arc::new(S3ClientInner {
                config,
                endpoint_uri,
                host_header: authority,
                tls,
            }),
        })
    }

    fn object_path(&self, key: &str) -> Result<String> {
        let trimmed = key.trim().trim_start_matches('/');
        if trimmed.is_empty() {
            bail!("S3 object key must be non-empty");
        }
        if trimmed
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            bail!("unsafe S3 object key '{key}'");
        }
        let base_path = self.inner.endpoint_uri.path().trim_end_matches('/');
        let key_part = match self.inner.config.prefix {
            Some(ref prefix) => format!("{prefix}/{trimmed}"),
            None => trimmed.to_owned(),
        };
        let raw_path = format!("{base_path}/{}/{}", self.inner.config.bucket, key_part);
        Ok(uri_encode(&raw_path, false))
    }

    /// Issue a `HEAD` request to inspect object metadata without downloading its body.
    ///
    /// Returns `Ok(None)` when the object does not exist (`404 Not Found`).
    ///
    /// # Errors
    /// Returns an error on auth/permission failure, transport failure, or invalid metadata.
    pub async fn head_object(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let path = self.object_path(key)?;
        let empty_hash = sha256_hex(&[]);
        let resp = self
            .send_with_retry(&Method::HEAD, &path, None, &empty_hash, || {
                Ok((BoxBodyLike::Full(Bytes::new()), 0))
            })
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure_success(&resp, "HEAD", key).await?;
        Ok(Some(extract_meta(&resp, None)))
    }

    /// Fetch an object's entire body in memory up to `max_bytes`.
    ///
    /// Returns `Ok(None)` when the object does not exist (`404 Not Found`).
    ///
    /// # Errors
    /// Returns an error if the object exceeds `max_bytes` or the request fails.
    pub async fn get_object(&self, key: &str, max_bytes: usize) -> Result<Option<Bytes>> {
        let path = self.object_path(key)?;
        let empty_hash = sha256_hex(&[]);
        let resp = self
            .send_with_retry(&Method::GET, &path, None, &empty_hash, || {
                Ok((BoxBodyLike::Full(Bytes::new()), 0))
            })
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = ensure_success_owned(resp, "GET", key).await?;
        if let Some(len) = content_length(&resp)
            && usize::try_from(len).is_ok_and(|n| n > max_bytes)
        {
            bail!("S3 object '{key}' size {len} exceeds {max_bytes} byte limit");
        }
        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.context("reading S3 GET response frame")?;
            if let Some(chunk) = frame.data_ref() {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    bail!("S3 object '{key}' exceeds {max_bytes} byte limit");
                }
                out.extend_from_slice(chunk);
            }
        }
        Ok(Some(Bytes::from(out)))
    }

    /// Stream an object directly to `dst_path`, enforcing `max_bytes` during transfer.
    ///
    /// Returns `Ok(None)` when the object does not exist (`404 Not Found`).
    ///
    /// # Errors
    /// Returns an error if the object exceeds `max_bytes` or disk/network I/O fails.
    pub async fn get_object_to_file(
        &self,
        key: &str,
        dst_path: &Path,
        max_bytes: u64,
    ) -> Result<Option<ObjectMeta>> {
        let path = self.object_path(key)?;
        let empty_hash = sha256_hex(&[]);
        let resp = self
            .send_with_retry(&Method::GET, &path, None, &empty_hash, || {
                Ok((BoxBodyLike::Full(Bytes::new()), 0))
            })
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = ensure_success_owned(resp, "GET", key).await?;
        let etag = header_str(&resp, &ETAG);
        if let Some(len) = content_length(&resp)
            && len > max_bytes
        {
            bail!("S3 object '{key}' size {len} exceeds {max_bytes} byte limit");
        }

        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(dst_path)
            .await
            .with_context(|| format!("opening {} for S3 download", dst_path.display()))?;
        let mut body = resp.into_body();
        let mut written: u64 = 0;
        let mut hasher = DigestContext::new(&SHA256);

        while let Some(frame_res) = body.frame().await {
            let frame = frame_res.context("reading S3 download stream")?;
            if let Some(chunk) = frame.data_ref() {
                written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if written > max_bytes {
                    drop(file);
                    let _ = tokio::fs::remove_file(dst_path).await;
                    bail!("S3 object '{key}' exceeds {max_bytes} byte limit");
                }
                hasher.update(chunk);
                file.write_all(chunk)
                    .await
                    .with_context(|| format!("writing {}", dst_path.display()))?;
            }
        }
        file.flush().await?;
        file.sync_all().await?;

        Ok(Some(ObjectMeta {
            size_bytes: written,
            etag,
            sha256: Some(hex_encode(hasher.finish().as_ref())),
        }))
    }

    /// Upload an in-memory object via signed `PUT` (`x-amz-content-sha256` verified).
    ///
    /// # Errors
    /// Returns an error on signing, transport, or non-2xx HTTP responses.
    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        content_type: &str,
    ) -> Result<ObjectMeta> {
        let path = self.object_path(key)?;
        let payload_hash = sha256_hex(&body);
        let size_bytes = u64::try_from(body.len()).unwrap_or(u64::MAX);
        let resp = self
            .send_with_retry(
                &Method::PUT,
                &path,
                Some(content_type),
                &payload_hash,
                || Ok((BoxBodyLike::Full(body.clone()), size_bytes)),
            )
            .await?;
        let resp = ensure_success_owned(resp, "PUT", key).await?;
        Ok(ObjectMeta {
            size_bytes,
            etag: header_str(&resp, &ETAG),
            sha256: Some(payload_hash),
        })
    }

    /// Upload a local regular file via constant-memory streaming `PUT`.
    ///
    /// # Errors
    /// Returns an error if reading `src_path`, hashing, or uploading fails.
    pub async fn put_object_from_file(
        &self,
        key: &str,
        src_path: &Path,
        content_type: &str,
    ) -> Result<ObjectMeta> {
        let path = self.object_path(key)?;
        let src_owned = src_path.to_path_buf();
        let (size_bytes, payload_hash) =
            tokio::task::spawn_blocking(move || hash_file_sync(&src_owned))
                .await
                .context("hashing upload file task panicked")??;

        let src_ref = src_path.to_path_buf();
        let resp = self
            .send_with_retry(
                &Method::PUT,
                &path,
                Some(content_type),
                &payload_hash,
                || {
                    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                    let src_task = src_ref.clone();
                    tokio::spawn(async move {
                        if let Err(err) = stream_file_chunks(&src_task, &tx).await {
                            let _ = tx.send(Err(err)).await;
                        }
                    });
                    Ok((
                        BoxBodyLike::Stream(StreamedBody {
                            rx,
                            total_len: size_bytes,
                        }),
                        size_bytes,
                    ))
                },
            )
            .await?;
        let resp = ensure_success_owned(resp, "PUT", key).await?;
        Ok(ObjectMeta {
            size_bytes,
            etag: header_str(&resp, &ETAG),
            sha256: Some(payload_hash),
        })
    }

    /// Delete an S3/R2 object. Returns `Ok(false)` on `404`, `Ok(true)` on `200`/`204`.
    ///
    /// # Errors
    /// Returns an error on transport or authorization failure.
    pub async fn delete_object(&self, key: &str) -> Result<bool> {
        let path = self.object_path(key)?;
        let empty_hash = sha256_hex(&[]);
        let resp = self
            .send_with_retry(&Method::DELETE, &path, None, &empty_hash, || {
                Ok((BoxBodyLike::Full(Bytes::new()), 0))
            })
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        ensure_success(&resp, "DELETE", key).await?;
        Ok(true)
    }

    async fn send_with_retry<F>(
        &self,
        method: &Method,
        path: &str,
        content_type: Option<&str>,
        payload_sha256_hex: &str,
        mut make_body: F,
    ) -> Result<Response<Incoming>>
    where
        F: FnMut() -> Result<(BoxBodyLike, u64)>,
    {
        let mut last_err: Option<anyhow::Error> = None;
        for attempt in 1..=MAX_ATTEMPTS {
            let (body, content_len) = make_body()?;
            let res = self
                .send_once(
                    method,
                    path,
                    content_type,
                    payload_sha256_hex,
                    body,
                    content_len,
                )
                .await;
            match res {
                Ok(resp) if !resp.status().is_server_error() || attempt == MAX_ATTEMPTS => {
                    return Ok(resp);
                }
                Ok(resp) => {
                    last_err = Some(anyhow!("S3 returned transient HTTP {}", resp.status()));
                }
                Err(err) => {
                    if attempt == MAX_ATTEMPTS {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }
            sleep(Duration::from_millis(
                50_u64.saturating_mul(u64::try_from(attempt).unwrap_or(1)),
            ))
            .await;
        }
        Err(last_err.unwrap_or_else(|| anyhow!("S3 request failed after retries")))
    }

    async fn send_once(
        &self,
        method: &Method,
        path: &str,
        content_type: Option<&str>,
        payload_sha256_hex: &str,
        body: BoxBodyLike,
        content_len: u64,
    ) -> Result<Response<Incoming>> {
        let stream = connect_stream(&self.inner.endpoint_uri, &self.inner.tls).await?;
        let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
            .await
            .context("HTTP/1.1 handshake with S3 endpoint failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let signed = sign_request(
            &self.inner.config.credentials,
            &self.inner.config.region,
            "s3",
            method.as_str(),
            &self.inner.host_header,
            path,
            "",
            payload_sha256_hex,
            None,
        )?;

        let mut req = Request::builder()
            .method(method.clone())
            .uri(path)
            .body(body)
            .context("build S3 HTTP request")?;
        req.headers_mut().insert(
            HOST,
            HeaderValue::from_str(&self.inner.host_header).context("invalid Host header")?,
        );
        req.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&content_len.to_string()).context("invalid Content-Length")?,
        );
        if let Some(ct) = content_type {
            req.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_str(ct).context("invalid Content-Type")?,
            );
        }
        for (name, val) in signed {
            let hdr_name = HeaderName::from_bytes(name.as_bytes())?;
            let hdr_val = HeaderValue::from_str(&val)?;
            req.headers_mut().insert(hdr_name, hdr_val);
        }

        timeout(self.inner.config.timeout, sender.send_request(req))
            .await
            .context("S3 HTTP request timed out")?
            .context("S3 HTTP request failed")
    }
}

enum BoxBodyLike {
    Full(Bytes),
    Stream(StreamedBody),
}

impl Body for BoxBodyLike {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(b) => {
                if b.is_empty() {
                    Poll::Ready(None)
                } else {
                    let bytes = std::mem::take(b);
                    Poll::Ready(Some(Ok(Frame::data(bytes))))
                }
            }
            Self::Stream(s) => Pin::new(s).poll_frame(cx),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Full(b) => SizeHint::with_exact(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            Self::Stream(s) => s.size_hint(),
        }
    }
}

fn hash_file_sync(path: &Path) -> Result<(u64, String)> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut file = StdFile::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut ctx = DigestContext::new(&SHA256);
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        ctx.update(&buf[..n]);
    }
    Ok((total, hex_encode(ctx.finish().as_ref())))
}

async fn stream_file_chunks(
    path: &Path,
    tx: &mpsc::Sender<Result<Frame<Bytes>, io::Error>>,
) -> Result<(), io::Error> {
    let mut file = File::open(path).await?;
    let mut buf = vec![0_u8; STREAM_CHUNK_BYTES];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if tx
            .send(Ok(Frame::data(Bytes::copy_from_slice(&buf[..n]))))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

fn build_tls_connector(ca_cert_pem: Option<&str>) -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_cert_pem {
        let mut added = 0_usize;
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let der = cert.context("parse custom S3 CA PEM certificate")?;
            roots.add(der).context("add custom S3 CA certificate")?;
            added += 1;
        }
        if added == 0 {
            bail!("S3 CA PEM bundle contained no certificates");
        }
    }
    let cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("configure S3 TLS versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn connect_stream(uri: &Uri, tls: &TlsConnector) -> Result<Pin<Box<dyn S3Stream>>> {
    let scheme = uri.scheme_str().unwrap_or("");
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("missing host in S3 URI"))?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);

    let tcp = timeout(DEFAULT_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .with_context(|| format!("connect timeout to {host}:{port}"))?
        .with_context(|| format!("connect failed to {host}:{port}"))?;

    if scheme == "https" {
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| anyhow!("invalid S3 TLS server name '{host}'"))?;
        let tls_stream = timeout(DEFAULT_CONNECT_TIMEOUT, tls.connect(server_name, tcp))
            .await
            .with_context(|| format!("TLS handshake timeout with {host}:{port}"))?
            .with_context(|| format!("TLS handshake failed with {host}:{port}"))?;
        Ok(Box::pin(tls_stream))
    } else {
        Ok(Box::pin(tcp))
    }
}

fn header_str(resp: &Response<Incoming>, name: &HeaderName) -> Option<String> {
    resp.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
}

fn content_length(resp: &Response<Incoming>) -> Option<u64> {
    resp.headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn extract_meta(resp: &Response<Incoming>, sha256: Option<String>) -> ObjectMeta {
    ObjectMeta {
        size_bytes: content_length(resp).unwrap_or(0),
        etag: header_str(resp, &ETAG),
        sha256,
    }
}

async fn ensure_success(resp: &Response<Incoming>, op: &str, key: &str) -> Result<()> {
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    bail!("S3 {op} '{key}' failed with HTTP {status}")
}

async fn ensure_success_owned(
    resp: Response<Incoming>,
    op: &str,
    key: &str,
) -> Result<Response<Incoming>> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let msg = String::from_utf8_lossy(&body);
    bail!("S3 {op} '{key}' failed with HTTP {status}: {msg}")
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::HeaderMap;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::*;

    #[derive(Clone, Default)]
    struct MockS3 {
        objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        get_calls: Arc<AtomicUsize>,
    }

    async fn mock_handler(
        State(st): State<MockS3>,
        AxumPath((bucket, key)): AxumPath<(String, String)>,
        method: Method,
        headers: HeaderMap,
        body: Bytes,
    ) -> impl IntoResponse {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/") {
            return (StatusCode::FORBIDDEN, Vec::new()).into_response();
        }
        let full = format!("{bucket}/{key}");
        match method {
            Method::PUT => {
                let sha_hdr = headers
                    .get("x-amz-content-sha256")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(sha_hdr, sha256_hex(&body));
                st.objects.lock().unwrap().insert(full, body.to_vec());
                (StatusCode::OK, [(ETAG, "\"etag-ok\"")], Vec::new()).into_response()
            }
            Method::HEAD => {
                let guard = st.objects.lock().unwrap();
                match guard.get(&full) {
                    Some(v) => (
                        StatusCode::OK,
                        [(CONTENT_LENGTH, v.len().to_string())],
                        Vec::new(),
                    )
                        .into_response(),
                    None => (StatusCode::NOT_FOUND, Vec::new()).into_response(),
                }
            }
            Method::GET => {
                let n = st.get_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    return (StatusCode::SERVICE_UNAVAILABLE, b"transient 503".to_vec())
                        .into_response();
                }
                let guard = st.objects.lock().unwrap();
                match guard.get(&full) {
                    Some(v) => (StatusCode::OK, v.clone()).into_response(),
                    None => (StatusCode::NOT_FOUND, Vec::new()).into_response(),
                }
            }
            Method::DELETE => {
                let removed = st.objects.lock().unwrap().remove(&full).is_some();
                if removed {
                    (StatusCode::NO_CONTENT, Vec::new()).into_response()
                } else {
                    (StatusCode::NOT_FOUND, Vec::new()).into_response()
                }
            }
            _ => (StatusCode::METHOD_NOT_ALLOWED, Vec::new()).into_response(),
        }
    }

    #[tokio::test]
    async fn client_put_head_get_stream_retry_and_security_guards() {
        let creds = SigV4Credentials::new("AKIDTEST", "SECRET", None).unwrap();
        let _ = S3Config::new(
            "http://s3.example.com",
            "bkt",
            "us-east-1",
            None,
            creds.clone(),
            None,
            false,
        )
        .unwrap_err();

        let st = MockS3::default();
        let app = Router::new()
            .route(
                "/{bucket}/{*key}",
                get(mock_handler)
                    .put(mock_handler)
                    .head(mock_handler)
                    .delete(mock_handler),
            )
            .with_state(st.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = S3Config::new(
            format!("http://{addr}"),
            "pumice-artifacts",
            "auto",
            Some("fleet-a".to_owned()),
            creds,
            None,
            false,
        )
        .unwrap();
        let client = S3Client::new(cfg).unwrap();

        assert!(client.head_object("missing.bin").await.unwrap().is_none());

        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("upload.bin");
        let payload = vec![0x42_u8; 192 * 1024];
        tokio::fs::write(&src, &payload).await.unwrap();

        let put_meta = client
            .put_object_from_file("caches/v1/rust-main.img.gz", &src, "application/gzip")
            .await
            .unwrap();
        assert_eq!(put_meta.size_bytes, payload.len() as u64);

        let head_meta = client
            .head_object("caches/v1/rust-main.img.gz")
            .await
            .unwrap()
            .expect("head exists");
        assert_eq!(head_meta.size_bytes, payload.len() as u64);

        let dst = tmp.path().join("download.bin");
        let dl_meta = client
            .get_object_to_file("caches/v1/rust-main.img.gz", &dst, 1024 * 1024)
            .await
            .unwrap()
            .expect("downloaded");
        assert_eq!(dl_meta.sha256.as_deref(), put_meta.sha256.as_deref());
        assert_eq!(tokio::fs::read(&dst).await.unwrap(), payload);

        let _ = client
            .get_object("caches/v1/rust-main.img.gz", 1024)
            .await
            .unwrap_err();
        assert!(
            client
                .delete_object("caches/v1/rust-main.img.gz")
                .await
                .unwrap()
        );
        assert!(
            !client
                .delete_object("caches/v1/rust-main.img.gz")
                .await
                .unwrap()
        );
    }
}

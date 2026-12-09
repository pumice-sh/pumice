use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use super::{DaemonMetrics, PROMETHEUS_CONTENT_TYPE};
use crate::sandbox::SandboxManager;

const MAX_HTTP_REQUEST_BYTES: usize = 8 * 1024;
const HTTP_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_SCRAPES: usize = 64;

/// Validate that a metrics bind address is loopback-bound (`127.0.0.1` or `::1`).
///
/// # Errors
/// Returns an error if `addr` is not a loopback IP address.
pub fn validate_metrics_addr(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!(
            "--metrics-addr must be loopback-bound (127.0.0.1 or ::1) for read-only local \
             exposure, got {addr}"
        );
    }
    Ok(())
}

/// Read-only localhost HTTP server exposing Prometheus `/metrics` text format.
#[derive(Debug)]
pub struct MetricsServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    manager: Option<Arc<SandboxManager>>,
    metrics: DaemonMetrics,
}

impl MetricsServer {
    /// Bind a read-only Prometheus metrics HTTP listener on `addr` (must be loopback).
    ///
    /// # Errors
    /// Returns an error if `addr` is non-loopback or binding fails.
    pub async fn bind(
        addr: SocketAddr,
        manager: Option<Arc<SandboxManager>>,
        metrics: DaemonMetrics,
    ) -> Result<Self> {
        validate_metrics_addr(addr)?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind metrics HTTP listener on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("failed to query bound metrics listener address")?;
        Ok(Self {
            listener,
            local_addr,
            manager,
            metrics,
        })
    }

    /// Return the actual bound socket address (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serve read-only HTTP `/metrics` and `/healthz` requests until `shutdown` resolves.
    pub async fn serve_with_shutdown<F>(self, shutdown: F) -> Result<()>
    where
        F: Future<Output = ()> + Send,
    {
        let MetricsServer {
            listener,
            local_addr,
            manager,
            metrics,
        } = self;

        info!(addr = %local_addr, "pumiced metrics HTTP listener serving read-only /metrics");
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                () = &mut shutdown => {
                    info!(addr = %local_addr, "pumiced metrics HTTP listener shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                debug!("metrics HTTP concurrency limit reached; dropping connection");
                                drop(stream);
                                continue;
                            };
                            let mgr = manager.clone();
                            let reg = metrics.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(err) = handle_http_connection(stream, mgr.as_deref(), &reg).await {
                                    debug!(error = %err, "metrics HTTP connection closed with error");
                                }
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "metrics HTTP accept failed");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_http_connection(
    mut stream: TcpStream,
    manager: Option<&SandboxManager>,
    metrics: &DaemonMetrics,
) -> Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let read_result = tokio::time::timeout(HTTP_READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_HTTP_REQUEST_BYTES {
                bail!("HTTP request header exceeds {MAX_HTTP_REQUEST_BYTES} bytes");
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n") {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                b"bad request\n",
                false,
                None,
            )
            .await?;
            return Err(err);
        }
        Err(_) => {
            write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                b"request timeout\n",
                false,
                None,
            )
            .await?;
            return Ok(());
        }
    }

    let raw_req = String::from_utf8_lossy(&buf);
    let Some(request_line) = raw_req.lines().next() else {
        return Ok(());
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(raw_target), Some(version)) =
        (parts.next(), parts.next(), parts.next())
    else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            b"malformed request line\n",
            false,
            None,
        )
        .await?;
        return Ok(());
    };
    if !version.starts_with("HTTP/1.") {
        write_http_response(
            &mut stream,
            "505 HTTP Version Not Supported",
            "text/plain; charset=utf-8",
            b"unsupported HTTP version\n",
            false,
            None,
        )
        .await?;
        return Ok(());
    }

    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        _ => {
            write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain; charset=utf-8",
                b"method not allowed; read-only endpoint supports GET and HEAD\n",
                false,
                Some("Allow: GET, HEAD\r\n"),
            )
            .await?;
            return Ok(());
        }
    };

    let path = raw_target.split('?').next().unwrap_or(raw_target);
    match path {
        "/metrics" => {
            let body = metrics.render_prometheus(manager).await;
            write_http_response(
                &mut stream,
                "200 OK",
                PROMETHEUS_CONTENT_TYPE,
                body.as_bytes(),
                head_only,
                None,
            )
            .await?;
        }
        "/healthz" => {
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                head_only,
                None,
            )
            .await?;
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
                None,
            )
            .await?;
        }
    }

    Ok(())
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: Option<&str>,
) -> Result<()> {
    let extra = extra_headers.unwrap_or("");
    let headers = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         {extra}\r\n",
        body.len()
    );
    stream.write_all(headers.as_bytes()).await?;
    if !head_only && !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

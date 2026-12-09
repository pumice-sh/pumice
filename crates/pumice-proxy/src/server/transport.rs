use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;

use crate::audit::AuditDecision;
use crate::resolver::resolve_and_validate;
use crate::sandbox::SandboxProfile;

use super::ProxyState;
use super::http_parse::{text_response, validation_error_response};

pub(super) async fn dial_upstream_stream(
    state: &ProxyState,
    profile: &SandboxProfile,
    method: &Method,
    host: &str,
    port: u16,
    use_tls: bool,
) -> Result<UpstreamStream, Box<Response<Full<Bytes>>>> {
    let validated_addrs =
        resolve_and_validate(state.resolver.as_ref(), profile.policy(), host, port)
            .await
            .map_err(|err| Box::new(validation_error_response(state, method, host, port, err)))?;

    let (tcp_stream, _connected_addr) =
        match connect_pinned(&validated_addrs, state.limits.connect_timeout).await {
            Ok(pair) => pair,
            Err(reason) => {
                state
                    .metrics
                    .upstream_errors
                    .fetch_add(1, Ordering::Relaxed);
                state.record_audit(method, host, port, AuditDecision::UpstreamError { reason });
                return Err(Box::new(text_response(
                    StatusCode::BAD_GATEWAY,
                    "failed to connect to upstream",
                )));
            }
        };

    if use_tls {
        match state
            .upstream_tls
            .connect_stream(tcp_stream, host, state.limits.connect_timeout)
            .await
        {
            Ok(tls_stream) => Ok(UpstreamStream::Tls(Box::new(tls_stream))),
            Err(err) => {
                state.metrics.tls_errors.fetch_add(1, Ordering::Relaxed);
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
                Err(Box::new(text_response(
                    StatusCode::BAD_GATEWAY,
                    "upstream TLS handshake failed",
                )))
            }
        }
    } else {
        Ok(UpstreamStream::Plain(tcp_stream))
    }
}

pub(super) fn is_tcp_stream_closed(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 1];
    let mut fut = std::pin::pin!(stream.peek(&mut buf));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(0) | Err(_)))
}

pub(super) enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<ClientTlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(super) struct AbortOnDrop(pub(super) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) struct ActivityTrackIo<S> {
    pub(super) inner: S,
    pub(super) start: Instant,
    pub(super) last_activity_ms: Arc<AtomicU64>,
}

impl<S> ActivityTrackIo<S> {
    fn record_activity(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrackIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.record_activity();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrackIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.record_activity();
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) async fn copy_bidirectional_with_idle_timeout<A, B>(
    client: A,
    upstream: B,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if *shutdown_rx.borrow() || idle_timeout.is_zero() {
        return;
    }

    let start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut tracked_client = ActivityTrackIo {
        inner: client,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };
    let mut tracked_upstream = ActivityTrackIo {
        inner: upstream,
        start,
        last_activity_ms: Arc::clone(&last_activity_ms),
    };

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
        _ = copy_bidirectional(&mut tracked_client, &mut tracked_upstream) => {}
        () = idle_watchdog => {}
        _ = shutdown_rx.changed() => {}
    }
}

pub(super) enum BodyLimitFailure {
    TooLarge,
    Transport(String),
}

pub(super) async fn collect_limited_body(
    body: Incoming,
    limit: usize,
) -> Result<Bytes, BodyLimitFailure> {
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) => {
            if err.is::<LengthLimitError>() {
                Err(BodyLimitFailure::TooLarge)
            } else {
                Err(BodyLimitFailure::Transport(err.to_string()))
            }
        }
    }
}

pub(super) async fn connect_pinned(
    addrs: &[SocketAddr],
    connect_timeout: std::time::Duration,
) -> Result<(TcpStream, SocketAddr), String> {
    let mut last_err = String::from("no validated upstream addresses available");
    for &addr in addrs {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, addr));
            }
            Ok(Err(err)) => {
                last_err = format!("connect to {addr} failed: {err}");
            }
            Err(_) => {
                last_err = format!("connect to {addr} timed out");
            }
        }
    }
    Err(last_err)
}

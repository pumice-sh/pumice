//! Streaming HTTP body wrapper with downstream-drop cancellation for `pumice-hub` proxy responses.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use bytes::Bytes;
use http::StatusCode;
use hyper::body::{Body as HyperBody, Frame, SizeHint};
use tokio::sync::mpsc;

/// Upstream HTTP response headers paired with a streamable (or unary) Axum body.
pub struct StreamingHttpResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Body,
}

impl std::fmt::Debug for StreamingHttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamingHttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .finish_non_exhaustive()
    }
}

pub(crate) enum StreamChunkRx {
    Bounded(mpsc::Receiver<Result<Bytes, io::Error>>),
    Unbounded(mpsc::UnboundedReceiver<Result<Bytes, io::Error>>),
}

impl StreamChunkRx {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, io::Error>>> {
        match self {
            Self::Bounded(rx) => rx.poll_recv(cx),
            Self::Unbounded(rx) => rx.poll_recv(cx),
        }
    }
}

/// [`HyperBody`] backed by a chunk channel that invokes `on_cancel` if dropped before EOF.
pub(crate) struct StreamProxyBody {
    rx: StreamChunkRx,
    remaining_len: Option<u64>,
    finished: bool,
    on_cancel: Option<Box<dyn FnOnce() + Send>>,
}

impl StreamProxyBody {
    pub(crate) fn new(
        rx: StreamChunkRx,
        remaining_len: Option<u64>,
        on_cancel: Box<dyn FnOnce() + Send>,
    ) -> Self {
        Self {
            rx,
            remaining_len,
            finished: false,
            on_cancel: Some(on_cancel),
        }
    }

    pub(crate) fn into_axum_body(self) -> Body {
        Body::new(self)
    }
}

impl HyperBody for StreamProxyBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(data))) => {
                if let Some(rem) = &mut self.remaining_len {
                    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    *rem = rem.saturating_sub(len);
                }
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Some(Err(err))) => {
                self.finished = true;
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.finished = true;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self.remaining_len {
            Some(rem) => SizeHint::with_exact(rem),
            None => SizeHint::default(),
        }
    }
}

impl Drop for StreamProxyBody {
    fn drop(&mut self) {
        if !self.finished
            && let Some(cancel) = self.on_cancel.take()
        {
            cancel();
        }
    }
}

/// Return `true` for safe non-hop-by-hop response headers forwarded by `pumice-hub` proxy.
#[must_use]
pub(crate) fn is_safe_proxy_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("cache-control")
        || name.eq_ignore_ascii_case("x-pumice-copy-format")
        || name.eq_ignore_ascii_case("x-pumice-file-mode")
        || name.eq_ignore_ascii_case("x-pumice-total-bytes")
}

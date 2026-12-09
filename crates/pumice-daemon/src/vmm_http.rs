use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tracing::warn;

const INITIAL_WRITE_BUF_CAP: usize = 512;
const INITIAL_READ_BUF_CAP: usize = 1024;
const MAX_RETAINED_BUF_CAP: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug)]
struct KeepAliveConn {
    stream: UnixStream,
    write_buf: Vec<u8>,
    read_buf: Vec<u8>,
}

impl KeepAliveConn {
    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            write_buf: Vec::with_capacity(INITIAL_WRITE_BUF_CAP),
            read_buf: Vec::with_capacity(INITIAL_READ_BUF_CAP),
        }
    }

    fn trim_buffers(&mut self) {
        if self.write_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.write_buf = Vec::with_capacity(INITIAL_WRITE_BUF_CAP);
        }
        if self.read_buf.capacity() > MAX_RETAINED_BUF_CAP {
            self.read_buf = Vec::with_capacity(INITIAL_READ_BUF_CAP);
        }
    }
}

enum RoundTripError {
    StaleConnection(anyhow::Error),
    Fatal(anyhow::Error),
}

struct ParsedHeaders {
    status_code: u16,
    content_length: Option<usize>,
    is_chunked: bool,
    connection_close: bool,
}

fn parse_response_headers(header_bytes: &[u8]) -> Result<ParsedHeaders> {
    let header_str = std::str::from_utf8(header_bytes)
        .context("non-UTF-8 HTTP response headers from Firecracker")?;
    let mut header_lines = header_str.lines();
    let status_line = header_lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP status line from Firecracker"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing HTTP status code in '{status_line}'"))?
        .parse::<u16>()
        .with_context(|| format!("invalid HTTP status code in '{status_line}'"))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut connection_close = false;
    for line in header_lines {
        if let Some((name, value)) = line.split_once(':') {
            let trimmed_name = name.trim();
            if trimmed_name.eq_ignore_ascii_case("content-length") {
                let len = value
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid Content-Length header '{value}'"))?;
                if len > MAX_BODY_BYTES {
                    return Err(anyhow!(
                        "Firecracker HTTP Content-Length {len} exceeded {MAX_BODY_BYTES} bytes"
                    ));
                }
                content_length = Some(len);
            } else if trimmed_name.eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            } else if trimmed_name.eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            {
                connection_close = true;
            }
        }
    }

    Ok(ParsedHeaders {
        status_code,
        content_length,
        is_chunked,
        connection_close,
    })
}

async fn read_chunked_body(
    conn: &mut KeepAliveConn,
    body_start: usize,
) -> std::result::Result<(usize, bool), RoundTripError> {
    let mut cursor = body_start;
    let mut decoded = Vec::new();

    loop {
        let line_end = loop {
            if let Some(rel) = conn.read_buf[cursor..]
                .windows(2)
                .position(|w| w == b"\r\n")
            {
                break cursor + rel;
            }
            if conn.read_buf.len().saturating_sub(cursor) > MAX_HEADER_BYTES {
                return Err(RoundTripError::Fatal(anyhow!(
                    "Firecracker chunked header line exceeded {MAX_HEADER_BYTES} bytes"
                )));
            }
            if conn.read_buf.len() == conn.read_buf.capacity() {
                conn.read_buf.reserve(4096);
            }
            let n = conn
                .stream
                .read_buf(&mut conn.read_buf)
                .await
                .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
            if n == 0 {
                return Err(RoundTripError::Fatal(anyhow!(
                    "truncated chunked HTTP response from Firecracker (EOF before chunk size)"
                )));
            }
        };

        let size_line = std::str::from_utf8(&conn.read_buf[cursor..line_end])
            .context("non-UTF-8 chunk size line from Firecracker")
            .map_err(RoundTripError::Fatal)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk size '{size_hex}'"))
            .map_err(RoundTripError::Fatal)?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            loop {
                let tail = &conn.read_buf[cursor..];
                if tail.len() >= 2 && &tail[..2] == b"\r\n" {
                    cursor += 2;
                    break;
                }
                if let Some(rel) = tail.windows(4).position(|w| w == b"\r\n\r\n") {
                    cursor += rel + 4;
                    break;
                }
                if tail.len() > MAX_HEADER_BYTES {
                    return Err(RoundTripError::Fatal(anyhow!(
                        "Firecracker chunked trailer exceeded {MAX_HEADER_BYTES} bytes"
                    )));
                }
                if conn.read_buf.len() == conn.read_buf.capacity() {
                    conn.read_buf.reserve(4096);
                }
                let n = conn
                    .stream
                    .read_buf(&mut conn.read_buf)
                    .await
                    .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
                if n == 0 {
                    return Err(RoundTripError::Fatal(anyhow!(
                        "truncated chunked HTTP response from Firecracker (EOF in trailer)"
                    )));
                }
            }
            break;
        }

        let new_len = decoded
            .len()
            .checked_add(chunk_size)
            .filter(|&n| n <= MAX_BODY_BYTES)
            .ok_or_else(|| {
                RoundTripError::Fatal(anyhow!(
                    "Firecracker chunked HTTP body exceeded {MAX_BODY_BYTES} bytes"
                ))
            })?;
        let chunk_end = cursor
            .checked_add(chunk_size)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| RoundTripError::Fatal(anyhow!("chunked HTTP length overflow")))?;

        while conn.read_buf.len() < chunk_end {
            let remaining = chunk_end - conn.read_buf.len();
            if conn.read_buf.capacity() < chunk_end {
                conn.read_buf.reserve(remaining.max(4096));
            }
            let n = conn
                .stream
                .read_buf(&mut conn.read_buf)
                .await
                .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
            if n == 0 {
                return Err(RoundTripError::Fatal(anyhow!(
                    "truncated chunked HTTP response body from Firecracker"
                )));
            }
        }
        if &conn.read_buf[cursor + chunk_size..chunk_end] != b"\r\n" {
            return Err(RoundTripError::Fatal(anyhow!(
                "malformed chunked HTTP response from Firecracker (missing chunk CRLF)"
            )));
        }
        decoded.reserve(new_len - decoded.len());
        decoded.extend_from_slice(&conn.read_buf[cursor..cursor + chunk_size]);
        cursor = chunk_end;
    }

    let has_trailing = conn.read_buf.len() > cursor;
    conn.read_buf.truncate(body_start);
    conn.read_buf.extend_from_slice(&decoded);
    Ok((body_start + decoded.len(), has_trailing))
}

fn is_stale_write_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

struct RoundTripResponse {
    status_code: u16,
    body_range: std::ops::Range<usize>,
    should_close: bool,
}

async fn execute_round_trip(
    conn: &mut KeepAliveConn,
    method: &str,
    path: &str,
    body: &[u8],
    keep_alive: bool,
    reused: bool,
) -> std::result::Result<RoundTripResponse, RoundTripError> {
    conn.write_buf.clear();
    let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
    // Write headers + body into one contiguous buffer so `write_all` sends the full request in a
    // single UDS write syscall (avoiding split epoll wakeups in Firecracker's `micro_http`).
    let _ = write!(
        &mut conn.write_buf,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
        body.len()
    );
    conn.write_buf.extend_from_slice(body);

    if let Err(err) = conn.stream.write_all(&conn.write_buf).await {
        if reused && is_stale_write_error(&err) {
            return Err(RoundTripError::StaleConnection(anyhow::Error::from(err)));
        }
        return Err(RoundTripError::Fatal(anyhow::Error::from(err)));
    }

    conn.read_buf.clear();
    let header_end = loop {
        if let Some(pos) = conn.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if conn.read_buf.len() > MAX_HEADER_BYTES {
            return Err(RoundTripError::Fatal(anyhow!(
                "Firecracker HTTP response headers exceeded {MAX_HEADER_BYTES} bytes"
            )));
        }
        if conn.read_buf.len() == conn.read_buf.capacity() {
            conn.read_buf.reserve(4096);
        }
        match conn.stream.read_buf(&mut conn.read_buf).await {
            Ok(0) => {
                let err =
                    anyhow!("malformed HTTP response from Firecracker (EOF before header end)");
                if reused && conn.read_buf.is_empty() {
                    return Err(RoundTripError::StaleConnection(err));
                }
                return Err(RoundTripError::Fatal(err));
            }
            Ok(_) => {}
            Err(err) => {
                if reused && conn.read_buf.is_empty() && is_stale_write_error(&err) {
                    return Err(RoundTripError::StaleConnection(anyhow::Error::from(err)));
                }
                return Err(RoundTripError::Fatal(anyhow::Error::from(err)));
            }
        }
    };

    let parsed =
        parse_response_headers(&conn.read_buf[..header_end]).map_err(RoundTripError::Fatal)?;
    let body_start = header_end + 4;
    let mut should_close = !keep_alive || parsed.connection_close;

    let body_end = if method.eq_ignore_ascii_case("HEAD")
        || matches!(parsed.status_code, 204 | 304)
        || (!parsed.is_chunked && parsed.content_length == Some(0))
    {
        body_start
    } else if parsed.is_chunked {
        let (end, has_trailing) = read_chunked_body(conn, body_start).await?;
        if has_trailing {
            should_close = true;
        }
        end
    } else if let Some(expected_len) = parsed.content_length {
        let target_len = body_start.saturating_add(expected_len);
        while conn.read_buf.len() < target_len {
            let remaining = target_len - conn.read_buf.len();
            if conn.read_buf.capacity() < target_len {
                conn.read_buf.reserve(remaining.max(4096));
            }
            let n = conn
                .stream
                .read_buf(&mut conn.read_buf)
                .await
                .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
            if n == 0 {
                return Err(RoundTripError::Fatal(anyhow!(
                    "truncated HTTP response body from Firecracker (got {} of {expected_len} bytes)",
                    conn.read_buf.len().saturating_sub(body_start)
                )));
            }
        }
        target_len
    } else {
        // Response has no Content-Length or chunked encoding; read until EOF (bounded) and close.
        should_close = true;
        loop {
            if conn.read_buf.len().saturating_sub(body_start) > MAX_BODY_BYTES {
                return Err(RoundTripError::Fatal(anyhow!(
                    "Firecracker HTTP response body exceeded {MAX_BODY_BYTES} bytes"
                )));
            }
            if conn.read_buf.len() == conn.read_buf.capacity() {
                conn.read_buf.reserve(4096);
            }
            let n = conn
                .stream
                .read_buf(&mut conn.read_buf)
                .await
                .map_err(|e| RoundTripError::Fatal(anyhow::Error::from(e)))?;
            if n == 0 {
                break;
            }
        }
        conn.read_buf.len()
    };

    if conn.read_buf.len() > body_end {
        // Unexpected pipelined/trailing bytes: never reuse a potentially desynchronized stream.
        should_close = true;
    }

    if parsed.status_code >= 500 {
        warn!(
            status_code = parsed.status_code,
            path, "Firecracker API returned 5xx"
        );
    }

    Ok(RoundTripResponse {
        status_code: parsed.status_code,
        body_range: body_start..body_end,
        should_close,
    })
}

/// Persistent HTTP/1.1 keep-alive client over a single Firecracker `api.sock` Unix domain socket.
///
/// Reuses one connected `UnixStream` plus its request/response buffers across API calls so hot
/// paths like `PUT /vm/rollback` execute with zero `connect()`/`accept()`/`close()` syscalls and
/// zero per-request buffer allocations.
#[derive(Debug)]
pub struct VmmApiClient {
    sock_path: PathBuf,
    conn: Mutex<Option<KeepAliveConn>>,
}

impl VmmApiClient {
    /// Create a new client targeting `sock_path` (connects lazily or via [`Self::seed_stream`]).
    #[must_use]
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            conn: Mutex::new(None),
        }
    }

    /// Adopt an already-connected `UnixStream` (e.g., from readiness probing) so the very first
    /// API request skips `UnixStream::connect`.
    pub async fn seed_stream(&self, stream: UnixStream) {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(KeepAliveConn::new(stream));
        }
    }

    /// Explicitly close any cached keep-alive connection.
    pub async fn close(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }

    /// Send an HTTP/1.1 keep-alive request and pass `(status_code, response_body_slice)` to
    /// `parse` without allocating an owned body `Vec<u8>`.
    pub async fn request_with<T, F>(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        parse: F,
    ) -> Result<T>
    where
        F: FnOnce(u16, &[u8]) -> Result<T>,
    {
        let mut guard = self.conn.lock().await;

        if let Some(ref mut conn) = *guard {
            match execute_round_trip(conn, method, path, body, true, true).await {
                Ok(resp) => {
                    let result = parse(resp.status_code, &conn.read_buf[resp.body_range]);
                    conn.trim_buffers();
                    if resp.should_close {
                        *guard = None;
                    }
                    return result;
                }
                Err(RoundTripError::StaleConnection(_)) => {
                    // Peer closed an idle keep-alive socket before responding; reconnect once.
                    *guard = None;
                }
                Err(RoundTripError::Fatal(err)) => {
                    *guard = None;
                    return Err(err);
                }
            }
        }

        let stream = UnixStream::connect(&self.sock_path)
            .await
            .with_context(|| {
                format!(
                    "failed to connect to Firecracker API {}",
                    self.sock_path.display()
                )
            })?;
        let mut conn = KeepAliveConn::new(stream);
        match execute_round_trip(&mut conn, method, path, body, true, false).await {
            Ok(resp) => {
                let result = parse(resp.status_code, &conn.read_buf[resp.body_range]);
                conn.trim_buffers();
                if !resp.should_close {
                    *guard = Some(conn);
                }
                result
            }
            Err(RoundTripError::StaleConnection(err) | RoundTripError::Fatal(err)) => Err(err),
        }
    }

    /// Send an HTTP/1.1 keep-alive request and return `(status_code, response_body_bytes)`.
    pub async fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>)> {
        self.request_with(method, path, body, |status, slice| {
            Ok((status, slice.to_vec()))
        })
        .await
    }
}

/// Send a one-shot HTTP/1.1 request with a JSON body over a Unix domain socket and return
/// `(status_code, response_body_bytes)`.
pub async fn http_request_uds(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>)> {
    let stream = UnixStream::connect(sock_path).await.with_context(|| {
        format!(
            "failed to connect to Firecracker API {}",
            sock_path.display()
        )
    })?;
    let mut conn = KeepAliveConn::new(stream);
    match execute_round_trip(&mut conn, method, path, body, false, false).await {
        Ok(resp) => Ok((resp.status_code, conn.read_buf[resp.body_range].to_vec())),
        Err(RoundTripError::StaleConnection(err) | RoundTripError::Fatal(err)) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vmm_proc::VmmRollbackResponse;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn http_request_uds_roundtrips_json_and_status() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = conn.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("PUT /vm/rollback HTTP/1.1"));
            assert!(req.contains("\"epoch_id\":7"));
            let body = r#"{"epoch_id":7,"dirty_pages_discarded":42,"rollback_us":350}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(resp.as_bytes()).await.unwrap();
        });

        let (status, body) = http_request_uds(&sock, "PUT", "/vm/rollback", br#"{"epoch_id":7}"#)
            .await
            .unwrap();
        assert_eq!(status, 200);
        let parsed: VmmRollbackResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            parsed,
            VmmRollbackResponse {
                epoch_id: 7,
                dirty_pages_discarded: 42,
                rollback_us: 350,
            }
        );
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn http_request_uds_does_not_hang_on_keepalive_204_and_200() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut conn1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = conn1.read(&mut buf).await.unwrap();
            conn1
                .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n")
                .await
                .unwrap();

            let (mut conn2, _) = listener.accept().await.unwrap();
            let _ = conn2.read(&mut buf).await.unwrap();
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            conn2.write_all(resp.as_bytes()).await.unwrap();

            let _ = conn1.read(&mut buf).await;
            let _ = conn2.read(&mut buf).await;
        });

        let (st1, b1) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            http_request_uds(&sock, "PUT", "/machine-config", b"{}"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(st1, 204);
        assert!(b1.is_empty());

        let (st2, b2) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            http_request_uds(&sock, "GET", "/version", b""),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(st2, 200);
        assert_eq!(b2, br#"{"ok":true}"#);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vmm_api_client_reuses_single_keepalive_connection_and_reconnects_on_idle_close() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut conn1, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];

            let n1 = conn1.read(&mut buf).await.unwrap();
            let req1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(req1.contains("Connection: keep-alive"));
            assert!(req1.contains("PATCH /vm HTTP/1.1"));
            conn1
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n",
                )
                .await
                .unwrap();

            let n2 = conn1.read(&mut buf).await.unwrap();
            let req2 = String::from_utf8_lossy(&buf[..n2]);
            assert!(req2.contains("PUT /vm/rollback HTTP/1.1"));
            assert!(req2.contains("\"epoch_id\":1"));
            let body2 = r#"{"epoch_id":1,"dirty_pages_discarded":16,"rollback_us":220}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nServer: Firecracker API\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{body2}",
                body2.len()
            );
            conn1.write_all(resp2.as_bytes()).await.unwrap();
            drop(conn1);

            let (mut conn2, _) = listener.accept().await.unwrap();
            let n3 = conn2.read(&mut buf).await.unwrap();
            let req3 = String::from_utf8_lossy(&buf[..n3]);
            assert!(req3.contains("PUT /vm/rollback HTTP/1.1"));
            assert!(req3.contains("\"epoch_id\":2"));
            let body3 = r#"{"epoch_id":2,"dirty_pages_discarded":32,"rollback_us":190}"#;
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nServer: Firecracker API\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body3}",
                body3.len()
            );
            conn2.write_all(resp3.as_bytes()).await.unwrap();
        });

        let client = VmmApiClient::new(sock.clone());
        let (s1, b1) = client
            .request("PATCH", "/vm", br#"{"state":"Resumed"}"#)
            .await
            .unwrap();
        assert_eq!(s1, 204);
        assert!(b1.is_empty());

        let rb1: VmmRollbackResponse = client
            .request_with(
                "PUT",
                "/vm/rollback",
                br#"{"epoch_id":1}"#,
                |status, body| {
                    assert_eq!(status, 200);
                    Ok(serde_json::from_slice(body)?)
                },
            )
            .await
            .unwrap();
        assert_eq!(rb1.epoch_id, 1);
        assert_eq!(rb1.dirty_pages_discarded, 16);

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let rb2: VmmRollbackResponse = client
            .request_with(
                "PUT",
                "/vm/rollback",
                br#"{"epoch_id":2}"#,
                |status, body| {
                    assert_eq!(status, 200);
                    Ok(serde_json::from_slice(body)?)
                },
            )
            .await
            .unwrap();
        assert_eq!(rb2.epoch_id, 2);
        assert_eq!(rb2.dirty_pages_discarded, 32);

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vmm_api_client_decodes_chunked_keepalive_and_reuses_connection() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api-chunked.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n1 = conn.read(&mut buf).await.unwrap();
            assert!(
                std::str::from_utf8(&buf[..n1])
                    .unwrap()
                    .contains("GET /chunked HTTP/1.1")
            );

            let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5;ext=1\r\nhello\r\n7\r\n world!\r\n0\r\nX-Trailer: ok\r\n\r\n";
            for piece in chunked.chunks(7) {
                conn.write_all(piece).await.unwrap();
                tokio::task::yield_now().await;
            }

            let n2 = conn.read(&mut buf).await.unwrap();
            assert!(
                std::str::from_utf8(&buf[..n2])
                    .unwrap()
                    .contains("HEAD /ping HTTP/1.1")
            );
            conn.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let client = VmmApiClient::new(sock);
        let (s1, b1) = client.request("GET", "/chunked", b"").await.unwrap();
        assert_eq!(s1, 200);
        assert_eq!(b1, b"hello world!");

        let (s2, b2) = client.request("HEAD", "/ping", b"").await.unwrap();
        assert_eq!(s2, 200);
        assert!(b2.is_empty());

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vmm_api_client_handles_large_body_trim_oversized_header_and_concurrency() {
        use std::sync::Arc;

        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("api-stress.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let large_body = vec![b'x'; 96 * 1024];
        let expected_large = large_body.clone();
        let srv = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];

            let _ = conn.read(&mut buf).await.unwrap();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                large_body.len()
            );
            conn.write_all(hdr.as_bytes()).await.unwrap();
            conn.write_all(&large_body).await.unwrap();

            for idx in 0..4usize {
                let n = conn.read(&mut buf).await.unwrap();
                assert!(n > 0);
                let body = format!("{{\"seq\":{idx}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                    body.len()
                );
                conn.write_all(resp.as_bytes()).await.unwrap();
            }

            let _ = conn.read(&mut buf).await.unwrap();
            conn.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 999999999999\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let client = Arc::new(VmmApiClient::new(sock));
        let (st, body) = client.request("GET", "/large", b"").await.unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, expected_large);
        {
            let guard = client.conn.lock().await;
            let conn = guard.as_ref().expect("keep-alive connection retained");
            assert!(conn.read_buf.capacity() <= MAX_RETAINED_BUF_CAP);
        }

        let mut tasks = Vec::new();
        for i in 0..4usize {
            let c = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                let (s, b) = c
                    .request("GET", &format!("/concurrent/{i}"), b"")
                    .await
                    .unwrap();
                assert_eq!(s, 200);
                assert!(std::str::from_utf8(&b).unwrap().starts_with("{\"seq\":"));
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let err = client.request("GET", "/huge", b"").await.unwrap_err();
        assert!(
            err.to_string().contains("exceeded"),
            "unexpected oversized Content-Length error: {err}"
        );

        srv.await.unwrap();
    }
}

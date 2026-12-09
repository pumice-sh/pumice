//! Async `VirtioConsole` wire client over Firecracker's `ctrl.sock`.
//!
//! Speaks the canonical 28-byte little-endian framing in [`pumice_proto::wire`]. Control frames
//! (`ExecCancel`, `Ping`, `ExecStart`, `CopyStart`) are queued on a high-priority channel so
//! Port 0 control preempts active Port 1 bulk transfers.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use pumice_proto::wire::{
    AgentReady, CancelReason, CopyAck, CopyDirection, CopyDone, CopyFormat, CopyStart,
    DEFAULT_FLOW_CREDIT, ErrorCode, ExecCancel, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE,
    FlowCredit, Frame, MsgType, Ping, PtyResize,
};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::console_transport::{
    CREDIT_REPLENISH_THRESHOLD, CopyWireEvent, PendingTables, SharedState, run_reader, run_writer,
};
pub use crate::console_transport::{ConsoleClientError, ExecWireEvent, NetOpenHandler};

/// Maximum single `CopyChunk` payload size sent by the daemon (64 KiB, well under 256 KiB cap).
pub const COPY_CHUNK_SIZE: usize = 64 * 1024;
const EXEC_INITIAL_CREDIT: u32 = DEFAULT_FLOW_CREDIT;
const COPY_INITIAL_CREDIT: u32 = 256 * 1024;

/// Handle to an active `ExecStart` request on [`ConsoleClient`].
#[derive(Debug)]
pub struct ExecHandle {
    pub req_id: u64,
    pub events: mpsc::Receiver<ExecWireEvent>,
}

/// Async client connected to a Firecracker `VirtioConsole` Unix domain socket.
#[derive(Debug)]
pub struct ConsoleClient {
    shared: Arc<SharedState>,
    ctrl_tx: mpsc::Sender<Vec<u8>>,
    data_tx: mpsc::Sender<Vec<u8>>,
    ready_rx: watch::Receiver<Option<AgentReady>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

impl ConsoleClient {
    /// Connect to `ctrl_sock_path`, retrying transient `ENOENT`/`ECONNREFUSED` until `timeout`.
    pub async fn connect_with_retry(ctrl_sock_path: &Path, timeout: Duration) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match UnixStream::connect(ctrl_sock_path).await {
                Ok(stream) => return Ok(Self::from_stream(stream, 0)),
                Err(err) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(err).with_context(|| {
                            format!(
                                "timed out connecting to VirtioConsole socket {}",
                                ctrl_sock_path.display()
                            )
                        });
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    }

    /// Wrap an already-connected `UnixStream` with an initial `epoch_id`.
    #[must_use]
    pub fn from_stream(stream: UnixStream, initial_epoch: u64) -> Self {
        let (read_half, write_half) = stream.into_split();
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Vec<u8>>(128);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(256);
        let (closed_tx, _) = watch::channel(false);
        let (ready_tx, ready_rx) = watch::channel(None);

        let shared = Arc::new(SharedState {
            epoch_id: AtomicU64::new(initial_epoch),
            next_req_id: AtomicU64::new(1),
            pending: Mutex::new(PendingTables::default()),
            tunnels: std::sync::Mutex::new(HashMap::new()),
            net_open_handler: std::sync::RwLock::new(None),
            closed_reason: Mutex::new(None),
            closed_tx,
            ready_tx,
        });

        let writer_task = tokio::spawn(run_writer(
            write_half,
            ctrl_rx,
            data_rx,
            Arc::clone(&shared),
        ));
        let reader_task = tokio::spawn(run_reader(read_half, Arc::clone(&shared), data_tx.clone()));

        Self {
            shared,
            ctrl_tx,
            data_tx,
            ready_rx,
            reader_task,
            writer_task,
        }
    }

    /// Return the current active epoch ID.
    #[must_use]
    pub fn epoch_id(&self) -> u64 {
        self.shared.epoch_id.load(Ordering::Acquire)
    }

    /// Configure or clear the `NetOpen` host-proxy resolver for this console client.
    ///
    /// Passing `None` revokes tunnel opening (fail-closed) and aborts any active tunnel tasks.
    pub fn set_net_open_handler(&self, handler: Option<NetOpenHandler>) {
        let is_none = handler.is_none();
        if let Ok(mut guard) = self.shared.net_open_handler.write() {
            *guard = handler;
        }
        if is_none {
            self.shared.abort_all_tunnels();
        }
    }

    /// Return the current number of active multiplexed Port 1 proxy tunnel tasks.
    #[must_use]
    pub fn active_tunnel_count(&self) -> usize {
        self.shared.tunnels.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Advance the active epoch ID (e.g., after `PUT /vm/rollback`) and fail any in-flight
    /// waiters from prior epochs.
    pub async fn advance_epoch(&self, new_epoch: u64) {
        self.shared.epoch_id.store(new_epoch, Ordering::Release);
        self.shared.abort_all_tunnels();
        let mut pending = self.shared.pending.lock().await;
        for (_, tx) in pending.pings.drain() {
            let _ = tx.send(Err(ConsoleClientError::Other(
                "request cancelled by epoch rollback".to_string(),
            )));
        }
        pending.execs.clear();
        pending.copies.clear();
    }

    /// Wait until the guest agent sends `AgentReady` (or return immediately if already received).
    pub async fn wait_agent_ready(&self, timeout: Duration) -> Result<AgentReady> {
        let mut rx = self.ready_rx.clone();
        if let Some(ready) = *rx.borrow() {
            return Ok(ready);
        }
        tokio::time::timeout(timeout, async {
            loop {
                rx.changed()
                    .await
                    .map_err(|_| anyhow!("console connection closed before AgentReady"))?;
                if let Some(ready) = *rx.borrow() {
                    return Ok(ready);
                }
            }
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for guest AgentReady after {timeout:?}"))?
    }

    /// Send a `Ping` on Port 0 and await the matching `Pong` nonce.
    pub async fn ping(&self, timeout: Duration) -> Result<(), ConsoleClientError> {
        let req_id = self.alloc_req_id();
        let nonce = req_id ^ 0x5055_4D49_4345_0001;
        let (tx, rx) = oneshot::channel();
        self.shared.pending.lock().await.pings.insert(req_id, tx);

        if let Err(err) = self
            .send_frame(MsgType::Ping, FLAG_NONE, req_id, Ping { nonce }.encode())
            .await
        {
            self.shared.pending.lock().await.pings.remove(&req_id);
            return Err(err);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(reply_nonce))) if reply_nonce == nonce => Ok(()),
            Ok(Ok(Ok(other))) => Err(ConsoleClientError::Other(format!(
                "pong nonce mismatch: expected {nonce}, got {other}"
            ))),
            Ok(Ok(Err(err))) => Err(err),
            Ok(Err(_)) => Err(self.closed_error().await),
            Err(_) => {
                self.shared.pending.lock().await.pings.remove(&req_id);
                Err(ConsoleClientError::TimedOut(format!(
                    "ping req_id={req_id} timed out after {timeout:?}"
                )))
            }
        }
    }

    /// Start a command execution in the guest and return a streaming [`ExecHandle`].
    pub async fn start_exec(&self, mut start: ExecStart) -> Result<ExecHandle, ConsoleClientError> {
        if start.initial_data_credit == 0 {
            start.initial_data_credit = EXEC_INITIAL_CREDIT;
        }
        let req_id = self.alloc_req_id();
        let (tx, rx) = mpsc::channel(256);
        self.shared.pending.lock().await.execs.insert(req_id, tx);

        let payload = start.encode()?;
        if let Err(err) = self
            .send_frame(MsgType::ExecStart, FLAG_NONE, req_id, payload)
            .await
        {
            self.shared.pending.lock().await.execs.remove(&req_id);
            return Err(err);
        }

        Ok(ExecHandle { req_id, events: rx })
    }

    /// Send an `ExecCancel` control frame on Port 0 for an active `req_id`.
    pub async fn cancel_exec(
        &self,
        req_id: u64,
        signal: i32,
        reason: CancelReason,
    ) -> Result<(), ConsoleClientError> {
        let payload = ExecCancel { signal, reason }.encode();
        self.send_frame(MsgType::ExecCancel, FLAG_NONE, req_id, payload)
            .await
    }

    /// Send host-to-guest `ExecStdin` bytes (and optional `eof`) on Port 1 for an active `req_id`.
    ///
    /// Automatically splits oversized buffers into `COPY_CHUNK_SIZE` frames, setting `FLAG_EOF`
    /// and `eof = true` only on the final frame.
    pub async fn send_exec_stdin(
        &self,
        req_id: u64,
        data: Vec<u8>,
        eof: bool,
    ) -> Result<(), ConsoleClientError> {
        if data.is_empty() {
            if !eof {
                return Ok(());
            }
            let payload = ExecStdin {
                exec_id: req_id,
                data: Vec::new(),
                eof: true,
            }
            .encode()?;
            return self
                .send_frame(MsgType::ExecStdin, FLAG_EOF, req_id, payload)
                .await;
        }

        let total = data.len();
        let mut offset = 0;
        while offset < total {
            let end = (offset + COPY_CHUNK_SIZE).min(total);
            let is_last = end == total;
            let frame_eof = eof && is_last;
            let flags = if frame_eof { FLAG_EOF } else { FLAG_NONE };
            let payload = ExecStdin {
                exec_id: req_id,
                data: data[offset..end].to_vec(),
                eof: frame_eof,
            }
            .encode()?;
            self.send_frame(MsgType::ExecStdin, flags, req_id, payload)
                .await?;
            offset = end;
        }
        Ok(())
    }

    /// Send a `PtyResize` control frame on Port 0 for an active PTY `req_id`.
    pub async fn resize_pty(
        &self,
        req_id: u64,
        cols: u16,
        rows: u16,
    ) -> Result<(), ConsoleClientError> {
        let payload = PtyResize {
            exec_id: req_id,
            cols,
            rows,
        }
        .encode();
        self.send_frame(MsgType::PtyResize, FLAG_NONE, req_id, payload)
            .await
    }

    /// Remove an exec waiter entry (called when a stream ends or is dropped).
    pub async fn unregister_exec(&self, req_id: u64) {
        self.shared.pending.lock().await.execs.remove(&req_id);
    }

    /// Stream a single file or tar(.gz) archive from host to guest with Port 1 credit pacing.
    pub async fn copy_to_guest(
        &self,
        guest_path: String,
        format: CopyFormat,
        mode: u32,
        total_bytes: u64,
        mut chunks_rx: mpsc::Receiver<Vec<u8>>,
        timeout: Duration,
    ) -> Result<CopyDone, ConsoleClientError> {
        let req_id = self.alloc_req_id();
        let (tx, mut rx) = mpsc::channel(128);
        self.shared.pending.lock().await.copies.insert(req_id, tx);

        let res = self
            .copy_to_guest_inner(
                req_id,
                guest_path,
                format,
                mode,
                total_bytes,
                &mut chunks_rx,
                &mut rx,
                timeout,
            )
            .await;

        self.shared.pending.lock().await.copies.remove(&req_id);
        res
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "copy-to-guest wire state machine streams chunks and acks across explicit channel endpoints"
    )]
    async fn copy_to_guest_inner(
        &self,
        req_id: u64,
        guest_path: String,
        format: CopyFormat,
        mode: u32,
        total_bytes: u64,
        chunks_rx: &mut mpsc::Receiver<Vec<u8>>,
        events_rx: &mut mpsc::Receiver<CopyWireEvent>,
        timeout: Duration,
    ) -> Result<CopyDone, ConsoleClientError> {
        let start = CopyStart {
            direction: CopyDirection::HostToGuest,
            format,
            mode,
            total_bytes,
            initial_credit: 0,
            guest_path,
        };
        self.send_frame(MsgType::CopyStart, FLAG_NONE, req_id, start.encode()?)
            .await?;

        let ack = match recv_copy_event(events_rx, timeout).await? {
            CopyWireEvent::Ack(ack) => ack,
            CopyWireEvent::Error(code, message) => {
                return Err(ConsoleClientError::Guest { code, message });
            }
            other => {
                return Err(ConsoleClientError::Other(format!(
                    "expected CopyAck, got {other:?}"
                )));
            }
        };

        let mut credit = u64::from(if ack.initial_credit == 0 {
            COPY_INITIAL_CREDIT
        } else {
            ack.initial_credit
        });

        while let Some(chunk) = chunks_rx.recv().await {
            let mut offset = 0;
            while offset < chunk.len() {
                let end = (offset + COPY_CHUNK_SIZE).min(chunk.len());
                let slice = &chunk[offset..end];
                let need = u64::try_from(slice.len()).unwrap_or(u64::MAX);

                while credit < need {
                    match recv_copy_event(events_rx, timeout).await? {
                        CopyWireEvent::FlowCredit(added) => {
                            credit = credit.saturating_add(u64::from(added));
                        }
                        CopyWireEvent::Error(code, message) => {
                            return Err(ConsoleClientError::Guest { code, message });
                        }
                        CopyWireEvent::Done(done) => return Ok(done),
                        other => {
                            return Err(ConsoleClientError::Other(format!(
                                "unexpected event while waiting for copy credit: {other:?}"
                            )));
                        }
                    }
                }

                credit = credit.saturating_sub(need);
                self.send_frame(MsgType::CopyChunk, FLAG_NONE, req_id, slice.to_vec())
                    .await?;
                offset = end;
            }
        }

        self.send_frame(MsgType::CopyChunk, FLAG_EOF, req_id, Vec::new())
            .await?;

        loop {
            match recv_copy_event(events_rx, timeout).await? {
                CopyWireEvent::FlowCredit(_) => {}
                CopyWireEvent::Done(done) => return Ok(done),
                CopyWireEvent::Error(code, message) => {
                    return Err(ConsoleClientError::Guest { code, message });
                }
                other => {
                    return Err(ConsoleClientError::Other(format!(
                        "expected CopyDone, got {other:?}"
                    )));
                }
            }
        }
    }

    /// Download a file or tar(.gz) archive from guest into memory, enforcing `max_bytes`.
    pub async fn copy_from_guest(
        &self,
        guest_path: String,
        format: CopyFormat,
        max_bytes: u64,
        timeout: Duration,
    ) -> Result<(CopyAck, Vec<u8>, CopyDone), ConsoleClientError> {
        let req_id = self.alloc_req_id();
        let (tx, mut rx) = mpsc::channel(256);
        self.shared.pending.lock().await.copies.insert(req_id, tx);

        let res = self
            .copy_from_guest_inner(req_id, guest_path, format, max_bytes, &mut rx, timeout)
            .await;

        self.shared.pending.lock().await.copies.remove(&req_id);
        res
    }

    async fn copy_from_guest_inner(
        &self,
        req_id: u64,
        guest_path: String,
        format: CopyFormat,
        max_bytes: u64,
        events_rx: &mut mpsc::Receiver<CopyWireEvent>,
        timeout: Duration,
    ) -> Result<(CopyAck, Vec<u8>, CopyDone), ConsoleClientError> {
        let start = CopyStart {
            direction: CopyDirection::GuestToHost,
            format,
            mode: 0,
            total_bytes: 0,
            initial_credit: COPY_INITIAL_CREDIT,
            guest_path,
        };
        self.send_frame(MsgType::CopyStart, FLAG_NONE, req_id, start.encode()?)
            .await?;

        let mut ack: Option<CopyAck> = None;
        let mut payload = Vec::new();
        let mut uncredited: u32 = 0;
        let mut saw_eof = false;
        let mut pending_done: Option<CopyDone> = None;

        // Port 0 (`CopyAck`, `CopyDone`) and Port 1 (`CopyChunk`, `CopyChunk(FLAG_EOF)`) travel
        // over independent virtqueues and can arrive in any relative order; buffer chunks until
        // all three terminal markers (`CopyAck`, `CopyChunk(FLAG_EOF)`, `CopyDone`) have arrived.
        loop {
            match recv_copy_event(events_rx, timeout).await? {
                CopyWireEvent::Ack(a) => {
                    if a.accepted_size > max_bytes {
                        return Err(ConsoleClientError::Guest {
                            code: ErrorCode::ResourceExhausted,
                            message: format!(
                                "guest payload ({} bytes) exceeds max_bytes ({max_bytes})",
                                a.accepted_size
                            ),
                        });
                    }
                    ack = Some(a);
                    if saw_eof && let (Some(a), Some(done)) = (ack, pending_done.take()) {
                        return Ok((a, payload, done));
                    }
                }
                CopyWireEvent::Chunk { data, eof } => {
                    let new_len =
                        u64::try_from(payload.len().saturating_add(data.len())).unwrap_or(u64::MAX);
                    if new_len > max_bytes {
                        return Err(ConsoleClientError::Guest {
                            code: ErrorCode::ResourceExhausted,
                            message: format!(
                                "downloaded stream exceeded max_bytes limit ({max_bytes})"
                            ),
                        });
                    }
                    let chunk_u32 = u32::try_from(data.len()).unwrap_or(u32::MAX);
                    payload.extend_from_slice(&data);
                    uncredited = uncredited.saturating_add(chunk_u32);
                    if eof {
                        saw_eof = true;
                        if let (Some(a), Some(done)) = (ack, pending_done.take()) {
                            return Ok((a, payload, done));
                        }
                    } else if uncredited >= CREDIT_REPLENISH_THRESHOLD {
                        let grant = std::mem::take(&mut uncredited);
                        let _ = self
                            .send_frame(
                                MsgType::FlowCredit,
                                FLAG_NONE,
                                req_id,
                                FlowCredit {
                                    credit_bytes: grant,
                                }
                                .encode(),
                            )
                            .await;
                    }
                }
                CopyWireEvent::Done(done) => {
                    if saw_eof && let Some(a) = ack {
                        return Ok((a, payload, done));
                    }
                    pending_done = Some(done);
                }
                CopyWireEvent::Error(code, message) => {
                    return Err(ConsoleClientError::Guest { code, message });
                }
                CopyWireEvent::FlowCredit(_) => {}
            }
        }
    }

    fn alloc_req_id(&self) -> u64 {
        self.shared.next_req_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send_frame(
        &self,
        msg_type: MsgType,
        flags: u16,
        req_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), ConsoleClientError> {
        let epoch_id = self.shared.epoch_id.load(Ordering::Acquire);
        let frame = Frame::new(msg_type, flags, epoch_id, req_id, payload)?;
        let encoded = frame.encode()?;
        let tx = if msg_type.is_control() {
            &self.ctrl_tx
        } else {
            &self.data_tx
        };
        if tx.send(encoded).await.is_err() {
            return Err(self.closed_error().await);
        }
        Ok(())
    }

    async fn closed_error(&self) -> ConsoleClientError {
        let reason = self
            .shared
            .closed_reason
            .lock()
            .await
            .clone()
            .unwrap_or_else(|| "socket closed".to_string());
        ConsoleClientError::TransportClosed(reason)
    }
}

impl Drop for ConsoleClient {
    fn drop(&mut self) {
        let _ = self.shared.closed_tx.send(true);
        self.shared.abort_all_tunnels();
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

async fn recv_copy_event(
    rx: &mut mpsc::Receiver<CopyWireEvent>,
    timeout: Duration,
) -> Result<CopyWireEvent, ConsoleClientError> {
    match tokio::time::timeout(timeout, rx.recv()).await {
        Ok(Some(ev)) => Ok(ev),
        Ok(None) => Err(ConsoleClientError::TransportClosed(
            "copy stream closed unexpectedly".to_string(),
        )),
        Err(_) => Err(ConsoleClientError::TimedOut(format!(
            "copy operation timed out after {timeout:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use pumice_proto::wire::{
        ExecExit, ExecExitStatus, NetClose, NetCloseReason, NetData, NetOpen, NetOpenAck, Pong,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UnixListener};

    use super::*;

    async fn read_one_frame(stream: &mut UnixStream, buf: &mut Vec<u8>) -> Frame {
        let mut tmp = [0u8; 8192];
        loop {
            if let Some((frame, n)) = Frame::decode_stream(buf).unwrap() {
                buf.drain(..n);
                return frame;
            }
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading frame from client");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn write_frame(stream: &mut UnixStream, frame: Frame) {
        stream.write_all(&frame.encode().unwrap()).await.unwrap();
    }

    #[tokio::test]
    async fn console_client_handles_ready_ping_exec_cancel_copy_and_stale_epoch() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ctrl.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut rx_buf = Vec::new();

            let ready = AgentReady {
                protocol_version: 1,
                pid: 1,
                flags: 0,
            };
            write_frame(
                &mut conn,
                Frame::new(MsgType::AgentReady, FLAG_NONE, 0, 0, ready.encode()).unwrap(),
            )
            .await;

            let ping_frame = read_one_frame(&mut conn, &mut rx_buf).await;
            let ping = Ping::decode(&ping_frame.payload).unwrap();
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::Pong,
                    FLAG_NONE,
                    ping_frame.header.epoch_id,
                    ping_frame.header.req_id,
                    Pong { nonce: ping.nonce }.encode(),
                )
                .unwrap(),
            )
            .await;

            let exec_frame = read_one_frame(&mut conn, &mut rx_buf).await;
            let (req_id, ep) = (exec_frame.header.req_id, exec_frame.header.epoch_id);
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::ExecStdout,
                    FLAG_NONE,
                    ep,
                    req_id,
                    b"hello ".to_vec(),
                )
                .unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::ExecStderr,
                    FLAG_EOF,
                    ep,
                    req_id,
                    b"warn\n".to_vec(),
                )
                .unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(MsgType::ExecStdout, FLAG_EOF, ep, req_id, b"world".to_vec()).unwrap(),
            )
            .await;
            let exit = ExecExit {
                exit_code: 0,
                signal: 0,
                status: ExecExitStatus::Exited,
                duration_ms: 4,
                error_message: String::new(),
            };
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::ExecExit,
                    FLAG_NONE,
                    ep,
                    req_id,
                    exit.encode().unwrap(),
                )
                .unwrap(),
            )
            .await;

            let exec2 = read_one_frame(&mut conn, &mut rx_buf).await;
            let cancel = read_one_frame(&mut conn, &mut rx_buf).await;
            assert_eq!(cancel.header.msg_type, MsgType::ExecCancel);
            assert_eq!(cancel.header.req_id, exec2.header.req_id);
            let cancelled_exit = ExecExit {
                exit_code: -1,
                signal: 9,
                status: ExecExitStatus::Cancelled,
                duration_ms: 2,
                error_message: "cancelled".to_string(),
            };
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::ExecExit,
                    FLAG_NONE,
                    exec2.header.epoch_id,
                    exec2.header.req_id,
                    cancelled_exit.encode().unwrap(),
                )
                .unwrap(),
            )
            .await;

            let copy_in = read_one_frame(&mut conn, &mut rx_buf).await;
            let ack = CopyAck {
                initial_credit: 65_536,
                accepted_size: 11,
                mode: 0o644,
            };
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::CopyAck,
                    FLAG_NONE,
                    copy_in.header.epoch_id,
                    copy_in.header.req_id,
                    ack.encode(),
                )
                .unwrap(),
            )
            .await;
            let mut uploaded = Vec::new();
            loop {
                let f = read_one_frame(&mut conn, &mut rx_buf).await;
                uploaded.extend_from_slice(&f.payload);
                if f.header.is_eof() {
                    break;
                }
            }
            assert_eq!(uploaded, b"hello-guest");
            let done = CopyDone {
                bytes_transferred: 11,
                files_transferred: 1,
            };
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::CopyDone,
                    FLAG_NONE,
                    copy_in.header.epoch_id,
                    copy_in.header.req_id,
                    done.encode(),
                )
                .unwrap(),
            )
            .await;

            let ping2_frame = read_one_frame(&mut conn, &mut rx_buf).await;
            assert_eq!(ping2_frame.header.epoch_id, 5);
            let ping2 = Ping::decode(&ping2_frame.payload).unwrap();
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::Pong,
                    FLAG_NONE,
                    1,
                    ping2_frame.header.req_id,
                    Pong { nonce: 0xBAD }.encode(),
                )
                .unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::Pong,
                    FLAG_NONE,
                    5,
                    ping2_frame.header.req_id,
                    Pong { nonce: ping2.nonce }.encode(),
                )
                .unwrap(),
            )
            .await;
        });

        let client = ConsoleClient::connect_with_retry(&sock_path, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            client
                .wait_agent_ready(Duration::from_secs(2))
                .await
                .unwrap()
                .protocol_version,
            1
        );
        client.ping(Duration::from_secs(2)).await.unwrap();

        let mut handle = client
            .start_exec(ExecStart {
                timeout_ms: 5_000,
                cwd: "/".to_string(),
                argv: vec!["echo".into()],
                env: vec![],
                initial_data_credit: 65_536,
                ..Default::default()
            })
            .await
            .unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_seen = None;
        while let Some(ev) = handle.events.recv().await {
            match ev {
                ExecWireEvent::Stdout(b) => stdout.extend_from_slice(&b),
                ExecWireEvent::Stderr(b) => stderr.extend_from_slice(&b),
                ExecWireEvent::StdoutEof | ExecWireEvent::StderrEof => {}
                ExecWireEvent::Exit(ex) => {
                    exit_seen = Some(ex);
                    break;
                }
                ExecWireEvent::Error(c, m) => panic!("unexpected error: {c:?} {m}"),
            }
        }
        assert_eq!(stdout, b"hello world");
        assert_eq!(stderr, b"warn\n");
        assert_eq!(exit_seen.unwrap().exit_code, 0);

        let mut handle2 = client
            .start_exec(ExecStart {
                timeout_ms: 5_000,
                cwd: "/".to_string(),
                argv: vec!["sleep".into(), "60".into()],
                env: vec![],
                initial_data_credit: 65_536,
                ..Default::default()
            })
            .await
            .unwrap();
        client
            .cancel_exec(handle2.req_id, 9, CancelReason::UserCancelled)
            .await
            .unwrap();
        match handle2.events.recv().await.unwrap() {
            ExecWireEvent::Exit(ex) => assert_eq!(ex.status, ExecExitStatus::Cancelled),
            other => panic!("expected cancelled exit, got {other:?}"),
        }

        let (tx, rx) = mpsc::channel(4);
        tx.send(b"hello-".to_vec()).await.unwrap();
        tx.send(b"guest".to_vec()).await.unwrap();
        drop(tx);
        let done = client
            .copy_to_guest(
                "/tmp/f.txt".to_string(),
                CopyFormat::SingleFile,
                0o644,
                11,
                rx,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(done.bytes_transferred, 11);

        client.advance_epoch(5).await;
        assert_eq!(client.epoch_id(), 5);
        client.ping(Duration::from_secs(2)).await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn copy_from_guest_handles_port0_done_before_port1_chunks() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ctrl.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut rx_buf = Vec::new();
            let start = read_one_frame(&mut conn, &mut rx_buf).await;
            let (ep, req_id) = (start.header.epoch_id, start.header.req_id);

            let ack = CopyAck {
                initial_credit: 0,
                accepted_size: 12,
                mode: 0o644,
            };
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode()).unwrap(),
            )
            .await;

            let done = CopyDone {
                bytes_transferred: 12,
                files_transferred: 1,
            };
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode()).unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::CopyChunk,
                    FLAG_NONE,
                    ep,
                    req_id,
                    b"hello-world!".to_vec(),
                )
                .unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyChunk, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
            )
            .await;
        });

        let client = ConsoleClient::connect_with_retry(&sock_path, Duration::from_secs(2))
            .await
            .unwrap();
        let (_ack, data, done) = client
            .copy_from_guest(
                "/workspace/out.txt".to_string(),
                CopyFormat::SingleFile,
                1024,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(data, b"hello-world!");
        assert_eq!(done.bytes_transferred, 12);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn copy_from_guest_handles_port1_chunks_before_port0_ack() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ctrl.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut rx_buf = Vec::new();
            let start = read_one_frame(&mut conn, &mut rx_buf).await;
            let (ep, req_id) = (start.header.epoch_id, start.header.req_id);

            write_frame(
                &mut conn,
                Frame::new(
                    MsgType::CopyChunk,
                    FLAG_NONE,
                    ep,
                    req_id,
                    b"chunk-before-ack".to_vec(),
                )
                .unwrap(),
            )
            .await;
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyChunk, FLAG_EOF, ep, req_id, Vec::new()).unwrap(),
            )
            .await;
            let ack = CopyAck {
                initial_credit: 0,
                accepted_size: 16,
                mode: 0o644,
            };
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode()).unwrap(),
            )
            .await;
            let done = CopyDone {
                bytes_transferred: 16,
                files_transferred: 1,
            };
            write_frame(
                &mut conn,
                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode()).unwrap(),
            )
            .await;
        });

        let client = ConsoleClient::connect_with_retry(&sock_path, Duration::from_secs(2))
            .await
            .unwrap();
        let (ack, data, done) = client
            .copy_from_guest(
                "/workspace/out.txt".to_string(),
                CopyFormat::SingleFile,
                1024,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(ack.accepted_size, 16);
        assert_eq!(data, b"chunk-before-ack");
        assert_eq!(done.bytes_transferred, 16);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tunnel_relays_traffic_enforces_fail_closed_and_aborts_on_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ctrl.sock");
        let console_listener = UnixListener::bind(&sock_path).unwrap();

        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let (hold_tx, mut hold_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let (mut s1, _) = upstream_listener.accept().await.unwrap();
            let mut body = Vec::new();
            s1.read_to_end(&mut body).await.unwrap();
            s1.write_all(&body).await.unwrap();
            s1.shutdown().await.unwrap();

            let (mut s2, _) = upstream_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s2.read(&mut buf).await.unwrap();
            assert_eq!(n, 0, "expected host socket to close on rollback");
            let _ = hold_tx.send(());
        });

        let accept_task = tokio::spawn(async move {
            let (conn, _) = console_listener.accept().await.unwrap();
            conn
        });

        let client = ConsoleClient::connect_with_retry(&sock_path, Duration::from_secs(2))
            .await
            .unwrap();
        let mut guest_conn = accept_task.await.unwrap();
        let mut rx_buf = Vec::new();

        write_frame(
            &mut guest_conn,
            Frame::new(
                MsgType::NetOpen,
                FLAG_NONE,
                0,
                1,
                NetOpen {
                    conn_id: 1,
                    dst_port: 3128,
                    initial_credit: 65_536,
                }
                .encode(),
            )
            .unwrap(),
        )
        .await;
        let denied = read_one_frame(&mut guest_conn, &mut rx_buf).await;
        assert_eq!(denied.header.msg_type, MsgType::NetClose);
        let denied_msg = NetClose::decode(&denied.payload).unwrap();
        assert_eq!(denied_msg.conn_id, 1);
        assert_eq!(denied_msg.reason, NetCloseReason::PolicyDenied);

        client.set_net_open_handler(Some(Arc::new(move || Some(upstream_addr))));
        write_frame(
            &mut guest_conn,
            Frame::new(
                MsgType::NetOpen,
                FLAG_NONE,
                0,
                2,
                NetOpen {
                    conn_id: 2,
                    dst_port: 3128,
                    initial_credit: 64 * 1024,
                }
                .encode(),
            )
            .unwrap(),
        )
        .await;

        let ack_frame = read_one_frame(&mut guest_conn, &mut rx_buf).await;
        assert_eq!(ack_frame.header.msg_type, MsgType::NetOpenAck);
        let ack = NetOpenAck::decode(&ack_frame.payload).unwrap();
        assert_eq!(ack.conn_id, 2);
        assert!(ack.initial_credit > 0);

        let payload: Vec<u8> = (0usize..(200 * 1024))
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let mut off = 0usize;
        while off < payload.len() {
            let chunk = (payload.len() - off).min(32 * 1024);
            let is_last = off + chunk == payload.len();
            let flags = if is_last { FLAG_EOF } else { FLAG_NONE };
            write_frame(
                &mut guest_conn,
                Frame::new(
                    MsgType::NetData,
                    flags,
                    0,
                    2,
                    NetData {
                        conn_id: 2,
                        credit_bytes: 0,
                        data: payload[off..off + chunk].to_vec(),
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap(),
            )
            .await;
            off += chunk;
        }

        let mut echoed = Vec::new();
        loop {
            let f = read_one_frame(&mut guest_conn, &mut rx_buf).await;
            match f.header.msg_type {
                MsgType::NetData => {
                    let nd = NetData::decode(&f.payload).unwrap();
                    assert_eq!(nd.conn_id, 2);
                    echoed.extend_from_slice(&nd.data);
                    if !nd.data.is_empty() {
                        write_frame(
                            &mut guest_conn,
                            Frame::new(
                                MsgType::NetData,
                                FLAG_NONE,
                                0,
                                2,
                                NetData {
                                    conn_id: 2,
                                    credit_bytes: u32::try_from(nd.data.len()).unwrap(),
                                    data: Vec::new(),
                                }
                                .encode()
                                .unwrap(),
                            )
                            .unwrap(),
                        )
                        .await;
                    }
                    if f.header.is_eof() {
                        break;
                    }
                }
                MsgType::NetClose => break,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert_eq!(echoed, payload);
        let close2 = read_one_frame(&mut guest_conn, &mut rx_buf).await;
        assert_eq!(close2.header.msg_type, MsgType::NetClose);
        let close2_msg = NetClose::decode(&close2.payload).unwrap();
        assert_eq!(close2_msg.conn_id, 2);
        assert_eq!(close2_msg.reason, NetCloseReason::Normal);

        write_frame(
            &mut guest_conn,
            Frame::new(
                MsgType::NetOpen,
                FLAG_NONE,
                0,
                3,
                NetOpen {
                    conn_id: 3,
                    dst_port: 3128,
                    initial_credit: 64 * 1024,
                }
                .encode(),
            )
            .unwrap(),
        )
        .await;
        let ack3 = read_one_frame(&mut guest_conn, &mut rx_buf).await;
        assert_eq!(ack3.header.msg_type, MsgType::NetOpenAck);
        assert_eq!(client.active_tunnel_count(), 1);

        client.advance_epoch(1).await;
        assert_eq!(client.active_tunnel_count(), 0);
        tokio::time::timeout(Duration::from_secs(2), &mut hold_rx)
            .await
            .unwrap()
            .unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tunnel_delivers_early_error_response_when_proxy_closes_before_body_drains() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("ctrl.sock");
        let console_listener = UnixListener::bind(&sock_path).unwrap();

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let (mut s, _) = proxy_listener.accept().await.unwrap();
            let mut hdr = [0u8; 64];
            let _ = s.read(&mut hdr).await.unwrap();
            s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden")
                .await
                .unwrap();
            let _ = s.shutdown().await;
            drop(s);
            let _ = closed_tx.send(());
        });

        let accept_task = tokio::spawn(async move {
            let (conn, _) = console_listener.accept().await.unwrap();
            conn
        });

        let client = ConsoleClient::connect_with_retry(&sock_path, Duration::from_secs(2))
            .await
            .unwrap();
        client.set_net_open_handler(Some(Arc::new(move || Some(proxy_addr))));
        let mut guest_conn = accept_task.await.unwrap();
        let mut rx_buf = Vec::new();

        write_frame(
            &mut guest_conn,
            Frame::new(
                MsgType::NetOpen,
                FLAG_NONE,
                0,
                1,
                NetOpen {
                    conn_id: 1,
                    dst_port: 3128,
                    initial_credit: 64 * 1024,
                }
                .encode(),
            )
            .unwrap(),
        )
        .await;
        let ack = read_one_frame(&mut guest_conn, &mut rx_buf).await;
        assert_eq!(ack.header.msg_type, MsgType::NetOpenAck);

        write_frame(
            &mut guest_conn,
            Frame::new(
                MsgType::NetData,
                FLAG_NONE,
                0,
                1,
                NetData {
                    conn_id: 1,
                    credit_bytes: 0,
                    data: b"POST http://forbidden.test/ HTTP/1.1\r\n\r\n".to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap(),
        )
        .await;
        closed_rx.await.unwrap();

        for _ in 0..3 {
            write_frame(
                &mut guest_conn,
                Frame::new(
                    MsgType::NetData,
                    FLAG_NONE,
                    0,
                    1,
                    NetData {
                        conn_id: 1,
                        credit_bytes: 0,
                        data: vec![b'X'; 16 * 1024],
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap(),
            )
            .await;
        }

        let mut resp = Vec::new();
        loop {
            let f = read_one_frame(&mut guest_conn, &mut rx_buf).await;
            match f.header.msg_type {
                MsgType::NetData => {
                    let nd = NetData::decode(&f.payload).unwrap();
                    resp.extend_from_slice(&nd.data);
                    if f.header.is_eof() {
                        break;
                    }
                }
                MsgType::NetClose => {
                    let nc = NetClose::decode(&f.payload).unwrap();
                    panic!("unexpected NetClose before EOF: {nc:?}");
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert_eq!(
            String::from_utf8_lossy(&resp),
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden"
        );
        server_task.await.unwrap();
    }
}

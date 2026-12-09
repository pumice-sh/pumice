//! Persistent named PTY session registry, bounded scrollback ring buffer, and background
//! VirtioConsole event pump (`PtySession`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pumice_proto::v1::{CommandExit, PtySessionInfo, PtySessionState};
use pumice_proto::wire::{CancelReason, ErrorCode, ExecExit};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::debug;

use crate::baseline::now_unix_ms;
use crate::console_client::{ConsoleClient, ExecHandle, ExecWireEvent};
use crate::sandbox_state::{
    SandboxError, map_exit_status, map_wire_error_to_status, wait_optional_vmm_exit,
};
use crate::vmm_proc::VmmExitEvent;

/// Bounded per-session scrollback ring buffer capacity (256 KiB).
pub const DEFAULT_PTY_SCROLLBACK_BYTES: usize = 256 * 1024;
/// Maximum allowed length for a named PTY session identifier.
pub const MAX_PTY_SESSION_ID_LEN: usize = 64;

/// Output stream origin for a buffered or live PTY chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyStreamKind {
    Stdout,
    Stderr,
}

/// Live event broadcast from a persistent PTY session's reader pump to its attached viewer.
#[derive(Debug)]
pub enum PtyOutput {
    Chunk(PtyStreamKind, Vec<u8>),
    Exit(CommandExit),
    Error(tonic::Status),
}

/// Result of attaching a viewer to a [`PtySession`].
#[derive(Debug)]
pub enum AttachOutcome {
    Attached {
        viewer_id: u64,
        replay: Vec<(PtyStreamKind, Vec<u8>)>,
        live_rx: mpsc::UnboundedReceiver<PtyOutput>,
    },
    AlreadyExited {
        replay: Vec<(PtyStreamKind, Vec<u8>)>,
        exit: CommandExit,
    },
    Terminated(String),
}

pub(crate) fn validate_pty_session_id(id: &str) -> Result<(), SandboxError> {
    if id.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "pty.session_id must not be empty".to_string(),
        ));
    }
    if id.len() > MAX_PTY_SESSION_ID_LEN {
        return Err(SandboxError::InvalidArgument(format!(
            "pty.session_id exceeds maximum length of {MAX_PTY_SESSION_ID_LEN} bytes"
        )));
    }
    if id == "." || id == ".." {
        return Err(SandboxError::InvalidArgument(format!(
            "invalid pty.session_id '{id}'"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::InvalidArgument(format!(
            "pty.session_id '{id}' contains invalid characters; only ASCII letters, digits, '-', \
             '_', and '.' are allowed"
        )));
    }
    Ok(())
}

/// Bounded FIFO byte-ring preserving stream kind (`Stdout`/`Stderr`) for scrollback replay.
#[derive(Debug)]
pub struct ScrollbackRing {
    chunks: VecDeque<(PtyStreamKind, Vec<u8>)>,
    total_bytes: usize,
    capacity: usize,
}

impl ScrollbackRing {
    /// Create a new scrollback ring with at most `capacity` retained bytes.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            chunks: VecDeque::new(),
            total_bytes: 0,
            capacity,
        }
    }

    /// Total bytes currently retained in the ring buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.total_bytes
    }

    /// Return `true` when the ring buffer contains zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total_bytes == 0
    }

    /// Append a chunk, evicting the oldest bytes if total retained bytes exceed `capacity`.
    pub fn push(&mut self, kind: PtyStreamKind, data: &[u8]) {
        if data.is_empty() || self.capacity == 0 {
            return;
        }
        if data.len() >= self.capacity {
            self.chunks.clear();
            let tail = data[data.len() - self.capacity..].to_vec();
            self.total_bytes = tail.len();
            self.chunks.push_back((kind, tail));
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.chunks.push_back((kind, data.to_vec()));
        while self.total_bytes > self.capacity {
            let excess = self.total_bytes - self.capacity;
            if let Some((_, front)) = self.chunks.front_mut() {
                if front.len() <= excess {
                    self.total_bytes -= front.len();
                    self.chunks.pop_front();
                } else {
                    front.drain(..excess);
                    self.total_bytes -= excess;
                }
            } else {
                self.total_bytes = 0;
                break;
            }
        }
    }

    /// Snapshot up to the trailing `max_bytes` from the ring buffer in chronological order.
    #[must_use]
    pub fn snapshot_tail(&self, max_bytes: usize) -> Vec<(PtyStreamKind, Vec<u8>)> {
        if max_bytes == 0 || self.total_bytes == 0 {
            return Vec::new();
        }
        let mut skip = self.total_bytes.saturating_sub(max_bytes);
        let mut out = Vec::with_capacity(self.chunks.len());
        for (kind, chunk) in &self.chunks {
            if skip >= chunk.len() {
                skip -= chunk.len();
                continue;
            }
            if skip > 0 {
                out.push((*kind, chunk[skip..].to_vec()));
                skip = 0;
            } else {
                out.push((*kind, chunk.clone()));
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
enum SessionLifecycle {
    Attached,
    Detached,
    Exited(CommandExit),
    Terminated(String),
}

#[derive(Debug)]
struct ActiveViewer {
    viewer_id: u64,
    tx: mpsc::UnboundedSender<PtyOutput>,
    abort_tx: oneshot::Sender<String>,
}

#[derive(Debug)]
struct PtySessionInner {
    cols: u16,
    rows: u16,
    last_attached_unix_ms: u64,
    scrollback: ScrollbackRing,
    lifecycle: SessionLifecycle,
    viewer: Option<ActiveViewer>,
}

/// Persistent named PTY session backed by a guest `ExecHandle` and background reader pump.
#[derive(Debug)]
pub struct PtySession {
    sandbox_id: String,
    session_id: String,
    req_id: u64,
    argv: Vec<String>,
    term: String,
    detach_on_disconnect: bool,
    created_at_unix_ms: u64,
    next_viewer_id: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    inner: Mutex<PtySessionInner>,
}

impl PtySession {
    /// Create a persistent [`PtySession`] wrapping `exec_handle` and spawn its background reader
    /// pump task.
    #[expect(
        clippy::too_many_arguments,
        reason = "constructs persistent PTY session state from validated gRPC launch parameters"
    )]
    #[must_use]
    pub fn spawn_from_exec(
        sandbox_id: String,
        session_id: String,
        argv: Vec<String>,
        cols: u16,
        rows: u16,
        term: String,
        detach_on_disconnect: bool,
        console: Arc<ConsoleClient>,
        exec_handle: ExecHandle,
        vmm_exit_rx: Option<watch::Receiver<Option<VmmExitEvent>>>,
    ) -> Arc<Self> {
        let now = now_unix_ms();
        let req_id = exec_handle.req_id;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let session = Arc::new(Self {
            sandbox_id,
            session_id,
            req_id,
            argv,
            term,
            detach_on_disconnect,
            created_at_unix_ms: now,
            next_viewer_id: AtomicU64::new(1),
            shutdown_tx,
            inner: Mutex::new(PtySessionInner {
                cols,
                rows,
                last_attached_unix_ms: now,
                scrollback: ScrollbackRing::new(DEFAULT_PTY_SCROLLBACK_BYTES),
                lifecycle: SessionLifecycle::Detached,
                viewer: None,
            }),
        });

        let pump_session = Arc::clone(&session);
        tokio::spawn(async move {
            pump_session
                .run_reader_pump(console, exec_handle, vmm_exit_rx, shutdown_rx)
                .await;
        });

        session
    }

    /// Underlying `ConsoleClient` execution `req_id`.
    #[must_use]
    pub const fn req_id(&self) -> u64 {
        self.req_id
    }

    /// Whether disconnecting the attached gRPC viewer should keep the guest PTY process alive.
    #[must_use]
    pub const fn detach_on_disconnect(&self) -> bool {
        self.detach_on_disconnect
    }

    /// Return `true` while the underlying guest process is still running (`Attached` or
    /// `Detached`).
    #[must_use]
    pub fn is_alive(&self) -> bool {
        let inner = self.inner.lock().expect("pty session lock poisoned");
        matches!(
            inner.lifecycle,
            SessionLifecycle::Attached | SessionLifecycle::Detached
        )
    }

    /// Snapshot protobuf [`PtySessionInfo`] metadata for `ListPtySessions`.
    #[must_use]
    pub fn info(&self) -> PtySessionInfo {
        let inner = self.inner.lock().expect("pty session lock poisoned");
        let (state, exit) = match &inner.lifecycle {
            SessionLifecycle::Attached => (PtySessionState::Attached, None),
            SessionLifecycle::Detached => (PtySessionState::Detached, None),
            SessionLifecycle::Exited(exit) => (PtySessionState::Exited, Some(exit.clone())),
            SessionLifecycle::Terminated(reason) => (
                PtySessionState::Exited,
                Some(CommandExit {
                    exit_code: -1,
                    signal: 0,
                    status: pumice_proto::v1::CommandExitStatus::Cancelled as i32,
                    duration_ms: 0,
                    error_message: reason.clone(),
                }),
            ),
        };
        PtySessionInfo {
            session_id: self.session_id.clone(),
            sandbox_id: self.sandbox_id.clone(),
            state: state as i32,
            argv: self.argv.clone(),
            cols: u32::from(inner.cols),
            rows: u32::from(inner.rows),
            term: self.term.clone(),
            created_at_unix_ms: self.created_at_unix_ms,
            last_attached_unix_ms: inner.last_attached_unix_ms,
            buffered_bytes: u64::try_from(inner.scrollback.len()).unwrap_or(u64::MAX),
            exit,
            detach_on_disconnect: self.detach_on_disconnect,
        }
    }

    /// Atomically attach a new viewer, taking a bounded scrollback snapshot and handing off from
    /// any existing viewer.
    pub fn attach(&self, replay_bytes: usize, abort_tx: oneshot::Sender<String>) -> AttachOutcome {
        let viewer_id = self.next_viewer_id.fetch_add(1, Ordering::Relaxed);
        let (outcome, old_viewer) = {
            let mut inner = self.inner.lock().expect("pty session lock poisoned");
            let replay = inner.scrollback.snapshot_tail(replay_bytes);
            match &inner.lifecycle {
                SessionLifecycle::Exited(exit) => (
                    AttachOutcome::AlreadyExited {
                        replay,
                        exit: exit.clone(),
                    },
                    None,
                ),
                SessionLifecycle::Terminated(reason) => {
                    (AttachOutcome::Terminated(reason.clone()), None)
                }
                SessionLifecycle::Attached | SessionLifecycle::Detached => {
                    let old_viewer = inner.viewer.take();
                    let (tx, rx) = mpsc::unbounded_channel();
                    inner.viewer = Some(ActiveViewer {
                        viewer_id,
                        tx,
                        abort_tx,
                    });
                    inner.lifecycle = SessionLifecycle::Attached;
                    inner.last_attached_unix_ms = now_unix_ms();
                    (
                        AttachOutcome::Attached {
                            viewer_id,
                            replay,
                            live_rx: rx,
                        },
                        old_viewer,
                    )
                }
            }
        };

        if let Some(prev) = old_viewer {
            let _ = prev
                .abort_tx
                .send("PTY session attached by another viewer".to_string());
        }
        outcome
    }

    /// Detach the current viewer only if `viewer_id` is still the active viewer.
    ///
    /// Returns `true` if this call detached `viewer_id`, or `false` if another viewer had already
    /// superseded it (or the session was already detached/terminated).
    pub fn detach_if_viewer(&self, viewer_id: u64) -> bool {
        let mut inner = self.inner.lock().expect("pty session lock poisoned");
        let matches_viewer = inner
            .viewer
            .as_ref()
            .is_some_and(|v| v.viewer_id == viewer_id);
        if matches_viewer {
            inner.viewer = None;
            if matches!(inner.lifecycle, SessionLifecycle::Attached) {
                inner.lifecycle = SessionLifecycle::Detached;
            }
            true
        } else {
            false
        }
    }

    /// Return `true` if `viewer_id` is still the currently attached viewer.
    #[must_use]
    pub fn is_current_viewer(&self, viewer_id: u64) -> bool {
        let inner = self.inner.lock().expect("pty session lock poisoned");
        inner
            .viewer
            .as_ref()
            .is_some_and(|v| v.viewer_id == viewer_id)
    }

    /// Record the latest PTY window dimensions after a successful resize.
    pub fn update_winsize(&self, cols: u16, rows: u16) {
        let mut inner = self.inner.lock().expect("pty session lock poisoned");
        inner.cols = cols;
        inner.rows = rows;
    }

    /// Return the current PTY `(cols, rows)` dimensions.
    #[must_use]
    pub fn winsize(&self) -> (u16, u16) {
        let inner = self.inner.lock().expect("pty session lock poisoned");
        (inner.cols, inner.rows)
    }

    /// Synchronously detach any active viewer and signal the background pump to exit.
    pub fn terminate_sync(&self, reason: String) {
        let old_viewer = {
            let mut inner = self.inner.lock().expect("pty session lock poisoned");
            if matches!(
                inner.lifecycle,
                SessionLifecycle::Attached | SessionLifecycle::Detached
            ) {
                inner.lifecycle = SessionLifecycle::Terminated(reason.clone());
            }
            inner.viewer.take()
        };
        if let Some(viewer) = old_viewer {
            let _ = viewer.abort_tx.send(reason);
        }
        let _ = self.shutdown_tx.send(true);
    }

    /// Cancel the guest process (if alive), abort any attached viewer, and stop the pump.
    pub async fn close_and_cancel(
        &self,
        console: Option<&ConsoleClient>,
        signal: i32,
        reason: String,
    ) {
        let (was_alive, old_viewer) = {
            let mut inner = self.inner.lock().expect("pty session lock poisoned");
            let was_alive = matches!(
                inner.lifecycle,
                SessionLifecycle::Attached | SessionLifecycle::Detached
            );
            if was_alive {
                inner.lifecycle = SessionLifecycle::Terminated(reason.clone());
            }
            (was_alive, inner.viewer.take())
        };
        if let Some(viewer) = old_viewer {
            let _ = viewer.abort_tx.send(reason);
        }
        let _ = self.shutdown_tx.send(true);
        if was_alive && let Some(c) = console {
            let sig = if signal > 0 { signal } else { libc::SIGKILL };
            let _ = c
                .cancel_exec(self.req_id, sig, CancelReason::UserCancelled)
                .await;
            c.unregister_exec(self.req_id).await;
        }
    }

    fn push_chunk(&self, kind: PtyStreamKind, bytes: Vec<u8>) {
        let mut inner = self.inner.lock().expect("pty session lock poisoned");
        inner.scrollback.push(kind, &bytes);
        if let Some(viewer) = &inner.viewer
            && viewer.tx.send(PtyOutput::Chunk(kind, bytes)).is_err()
        {
            inner.viewer = None;
            if self.detach_on_disconnect && matches!(inner.lifecycle, SessionLifecycle::Attached) {
                inner.lifecycle = SessionLifecycle::Detached;
            }
        }
    }

    fn finish_with_exit(&self, exit: ExecExit) {
        let cmd_exit = CommandExit {
            exit_code: exit.exit_code,
            signal: exit.signal,
            status: map_exit_status(exit.status) as i32,
            duration_ms: exit.duration_ms,
            error_message: exit.error_message,
        };
        let mut inner = self.inner.lock().expect("pty session lock poisoned");
        if matches!(
            inner.lifecycle,
            SessionLifecycle::Attached | SessionLifecycle::Detached
        ) {
            inner.lifecycle = SessionLifecycle::Exited(cmd_exit.clone());
        }
        if let Some(viewer) = inner.viewer.take() {
            let _ = viewer.tx.send(PtyOutput::Exit(cmd_exit));
        }
    }

    fn finish_with_error(&self, reason: String, status: tonic::Status) {
        let mut inner = self.inner.lock().expect("pty session lock poisoned");
        if matches!(
            inner.lifecycle,
            SessionLifecycle::Attached | SessionLifecycle::Detached
        ) {
            inner.lifecycle = SessionLifecycle::Terminated(reason);
        }
        if let Some(viewer) = inner.viewer.take() {
            let _ = viewer.tx.send(PtyOutput::Error(status));
        }
    }

    async fn run_reader_pump(
        self: Arc<Self>,
        console: Arc<ConsoleClient>,
        mut exec_handle: ExecHandle,
        mut vmm_exit_rx: Option<watch::Receiver<Option<VmmExitEvent>>>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut stdout_eof = false;
        let mut stderr_eof = false;
        let mut pending_exit: Option<ExecExit> = None;
        let mut exit_drain_deadline: Option<tokio::time::Instant> = None;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if stdout_eof
                && stderr_eof
                && let Some(exit) = pending_exit.take()
            {
                self.finish_with_exit(exit);
                break;
            }

            let drain_sleep = async {
                if let Some(deadline) = exit_drain_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };

            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = wait_optional_vmm_exit(&mut vmm_exit_rx) => {
                    self.finish_with_error(
                        "sandbox VMM exited unexpectedly during PTY session".to_string(),
                        tonic::Status::internal(
                            "sandbox VMM exited unexpectedly during command execution",
                        ),
                    );
                    break;
                }
                maybe_ev = exec_handle.events.recv() => {
                    match maybe_ev {
                        Some(ExecWireEvent::Stdout(bytes)) => {
                            self.push_chunk(PtyStreamKind::Stdout, bytes);
                        }
                        Some(ExecWireEvent::Stderr(bytes)) => {
                            self.push_chunk(PtyStreamKind::Stderr, bytes);
                        }
                        Some(ExecWireEvent::StdoutEof) => {
                            stdout_eof = true;
                        }
                        Some(ExecWireEvent::StderrEof) => {
                            stderr_eof = true;
                        }
                        Some(ExecWireEvent::Exit(exit)) => {
                            let expect_eofs = matches!(
                                exit.status,
                                pumice_proto::wire::ExecExitStatus::Exited
                                    | pumice_proto::wire::ExecExitStatus::Signaled
                            );
                            if !expect_eofs || (stdout_eof && stderr_eof) {
                                self.finish_with_exit(exit);
                                break;
                            }
                            pending_exit = Some(exit);
                            exit_drain_deadline =
                                Some(tokio::time::Instant::now() + Duration::from_millis(100));
                        }
                        Some(ExecWireEvent::Error(code, msg)) => {
                            if code == ErrorCode::NotFound
                                && let Some(exit) = pending_exit.take()
                            {
                                self.finish_with_exit(exit);
                                break;
                            }
                            if code != ErrorCode::Busy {
                                let _ = console
                                    .cancel_exec(
                                        self.req_id,
                                        libc::SIGKILL,
                                        CancelReason::UserCancelled,
                                    )
                                    .await;
                            }
                            self.finish_with_error(
                                msg.clone(),
                                map_wire_error_to_status(code, msg),
                            );
                            break;
                        }
                        None => {
                            if let Some(exit) = pending_exit.take() {
                                self.finish_with_exit(exit);
                            } else {
                                self.finish_with_error(
                                    "console stream closed before CommandExit".to_string(),
                                    tonic::Status::aborted(
                                        "console stream closed before CommandExit",
                                    ),
                                );
                            }
                            break;
                        }
                    }
                }
                () = drain_sleep => {
                    if let Some(exit) = pending_exit.take() {
                        self.finish_with_exit(exit);
                    }
                    break;
                }
            }
        }

        debug!(
            sandbox_id = %self.sandbox_id,
            session_id = %self.session_id,
            req_id = self.req_id,
            "persistent PTY reader pump finished"
        );
        console.unregister_exec(self.req_id).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_session_id_accepts_safe_and_rejects_unsafe() {
        for ok in ["dev", "build-1", "agent_01", "v1.2", "A"] {
            assert!(
                validate_pty_session_id(ok).is_ok(),
                "expected valid session_id: {ok}"
            );
        }
        let too_long = "a".repeat(MAX_PTY_SESSION_ID_LEN + 1);
        for bad in [
            "", ".", "..", "../etc", "a/b", "a\\b", "a b", "a\0b", "a$b", &too_long,
        ] {
            assert!(
                validate_pty_session_id(bad).is_err(),
                "expected invalid session_id: {bad:?}"
            );
        }
    }

    #[test]
    fn scrollback_ring_bounds_capacity_and_tails_accurately() {
        let mut ring = ScrollbackRing::new(10);
        ring.push(PtyStreamKind::Stdout, b"12345");
        ring.push(PtyStreamKind::Stderr, b"67890");
        assert_eq!(ring.len(), 10);

        ring.push(PtyStreamKind::Stdout, b"abc");
        assert_eq!(ring.len(), 10);
        let all = ring.snapshot_tail(100);
        let flattened: Vec<u8> = all.iter().flat_map(|(_, b)| b.iter().copied()).collect();
        assert_eq!(flattened, b"4567890abc");

        let last4 = ring.snapshot_tail(4);
        let flat4: Vec<u8> = last4.iter().flat_map(|(_, b)| b.iter().copied()).collect();
        assert_eq!(flat4, b"0abc");

        assert!(ring.snapshot_tail(0).is_empty());

        ring.push(PtyStreamKind::Stdout, b"0123456789XYZ");
        assert_eq!(ring.len(), 10);
        let big = ring.snapshot_tail(10);
        assert_eq!(big, vec![(PtyStreamKind::Stdout, b"3456789XYZ".to_vec())]);
    }

    #[tokio::test]
    async fn pending_exit_survives_late_not_found_wire_error_during_drain() {
        use pumice_proto::wire::{
            ErrorPayload, ExecExitStatus, ExecStart, FLAG_NONE, Frame, MsgType,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("pty-pump-drain.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp_buf = [0u8; 4096];
            let start = loop {
                if let Some((f, n)) = Frame::decode_stream(&buf).unwrap() {
                    buf.drain(..n);
                    break f;
                }
                let n = conn.read(&mut tmp_buf).await.unwrap();
                buf.extend_from_slice(&tmp_buf[..n]);
            };
            assert_eq!(start.header.msg_type, MsgType::ExecStart);

            let exit_frame = Frame::new(
                MsgType::ExecExit,
                FLAG_NONE,
                start.header.epoch_id,
                start.header.req_id,
                ExecExit {
                    exit_code: 0,
                    signal: 0,
                    status: ExecExitStatus::Exited,
                    duration_ms: 1,
                    error_message: String::new(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
            .encode()
            .unwrap();
            let err_frame = Frame::new(
                MsgType::Error,
                FLAG_NONE,
                start.header.epoch_id,
                start.header.req_id,
                ErrorPayload {
                    code: ErrorCode::NotFound,
                    message: "no active execution for exec_id".to_string(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
            .encode()
            .unwrap();
            conn.write_all(&[exit_frame, err_frame].concat())
                .await
                .unwrap();
            while conn.read(&mut tmp_buf).await.unwrap_or(0) > 0 {}
        });

        let console = Arc::new(
            ConsoleClient::connect_with_retry(&sock, Duration::from_secs(2))
                .await
                .unwrap(),
        );
        let exec_handle = console
            .start_exec(ExecStart {
                timeout_ms: 0,
                cwd: "/".into(),
                argv: vec!["/bin/sh".into()],
                env: Vec::new(),
                initial_data_credit: 0,
                tty: true,
                cols: 80,
                rows: 24,
            })
            .await
            .unwrap();
        let session = PtySession::spawn_from_exec(
            "sb".into(),
            "dev".into(),
            vec!["/bin/sh".into()],
            80,
            24,
            "xterm-256color".into(),
            true,
            Arc::clone(&console),
            exec_handle,
            None,
        );
        let (_v_tx, _v_rx) = oneshot::channel();
        let outcome = session.attach(0, _v_tx);
        let mut live_rx = match outcome {
            AttachOutcome::Attached { live_rx, .. } => live_rx,
            other => panic!("expected Attached, got {other:?}"),
        };

        let ev = tokio::time::timeout(Duration::from_secs(2), live_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(ev, PtyOutput::Exit(ref ex) if ex.exit_code == 0),
            "expected Exit(0), got {ev:?}"
        );
        let info = session.info();
        assert_eq!(info.state, PtySessionState::Exited as i32);
        assert_eq!(info.exit.unwrap().exit_code, 0);

        drop(console);
        server.await.unwrap();
    }
}

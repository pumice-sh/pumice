//! Command execution, PTY sessions, process-group cancellation, detached daemon survival, and
//! zombie reaping.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};
use std::{io, ptr};

use pumice_proto::wire::{
    CancelReason, DEFAULT_FLOW_CREDIT, ErrorCode, ErrorPayload, ExecCancel, ExecExit,
    ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame, MsgType, PtyResize,
};

use crate::pty;
use crate::transport::{PortChannel, set_nonblock_cloexec};

const EXIT_DRAIN_GRACE: Duration = Duration::from_millis(50);

const PIPE_READ_CHUNK: usize = 64 * 1024;

const MAX_STDIN_BUFFER: usize = 1024 * 1024;

/// High-water mark on Port 1 TX queue above which pipe/PTY reads pause to avoid OOM
/// and keep Port 0 completely unblocked.
pub const DATA_TX_HIGH_WATER: usize = 256 * 1024;

/// Low-water mark below which paused pipe/PTY reads resume.
pub const DATA_TX_LOW_WATER: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeKind {
    Stdout,
    Stderr,
    Stdin,
    PtyMaster,
}

#[derive(Debug)]
enum ExitState {
    Running,
    ExitedWaitDrain {
        exit_code: i32,
        signal: i32,
        status: ExecExitStatus,
        duration_ms: u64,
        drain_deadline: Instant,
    },
    Cancelling {
        reason: CancelReason,
    },
}

#[derive(Debug)]
struct ActiveExec {
    req_id: u64,
    epoch_id: u64,
    pid: libc::pid_t,
    pgid: libc::pid_t,
    started_at: Instant,
    deadline: Option<Instant>,
    stdout_fd: Option<OwnedFd>,
    stderr_fd: Option<OwnedFd>,
    stdin_fd: Option<OwnedFd>,
    pty_fd: Option<OwnedFd>,
    stdout_paused: bool,
    stderr_paused: bool,
    pty_in_armed: bool,
    pty_out_armed: bool,
    stdin_out_armed: bool,
    stdin_buf: VecDeque<u8>,
    stdin_eof_requested: bool,
    stdin_closed: bool,
    stdin_any_written: bool,
    last_stdin_was_newline: bool,
    stdout_eof_sent: bool,
    stderr_eof_sent: bool,
    pty_eof: bool,
    data_credit: u64,
    exit_state: ExitState,
}

impl ActiveExec {
    const fn has_open_output_fds(&self) -> bool {
        self.stdout_fd.is_some()
            || self.stderr_fd.is_some()
            || (self.pty_fd.is_some() && !self.pty_eof)
    }
}

/// Manages active guest command executions, pipe/PTY FDs, and orphan reaping.
#[derive(Debug)]
pub struct ExecManager {
    active: HashMap<u64, ActiveExec>,
    pid_to_req: HashMap<libc::pid_t, u64>,
    fd_to_pipe: HashMap<RawFd, (u64, PipeKind)>,
    reaped_orphans: u64,
}

impl ExecManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            pid_to_req: HashMap::new(),
            fd_to_pipe: HashMap::new(),
            reaped_orphans: 0,
        }
    }

    /// Look up which active execution owns a pipe or PTY FD.
    #[must_use]
    pub fn lookup_pipe_fd(&self, fd: RawFd) -> Option<(u64, PipeKind)> {
        self.fd_to_pipe.get(&fd).copied()
    }

    /// Start a new command from an `ExecStart` control frame.
    pub fn start_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        req: ExecStart,
    ) {
        if self.active.contains_key(&req_id) {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::Busy,
                "duplicate active req_id",
            );
            return;
        }
        if req.argv.is_empty() {
            send_spawn_error(ctrl, epoch_id, req_id, "argv must not be empty");
            return;
        }

        let started_at = Instant::now();
        match spawn_child(&req) {
            Ok((pid, io_handles)) => {
                let credit = if req.initial_data_credit == 0 {
                    u64::from(DEFAULT_FLOW_CREDIT)
                } else {
                    u64::from(req.initial_data_credit)
                };
                let deadline = if req.timeout_ms > 0 {
                    Some(started_at + Duration::from_millis(req.timeout_ms))
                } else {
                    None
                };

                let (stdout_fd, stderr_fd, stdin_fd, pty_fd, pty_in_armed) = match io_handles {
                    SpawnedIo::Pipes {
                        stdout,
                        stderr,
                        stdin,
                    } => {
                        let raw_out = stdout.as_raw_fd();
                        let raw_err = stderr.as_raw_fd();
                        let raw_in = stdin.as_raw_fd();
                        let _ = epoll_add(epoll_fd, raw_out, libc::EPOLLIN as u32);
                        let _ = epoll_add(epoll_fd, raw_err, libc::EPOLLIN as u32);
                        self.fd_to_pipe.insert(raw_out, (req_id, PipeKind::Stdout));
                        self.fd_to_pipe.insert(raw_err, (req_id, PipeKind::Stderr));
                        self.fd_to_pipe.insert(raw_in, (req_id, PipeKind::Stdin));
                        (Some(stdout), Some(stderr), Some(stdin), None, false)
                    }
                    SpawnedIo::Pty { master } => {
                        let raw_pty = master.as_raw_fd();
                        let _ = epoll_add(epoll_fd, raw_pty, libc::EPOLLIN as u32);
                        self.fd_to_pipe
                            .insert(raw_pty, (req_id, PipeKind::PtyMaster));
                        (None, None, None, Some(master), true)
                    }
                };

                self.pid_to_req.insert(pid, req_id);
                self.active.insert(
                    req_id,
                    ActiveExec {
                        req_id,
                        epoch_id,
                        pid,
                        pgid: pid,
                        started_at,
                        deadline,
                        stdout_fd,
                        stderr_fd,
                        stdin_fd,
                        pty_fd,
                        stdout_paused: false,
                        stderr_paused: false,
                        pty_in_armed,
                        pty_out_armed: false,
                        stdin_out_armed: false,
                        stdin_buf: VecDeque::new(),
                        stdin_eof_requested: false,
                        stdin_closed: false,
                        stdin_any_written: false,
                        last_stdin_was_newline: false,
                        stdout_eof_sent: false,
                        stderr_eof_sent: false,
                        pty_eof: false,
                        data_credit: credit,
                        exit_state: ExitState::Running,
                    },
                );
            }
            Err(msg) => {
                send_spawn_error(ctrl, epoch_id, req_id, &msg);
            }
        }
    }

    /// Update the live PTY window size (`TIOCSWINSZ`) for an active PTY execution.
    pub fn resize_pty(
        &self,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        resize: PtyResize,
    ) {
        let target_id = if resize.exec_id != 0 {
            resize.exec_id
        } else {
            req_id
        };
        let Some(exec) = self.active.get(&target_id) else {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::NotFound,
                "no active execution for exec_id",
            );
            return;
        };
        let Some(pty_fd) = exec.pty_fd.as_ref() else {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::InvalidArgument,
                "execution is not a PTY session",
            );
            return;
        };
        if exec.pty_eof {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::NotFound,
                "PTY session has already closed",
            );
            return;
        }
        if let Err(err) = pty::set_winsize(pty_fd.as_raw_fd(), resize.cols, resize.rows) {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::IoError,
                &format!("TIOCSWINSZ failed: {err}"),
            );
        }
    }

    /// Queue host-to-guest `ExecStdin` bytes (and optional EOF) into a child stdin pipe or PTY.
    pub fn handle_stdin(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        epoch_id: u64,
        req_id_hint: u64,
        msg: ExecStdin,
    ) {
        let target_id = if msg.exec_id != 0 {
            msg.exec_id
        } else {
            req_id_hint
        };
        let Some(exec) = self.active.get_mut(&target_id) else {
            return;
        };
        if exec.stdin_closed {
            return;
        }

        if !msg.data.is_empty() {
            if !exec.stdin_buf.is_empty() {
                flush_stdin(epoll_fd, &mut self.fd_to_pipe, exec);
            }
            if exec.stdin_buf.len().saturating_add(msg.data.len()) > MAX_STDIN_BUFFER {
                exec.stdin_eof_requested = true;
                exec.stdin_closed = true;
                send_error(
                    ctrl,
                    epoch_id,
                    target_id,
                    ErrorCode::ResourceExhausted,
                    "stdin buffer exceeded 1 MiB limit",
                );
                flush_stdin(epoll_fd, &mut self.fd_to_pipe, exec);
                return;
            }
            exec.stdin_any_written = true;
            exec.last_stdin_was_newline = matches!(msg.data.last(), Some(b'\n' | b'\r'));
            exec.stdin_buf.extend(&msg.data);
        }

        if msg.eof {
            exec.stdin_eof_requested = true;
            exec.stdin_closed = true;
            if let Some(pty_fd) = exec.pty_fd.as_ref()
                && pty::is_canonical_mode(pty_fd.as_raw_fd())
            {
                let veof = pty::veof_byte(pty_fd.as_raw_fd());
                if exec.stdin_buf.back().copied() != Some(veof) {
                    if !exec.stdin_any_written || exec.last_stdin_was_newline {
                        exec.stdin_buf.push_back(veof);
                    } else {
                        exec.stdin_buf.push_back(veof);
                        exec.stdin_buf.push_back(veof);
                    }
                }
            }
        }

        flush_stdin(epoll_fd, &mut self.fd_to_pipe, exec);
    }

    /// Cancel an active command by killing its entire process group (`kill(-pgid, SIGKILL)`).
    pub fn cancel_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        epoch_id: u64,
        req_id: u64,
        cancel: ExecCancel,
    ) {
        let Some(exec) = self.active.get_mut(&req_id) else {
            send_error(
                ctrl,
                epoch_id,
                req_id,
                ErrorCode::NotFound,
                "no active execution for req_id",
            );
            return;
        };

        exec.epoch_id = epoch_id;
        let sig = if cancel.signal <= 0 {
            libc::SIGKILL
        } else {
            cancel.signal
        };

        // SAFETY: pgid > 0 (child pid), valid signal number.
        unsafe {
            libc::kill(-exec.pgid, sig);
            if sig != libc::SIGKILL {
                libc::kill(-exec.pgid, libc::SIGKILL);
            }
            libc::kill(exec.pid, libc::SIGKILL);
        }
        close_exec_pipes(epoll_fd, &mut self.fd_to_pipe, exec);

        match exec.exit_state {
            ExitState::ExitedWaitDrain { .. } => {
                self.finalize_exec(
                    epoll_fd,
                    ctrl,
                    data,
                    req_id,
                    (
                        -libc::SIGKILL,
                        libc::SIGKILL,
                        cancel_reason_to_status(cancel.reason),
                    ),
                );
            }
            ExitState::Running | ExitState::Cancelling { .. } => {
                exec.exit_state = ExitState::Cancelling {
                    reason: cancel.reason,
                };
                self.reap_children(epoll_fd, ctrl, data);
            }
        }
    }

    /// Grant additional Port 1 data credit for an active execution and resume paused pipes/PTY.
    pub fn add_flow_credit(
        &mut self,
        epoll_fd: RawFd,
        data: &PortChannel,
        req_id: u64,
        credit_bytes: u32,
    ) {
        if let Some(exec) = self.active.get_mut(&req_id) {
            exec.data_credit = exec.data_credit.saturating_add(u64::from(credit_bytes));
            if data.queued_tx_bytes() <= DATA_TX_LOW_WATER && exec.data_credit > 0 {
                resume_exec_pipes(epoll_fd, exec);
            }
        }
    }

    /// Resume any backpressured pipes/PTYs once Port 1 TX queue drops below the low-water mark.
    pub fn maybe_resume_pipes(&mut self, epoll_fd: RawFd, data: &PortChannel) {
        if data.queued_tx_bytes() > DATA_TX_LOW_WATER {
            return;
        }
        for exec in self.active.values_mut() {
            if exec.data_credit > 0 {
                resume_exec_pipes(epoll_fd, exec);
            }
        }
    }

    /// Service `epoll` readiness on a child stdout/stderr/stdin pipe or PTY master FD.
    pub fn handle_pipe_event(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        req_id: u64,
        kind: PipeKind,
        events: u32,
    ) {
        let mut ready_to_finalize: Option<(i32, i32, ExecExitStatus)> = None;

        if let Some(exec) = self.active.get_mut(&req_id) {
            match kind {
                PipeKind::Stdin => {
                    if (events & ((libc::EPOLLERR | libc::EPOLLHUP) as u32)) != 0 {
                        exec.stdin_buf.clear();
                        exec.stdin_closed = true;
                        close_single_pipe(epoll_fd, &mut self.fd_to_pipe, exec, PipeKind::Stdin);
                    } else if (events & (libc::EPOLLOUT as u32)) != 0 {
                        flush_stdin(epoll_fd, &mut self.fd_to_pipe, exec);
                    }
                    return;
                }
                PipeKind::PtyMaster => {
                    if (events & (libc::EPOLLOUT as u32)) != 0 {
                        flush_stdin(epoll_fd, &mut self.fd_to_pipe, exec);
                    }
                    if (events & ((libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR) as u32)) != 0 {
                        drain_output_fd(
                            epoll_fd,
                            &mut self.fd_to_pipe,
                            data,
                            exec,
                            PipeKind::PtyMaster,
                        );
                    }
                }
                PipeKind::Stdout | PipeKind::Stderr => {
                    drain_output_fd(epoll_fd, &mut self.fd_to_pipe, data, exec, kind);
                }
            }

            if !exec.has_open_output_fds()
                && let ExitState::ExitedWaitDrain {
                    exit_code,
                    signal,
                    status,
                    ..
                } = exec.exit_state
            {
                ready_to_finalize = Some((exit_code, signal, status));
            }
        }

        if let Some((exit_code, signal, status)) = ready_to_finalize {
            self.finalize_exec(epoll_fd, ctrl, data, req_id, (exit_code, signal, status));
        }
    }

    /// Reap ALL exited children via `waitpid(-1, WNOHANG)` so zombies never leak.
    pub fn reap_children(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
    ) {
        loop {
            let mut raw_status: libc::c_int = 0;
            // SAFETY: valid waitpid(-1, &mut raw_status, WNOHANG).
            let pid = unsafe { libc::waitpid(-1, &raw mut raw_status, libc::WNOHANG) };
            if pid <= 0 {
                break;
            }

            let Some(req_id) = self.pid_to_req.remove(&pid) else {
                self.reaped_orphans = self.reaped_orphans.saturating_add(1);
                continue;
            };

            self.handle_reaped_child(epoll_fd, ctrl, data, req_id, raw_status);
        }
    }

    fn handle_reaped_child(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        req_id: u64,
        raw_status: libc::c_int,
    ) {
        let Some(exec) = self.active.get_mut(&req_id) else {
            return;
        };
        let (exit_code, signal, status) = decode_wait_status(raw_status);

        match exec.exit_state {
            ExitState::Cancelling { reason } => {
                let sig = if signal == 0 { libc::SIGKILL } else { signal };
                self.finalize_exec(
                    epoll_fd,
                    ctrl,
                    data,
                    req_id,
                    (exit_code, sig, cancel_reason_to_status(reason)),
                );
                return;
            }
            ExitState::Running if !exec.has_open_output_fds() => {
                self.finalize_exec(epoll_fd, ctrl, data, req_id, (exit_code, signal, status));
                return;
            }
            ExitState::Running => {
                let duration_ms = elapsed_ms(exec.started_at);
                exec.exit_state = ExitState::ExitedWaitDrain {
                    exit_code,
                    signal,
                    status,
                    duration_ms,
                    drain_deadline: Instant::now() + EXIT_DRAIN_GRACE,
                };
            }
            ExitState::ExitedWaitDrain { .. } => {}
        }

        let in_ev = libc::EPOLLIN as u32;
        if self
            .active
            .get(&req_id)
            .is_some_and(|e| e.stdout_fd.is_some())
        {
            self.handle_pipe_event(epoll_fd, ctrl, data, req_id, PipeKind::Stdout, in_ev);
        }
        if self
            .active
            .get(&req_id)
            .is_some_and(|e| e.stderr_fd.is_some())
        {
            self.handle_pipe_event(epoll_fd, ctrl, data, req_id, PipeKind::Stderr, in_ev);
        }
        if self
            .active
            .get(&req_id)
            .is_some_and(|e| e.pty_fd.is_some() && !e.pty_eof)
        {
            self.handle_pipe_event(epoll_fd, ctrl, data, req_id, PipeKind::PtyMaster, in_ev);
        }
    }

    /// Process execution timeouts and post-exit pipe drain grace deadlines.
    /// Returns the shortest duration until the next deadline, if any.
    pub fn tick(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
    ) -> Option<Duration> {
        let now = Instant::now();
        let mut timed_out: Vec<(u64, u64)> = Vec::new();
        let mut drain_expired: Vec<(u64, i32, i32, ExecExitStatus)> = Vec::new();
        let mut has_cancelling = false;
        let mut next_deadline: Option<Instant> = None;

        for exec in self.active.values() {
            match exec.exit_state {
                ExitState::Running => {
                    if let Some(dl) = exec.deadline {
                        if dl <= now {
                            timed_out.push((exec.req_id, exec.epoch_id));
                        } else {
                            next_deadline = Some(min_instant(next_deadline, dl));
                        }
                    }
                }
                ExitState::ExitedWaitDrain {
                    exit_code,
                    signal,
                    status,
                    drain_deadline,
                    ..
                } => {
                    if drain_deadline <= now {
                        drain_expired.push((exec.req_id, exit_code, signal, status));
                    } else {
                        next_deadline = Some(min_instant(next_deadline, drain_deadline));
                    }
                }
                ExitState::Cancelling { .. } => {
                    has_cancelling = true;
                }
            }
        }

        for (req_id, epoch_id) in timed_out {
            self.cancel_exec(
                epoll_fd,
                ctrl,
                data,
                epoch_id,
                req_id,
                ExecCancel {
                    signal: libc::SIGKILL,
                    reason: CancelReason::TimedOut,
                },
            );
        }

        for (req_id, exit_code, signal, status) in drain_expired {
            self.finalize_exec(epoll_fd, ctrl, data, req_id, (exit_code, signal, status));
        }

        if has_cancelling {
            self.reap_children(epoll_fd, ctrl, data);
            if self
                .active
                .values()
                .any(|e| matches!(e.exit_state, ExitState::Cancelling { .. }))
            {
                let poll_again = Instant::now() + Duration::from_millis(5);
                next_deadline = Some(min_instant(next_deadline, poll_again));
            }
        }

        next_deadline.map(|dl| dl.saturating_duration_since(Instant::now()))
    }

    fn finalize_exec(
        &mut self,
        epoll_fd: RawFd,
        ctrl: &mut PortChannel,
        data: &mut PortChannel,
        req_id: u64,
        (exit_code, signal, status): (i32, i32, ExecExitStatus),
    ) {
        let Some(mut exec) = self.active.remove(&req_id) else {
            return;
        };
        self.pid_to_req.remove(&exec.pid);
        close_exec_pipes(epoll_fd, &mut self.fd_to_pipe, &mut exec);
        send_stream_eof(data, &mut exec, PipeKind::Stdout);
        send_stream_eof(data, &mut exec, PipeKind::Stderr);

        let duration_ms = match exec.exit_state {
            ExitState::ExitedWaitDrain { duration_ms, .. } => duration_ms,
            _ => elapsed_ms(exec.started_at),
        };

        let exit = ExecExit {
            exit_code,
            signal,
            status,
            duration_ms,
            error_message: String::new(),
        };
        if let Ok(payload) = exit.encode()
            && let Ok(frame) =
                Frame::new(MsgType::ExecExit, FLAG_NONE, exec.epoch_id, req_id, payload)
        {
            let _ = ctrl.send_frame(&frame);
        }
    }
}

fn drain_output_fd(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    data: &mut PortChannel,
    exec: &mut ActiveExec,
    kind: PipeKind,
) {
    let mut buf = [0u8; PIPE_READ_CHUNK];
    loop {
        let fd_opt = match kind {
            PipeKind::Stdout => exec.stdout_fd.as_ref().map(AsRawFd::as_raw_fd),
            PipeKind::Stderr => exec.stderr_fd.as_ref().map(AsRawFd::as_raw_fd),
            PipeKind::PtyMaster if !exec.pty_eof => exec.pty_fd.as_ref().map(AsRawFd::as_raw_fd),
            PipeKind::PtyMaster | PipeKind::Stdin => None,
        };
        let Some(fd) = fd_opt else {
            break;
        };

        if data.queued_tx_bytes() >= DATA_TX_HIGH_WATER || exec.data_credit == 0 {
            pause_pipe(epoll_fd, exec, kind);
            break;
        }

        let max_read = usize::try_from(exec.data_credit)
            .unwrap_or(PIPE_READ_CHUNK)
            .min(PIPE_READ_CHUNK);
        // SAFETY: valid non-blocking pipe/PTY fd and buffer slice.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), max_read) };
        if n > 0 {
            let count = usize::try_from(n).unwrap_or(0);
            exec.data_credit = exec.data_credit.saturating_sub(count as u64);
            let msg_type = match kind {
                PipeKind::Stdout | PipeKind::PtyMaster => MsgType::ExecStdout,
                PipeKind::Stderr => MsgType::ExecStderr,
                PipeKind::Stdin => unreachable!(),
            };
            if let Ok(frame) = Frame::new(
                msg_type,
                FLAG_NONE,
                exec.epoch_id,
                exec.req_id,
                buf[..count].to_vec(),
            ) {
                let _ = data.send_frame(&frame);
            }
            break;
        } else if n == 0 {
            close_or_mark_pty_eof(epoll_fd, fd_to_pipe, data, exec, kind);
            break;
        } else {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EAGAIN) => break,
                Some(libc::EINTR) => continue,
                // Linux PTY master returns EIO once all slave fds are closed.
                Some(libc::EIO) if kind == PipeKind::PtyMaster => {
                    close_or_mark_pty_eof(epoll_fd, fd_to_pipe, data, exec, kind);
                    break;
                }
                _ => {
                    close_or_mark_pty_eof(epoll_fd, fd_to_pipe, data, exec, kind);
                    break;
                }
            }
        }
    }
}

fn flush_stdin(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
) {
    while !exec.stdin_buf.is_empty() {
        let fd_opt = if exec.pty_eof {
            None
        } else {
            exec.pty_fd
                .as_ref()
                .or(exec.stdin_fd.as_ref())
                .map(AsRawFd::as_raw_fd)
        };
        let Some(fd) = fd_opt else {
            exec.stdin_buf.clear();
            break;
        };

        let (head, _) = exec.stdin_buf.as_slices();
        if head.is_empty() {
            exec.stdin_buf.make_contiguous();
            continue;
        }
        // SAFETY: `fd` is a valid open non-blocking stdin pipe or PTY master fd, and `head` is
        // a valid readable byte slice.
        let n = unsafe { libc::write(fd, head.as_ptr().cast::<libc::c_void>(), head.len()) };
        if n > 0 {
            let written = usize::try_from(n).unwrap_or(0);
            exec.stdin_buf.drain(..written);
            continue;
        }
        if n == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EAGAIN) => break,
            Some(libc::EINTR) => continue,
            _ => {
                exec.stdin_buf.clear();
                exec.stdin_closed = true;
                if exec.stdin_fd.is_some() {
                    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stdin);
                }
                break;
            }
        }
    }

    if exec.stdin_buf.is_empty() && exec.stdin_eof_requested && exec.stdin_fd.is_some() {
        close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stdin);
    }
    sync_stdin_epoll(epoll_fd, exec);
    sync_pty_epoll(epoll_fd, exec);
}

fn send_eof_for_kind(data: &mut PortChannel, exec: &mut ActiveExec, kind: PipeKind) {
    match kind {
        PipeKind::Stdout => send_stream_eof(data, exec, PipeKind::Stdout),
        PipeKind::Stderr => send_stream_eof(data, exec, PipeKind::Stderr),
        PipeKind::PtyMaster => {
            send_stream_eof(data, exec, PipeKind::Stdout);
            send_stream_eof(data, exec, PipeKind::Stderr);
        }
        PipeKind::Stdin => {}
    }
}

fn send_stream_eof(data: &mut PortChannel, exec: &mut ActiveExec, kind: PipeKind) {
    let (flag, msg_type) = match kind {
        PipeKind::Stdout | PipeKind::PtyMaster => (&mut exec.stdout_eof_sent, MsgType::ExecStdout),
        PipeKind::Stderr => (&mut exec.stderr_eof_sent, MsgType::ExecStderr),
        PipeKind::Stdin => return,
    };
    if *flag {
        return;
    }
    *flag = true;
    if let Ok(frame) = Frame::new(msg_type, FLAG_EOF, exec.epoch_id, exec.req_id, Vec::new()) {
        let _ = data.send_frame(&frame);
    }
}

fn sync_pty_epoll(epoll_fd: RawFd, exec: &mut ActiveExec) {
    if exec.pty_eof {
        return;
    }
    let Some(pty) = exec.pty_fd.as_ref() else {
        return;
    };
    let want_in = !exec.stdout_paused;
    let want_out = !exec.stdin_buf.is_empty();
    if want_in == exec.pty_in_armed && want_out == exec.pty_out_armed {
        return;
    }
    let mut events = 0u32;
    if want_in {
        events |= libc::EPOLLIN as u32;
    }
    if want_out {
        events |= libc::EPOLLOUT as u32;
    }
    let was_armed = exec.pty_in_armed || exec.pty_out_armed;
    let will_arm = want_in || want_out;
    let res = match (was_armed, will_arm) {
        (false, false) => Ok(()),
        (false, true) => epoll_add(epoll_fd, pty.as_raw_fd(), events),
        (true, false) => epoll_del(epoll_fd, pty.as_raw_fd()),
        (true, true) => epoll_mod(epoll_fd, pty.as_raw_fd(), events),
    };
    if res.is_ok() {
        exec.pty_in_armed = want_in;
        exec.pty_out_armed = want_out;
    }
}

fn sync_stdin_epoll(epoll_fd: RawFd, exec: &mut ActiveExec) {
    let Some(stdin) = exec.stdin_fd.as_ref() else {
        return;
    };
    let want_out = !exec.stdin_buf.is_empty();
    if want_out && !exec.stdin_out_armed {
        if epoll_add(epoll_fd, stdin.as_raw_fd(), libc::EPOLLOUT as u32).is_ok() {
            exec.stdin_out_armed = true;
        }
    } else if !want_out && exec.stdin_out_armed {
        let _ = epoll_del(epoll_fd, stdin.as_raw_fd());
        exec.stdin_out_armed = false;
    }
}

fn pause_pipe(epoll_fd: RawFd, exec: &mut ActiveExec, kind: PipeKind) {
    match kind {
        PipeKind::Stdout => {
            if !exec.stdout_paused
                && let Some(fd) = exec.stdout_fd.as_ref()
            {
                let _ = epoll_del(epoll_fd, fd.as_raw_fd());
                exec.stdout_paused = true;
            }
        }
        PipeKind::Stderr => {
            if !exec.stderr_paused
                && let Some(fd) = exec.stderr_fd.as_ref()
            {
                let _ = epoll_del(epoll_fd, fd.as_raw_fd());
                exec.stderr_paused = true;
            }
        }
        PipeKind::PtyMaster => {
            exec.stdout_paused = true;
            sync_pty_epoll(epoll_fd, exec);
        }
        PipeKind::Stdin => {}
    }
}

fn resume_exec_pipes(epoll_fd: RawFd, exec: &mut ActiveExec) {
    if exec.stdout_paused
        && let Some(fd) = exec.stdout_fd.as_ref()
    {
        let _ = epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32);
        exec.stdout_paused = false;
    }
    if exec.stderr_paused
        && let Some(fd) = exec.stderr_fd.as_ref()
    {
        let _ = epoll_add(epoll_fd, fd.as_raw_fd(), libc::EPOLLIN as u32);
        exec.stderr_paused = false;
    }
    if exec.stdout_paused && exec.pty_fd.is_some() && !exec.pty_eof {
        exec.stdout_paused = false;
        sync_pty_epoll(epoll_fd, exec);
    }
}

// Retaining `pty_fd` across slave `close(0..2)` -> `exit_group` prevents Linux `pty_close` from
// sending `SIGHUP` to a child (such as GNU coreutils `cat`) that explicitly closes stdio in user
// space right before exiting.
fn close_or_mark_pty_eof(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    data: &mut PortChannel,
    exec: &mut ActiveExec,
    kind: PipeKind,
) {
    if kind == PipeKind::PtyMaster {
        mark_pty_eof(epoll_fd, fd_to_pipe, exec);
    } else {
        close_single_pipe(epoll_fd, fd_to_pipe, exec, kind);
    }
    send_eof_for_kind(data, exec, kind);
}

fn mark_pty_eof(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
) {
    if exec.pty_eof {
        return;
    }
    exec.pty_eof = true;
    exec.stdin_closed = true;
    exec.stdin_buf.clear();
    if let Some(fd) = exec.pty_fd.as_ref() {
        let raw = fd.as_raw_fd();
        fd_to_pipe.remove(&raw);
        if exec.pty_in_armed || exec.pty_out_armed {
            let _ = epoll_del(epoll_fd, raw);
            exec.pty_in_armed = false;
            exec.pty_out_armed = false;
        }
    }
    exec.stdout_paused = false;
}

fn close_single_pipe(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
    kind: PipeKind,
) {
    match kind {
        PipeKind::Stdout => {
            if let Some(fd) = exec.stdout_fd.take() {
                let raw = fd.as_raw_fd();
                fd_to_pipe.remove(&raw);
                if !exec.stdout_paused {
                    let _ = epoll_del(epoll_fd, raw);
                }
                exec.stdout_paused = false;
                drop(fd);
            }
        }
        PipeKind::Stderr => {
            if let Some(fd) = exec.stderr_fd.take() {
                let raw = fd.as_raw_fd();
                fd_to_pipe.remove(&raw);
                if !exec.stderr_paused {
                    let _ = epoll_del(epoll_fd, raw);
                }
                exec.stderr_paused = false;
                drop(fd);
            }
        }
        PipeKind::Stdin => {
            if let Some(fd) = exec.stdin_fd.take() {
                let raw = fd.as_raw_fd();
                fd_to_pipe.remove(&raw);
                if exec.stdin_out_armed {
                    let _ = epoll_del(epoll_fd, raw);
                    exec.stdin_out_armed = false;
                }
                drop(fd);
            }
        }
        PipeKind::PtyMaster => {
            if let Some(fd) = exec.pty_fd.take() {
                let raw = fd.as_raw_fd();
                fd_to_pipe.remove(&raw);
                if exec.pty_in_armed || exec.pty_out_armed {
                    let _ = epoll_del(epoll_fd, raw);
                    exec.pty_in_armed = false;
                    exec.pty_out_armed = false;
                }
                exec.stdout_paused = false;
                drop(fd);
            }
        }
    }
}

fn close_exec_pipes(
    epoll_fd: RawFd,
    fd_to_pipe: &mut HashMap<RawFd, (u64, PipeKind)>,
    exec: &mut ActiveExec,
) {
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stdout);
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stderr);
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::Stdin);
    close_single_pipe(epoll_fd, fd_to_pipe, exec, PipeKind::PtyMaster);
}

fn decode_wait_status(status: libc::c_int) -> (i32, i32, ExecExitStatus) {
    if libc::WIFEXITED(status) {
        (libc::WEXITSTATUS(status), 0, ExecExitStatus::Exited)
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        (-sig, sig, ExecExitStatus::Signaled)
    } else {
        (-1, 0, ExecExitStatus::Exited)
    }
}

const fn cancel_reason_to_status(reason: CancelReason) -> ExecExitStatus {
    match reason {
        CancelReason::UserCancelled => ExecExitStatus::Cancelled,
        CancelReason::TimedOut => ExecExitStatus::TimedOut,
    }
}

fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn min_instant(cur: Option<Instant>, candidate: Instant) -> Instant {
    match cur {
        Some(a) if a < candidate => a,
        _ => candidate,
    }
}

fn send_spawn_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, msg: &str) {
    let exit = ExecExit {
        exit_code: -1,
        signal: 0,
        status: ExecExitStatus::SpawnError,
        duration_ms: 0,
        error_message: msg.to_owned(),
    };
    if let Ok(payload) = exit.encode()
        && let Ok(frame) = Frame::new(MsgType::ExecExit, FLAG_NONE, epoch_id, req_id, payload)
    {
        let _ = ctrl.send_frame(&frame);
    }
}

fn send_error(ctrl: &mut PortChannel, epoch_id: u64, req_id: u64, code: ErrorCode, msg: &str) {
    let err = ErrorPayload {
        code,
        message: msg.to_owned(),
    };
    if let Ok(payload) = err.encode()
        && let Ok(frame) = Frame::new(MsgType::Error, FLAG_NONE, epoch_id, req_id, payload)
    {
        let _ = ctrl.send_frame(&frame);
    }
}

enum SpawnedIo {
    Pipes {
        stdout: OwnedFd,
        stderr: OwnedFd,
        stdin: OwnedFd,
    },
    Pty {
        master: OwnedFd,
    },
}

struct PreparedChild {
    c_cwd: Option<CString>,
    prog_path: CString,
    _c_argv: Vec<CString>,
    _c_env_entries: Vec<CString>,
    argv_ptrs: Vec<*const libc::c_char>,
    envp_ptrs: Vec<*const libc::c_char>,
}

fn prepare_child(req: &ExecStart) -> Result<PreparedChild, String> {
    let c_argv: Vec<CString> = req
        .argv
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|_| "argv contains NUL byte".to_string()))
        .collect::<Result<_, _>>()?;
    let c_cwd: Option<CString> = if req.cwd.is_empty() {
        None
    } else {
        Some(CString::new(req.cwd.as_str()).map_err(|_| "cwd contains NUL byte".to_string())?)
    };

    // Merge current process environment with per-command overrides in the parent BEFORE `vfork`,
    // so the `CLONE_VM` child never mutates parent `environ`.
    let mut merged_env: HashMap<String, String> = std::env::vars().collect();
    for (k, v) in &req.env {
        if k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err("env key/value contains invalid byte".to_string());
        }
        merged_env.insert(k.clone(), v.clone());
    }
    if req.tty && !merged_env.contains_key("TERM") {
        merged_env.insert("TERM".to_string(), "xterm-256color".to_string());
    }

    let c_env_entries: Vec<CString> = merged_env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).map_err(|_| "env contains NUL".to_string()))
        .collect::<Result<_, _>>()?;
    let mut envp_ptrs: Vec<*const libc::c_char> =
        c_env_entries.iter().map(|s| s.as_ptr()).collect();
    envp_ptrs.push(ptr::null());

    let prog_path: CString = if req.argv[0].contains('/') {
        c_argv[0].clone()
    } else {
        let path_val = merged_env
            .get("PATH")
            .map(String::as_str)
            .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        let mut resolved = None;
        for dir in path_val.split(':') {
            let candidate = if dir.is_empty() {
                req.argv[0].clone()
            } else {
                format!("{dir}/{}", req.argv[0])
            };
            if let Ok(c_cand) = CString::new(candidate) {
                // SAFETY: `c_cand` is a valid NUL-terminated path string and `st` is POD.
                let is_exec_file = unsafe {
                    let mut st: libc::stat = std::mem::zeroed();
                    libc::stat(c_cand.as_ptr(), &raw mut st) == 0
                        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                        && libc::access(c_cand.as_ptr(), libc::X_OK) == 0
                };
                if is_exec_file {
                    resolved = Some(c_cand);
                    break;
                }
            }
        }
        resolved.unwrap_or_else(|| c_argv[0].clone())
    };

    let mut argv_ptrs: Vec<*const libc::c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    Ok(PreparedChild {
        c_cwd,
        prog_path,
        _c_argv: c_argv,
        _c_env_entries: c_env_entries,
        argv_ptrs,
        envp_ptrs,
    })
}

fn spawn_child(req: &ExecStart) -> Result<(libc::pid_t, SpawnedIo), String> {
    let prep = prepare_child(req)?;
    if req.tty {
        spawn_pty_child(&prep, req.cols, req.rows)
    } else {
        spawn_pipe_child(&prep)
    }
}

fn spawn_pipe_child(prep: &PreparedChild) -> Result<(libc::pid_t, SpawnedIo), String> {
    let (in_r_raw, in_w) = make_pipe(libc::O_CLOEXEC)?;
    let (out_r, out_w_raw) = make_pipe(libc::O_CLOEXEC)?;
    let (err_r, err_w_raw) = make_pipe(libc::O_CLOEXEC)?;
    let in_r = ensure_fd_above_stdio(in_r_raw)?;
    let out_w = ensure_fd_above_stdio(out_w_raw)?;
    let err_w = ensure_fd_above_stdio(err_w_raw)?;
    let _ = set_nonblock_cloexec(in_w.as_raw_fd());
    let _ = set_nonblock_cloexec(out_r.as_raw_fd());
    let _ = set_nonblock_cloexec(err_r.as_raw_fd());

    struct CloneChildArgs {
        prog: *const libc::c_char,
        argv: *const *const libc::c_char,
        envp: *const *const libc::c_char,
        cwd: *const libc::c_char,
        in_r: RawFd,
        in_w: RawFd,
        out_r: RawFd,
        out_w: RawFd,
        err_r: RawFd,
        err_w: RawFd,
        child_errno: std::sync::atomic::AtomicI32,
    }

    extern "C" fn child_entry(raw_arg: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `raw_arg` points to the parent's stack-allocated `CloneChildArgs`, which stays
        // alive until this `CLONE_VFORK` child calls `execve` or `_exit`.
        let args = unsafe { &*(raw_arg.cast::<CloneChildArgs>()) };
        // SAFETY: `child_entry` runs inside a `CLONE_VM | CLONE_VFORK` child with only
        // async-signal-safe syscalls on valid parent-prepared pointers and fds, ending in
        // `execve` or `_exit`.
        unsafe {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &raw const empty, ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);

            let _ = libc::setpgid(0, 0);

            libc::close(args.in_w);
            libc::close(args.out_r);
            libc::close(args.err_r);

            libc::dup2(args.in_r, libc::STDIN_FILENO);
            libc::dup2(args.out_w, libc::STDOUT_FILENO);
            libc::dup2(args.err_w, libc::STDERR_FILENO);
            libc::fcntl(libc::STDIN_FILENO, libc::F_SETFD, 0);
            libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, 0);
            libc::fcntl(libc::STDERR_FILENO, libc::F_SETFD, 0);

            if !args.cwd.is_null() && libc::chdir(args.cwd) != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT);
                args.child_errno
                    .store(err, std::sync::atomic::Ordering::Release);
                libc::_exit(127);
            }

            libc::execve(args.prog, args.argv, args.envp);
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOENT);
            args.child_errno
                .store(err, std::sync::atomic::Ordering::Release);
            libc::_exit(127);
        }
    }

    let mut args = CloneChildArgs {
        prog: prep.prog_path.as_ptr(),
        argv: prep.argv_ptrs.as_ptr(),
        envp: prep.envp_ptrs.as_ptr(),
        cwd: prep.c_cwd.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        in_r: in_r.as_raw_fd(),
        in_w: in_w.as_raw_fd(),
        out_r: out_r.as_raw_fd(),
        out_w: out_w.as_raw_fd(),
        err_r: err_r.as_raw_fd(),
        err_w: err_w.as_raw_fd(),
        child_errno: std::sync::atomic::AtomicI32::new(0),
    };

    #[repr(align(16))]
    struct ChildStack([u8; 32 * 1024]);
    let mut stack = ChildStack([0u8; 32 * 1024]);
    // SAFETY: stack grows downward on x86_64/aarch64; top pointer is 16-byte aligned.
    let stack_top = unsafe {
        stack
            .0
            .as_mut_ptr()
            .add(stack.0.len())
            .cast::<libc::c_void>()
    };

    // SAFETY: single-threaded process; child runs `child_entry` on `stack` with `CLONE_VFORK`
    // suspending the parent until `execve` or `_exit`, without mutating parent memory other than
    // `args.child_errno`.
    let pid = unsafe {
        libc::clone(
            child_entry,
            stack_top,
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            (&raw mut args).cast::<libc::c_void>(),
        )
    };
    if pid < 0 {
        return Err(format!(
            "clone(vfork) failed: {}",
            io::Error::last_os_error()
        ));
    }

    // SAFETY: valid child pid.
    unsafe {
        let _ = libc::setpgid(pid, pid);
    }
    drop(in_r);
    drop(out_w);
    drop(err_w);

    let child_err = args.child_errno.load(std::sync::atomic::Ordering::Acquire);
    if child_err != 0 {
        // SAFETY: valid child pid we just spawned.
        unsafe {
            let mut st = 0;
            libc::waitpid(pid, &raw mut st, 0);
        }
        return Err(format!(
            "exec failed: {}",
            io::Error::from_raw_os_error(child_err)
        ));
    }

    Ok((
        pid,
        SpawnedIo::Pipes {
            stdout: out_r,
            stderr: err_r,
            stdin: in_w,
        },
    ))
}

fn spawn_pty_child(
    prep: &PreparedChild,
    cols: u16,
    rows: u16,
) -> Result<(libc::pid_t, SpawnedIo), String> {
    let pair = pty::open_pty(cols, rows)?;
    let master = pair.master;
    let slave = ensure_fd_above_stdio(pair.slave)?;

    struct PtyCloneArgs {
        prog: *const libc::c_char,
        argv: *const *const libc::c_char,
        envp: *const *const libc::c_char,
        cwd: *const libc::c_char,
        master_fd: RawFd,
        slave_fd: RawFd,
        child_errno: std::sync::atomic::AtomicI32,
    }

    extern "C" fn pty_child_entry(raw_arg: *mut libc::c_void) -> libc::c_int {
        // SAFETY: `raw_arg` points to parent's stack-allocated `PtyCloneArgs`, alive while
        // `CLONE_VFORK` suspends parent until `execve` or `_exit`.
        let args = unsafe { &*(raw_arg.cast::<PtyCloneArgs>()) };
        // SAFETY: `pty_child_entry` executes only async-signal-safe syscalls on parent-prepared
        // pointers and fds, ending in `execve` or `_exit`.
        unsafe {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut empty);
            libc::sigprocmask(libc::SIG_SETMASK, &raw const empty, ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGCHLD, libc::SIG_DFL);
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            libc::signal(libc::SIGWINCH, libc::SIG_DFL);
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            libc::signal(libc::SIGTSTP, libc::SIG_DFL);
            libc::signal(libc::SIGTTIN, libc::SIG_DFL);
            libc::signal(libc::SIGTTOU, libc::SIG_DFL);

            libc::close(args.master_fd);

            if libc::setsid() < 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM);
                args.child_errno
                    .store(err, std::sync::atomic::Ordering::Release);
                libc::_exit(127);
            }

            if libc::ioctl(args.slave_fd, libc::TIOCSCTTY as _, 0) != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EPERM);
                args.child_errno
                    .store(err, std::sync::atomic::Ordering::Release);
                libc::_exit(127);
            }

            let pid = libc::getpid();
            let _ = libc::tcsetpgrp(args.slave_fd, pid);

            libc::dup2(args.slave_fd, libc::STDIN_FILENO);
            libc::dup2(args.slave_fd, libc::STDOUT_FILENO);
            libc::dup2(args.slave_fd, libc::STDERR_FILENO);
            libc::fcntl(libc::STDIN_FILENO, libc::F_SETFD, 0);
            libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, 0);
            libc::fcntl(libc::STDERR_FILENO, libc::F_SETFD, 0);
            if args.slave_fd > libc::STDERR_FILENO {
                libc::close(args.slave_fd);
            }

            if !args.cwd.is_null() && libc::chdir(args.cwd) != 0 {
                let err = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::ENOENT);
                args.child_errno
                    .store(err, std::sync::atomic::Ordering::Release);
                libc::_exit(127);
            }

            libc::execve(args.prog, args.argv, args.envp);
            let err = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ENOENT);
            args.child_errno
                .store(err, std::sync::atomic::Ordering::Release);
            libc::_exit(127);
        }
    }

    let mut args = PtyCloneArgs {
        prog: prep.prog_path.as_ptr(),
        argv: prep.argv_ptrs.as_ptr(),
        envp: prep.envp_ptrs.as_ptr(),
        cwd: prep.c_cwd.as_ref().map_or(ptr::null(), |c| c.as_ptr()),
        master_fd: master.as_raw_fd(),
        slave_fd: slave.as_raw_fd(),
        child_errno: std::sync::atomic::AtomicI32::new(0),
    };

    #[repr(align(16))]
    struct ChildStack([u8; 32 * 1024]);
    let mut stack = ChildStack([0u8; 32 * 1024]);
    // SAFETY: stack grows downward on x86_64/aarch64; top pointer is 16-byte aligned.
    let stack_top = unsafe {
        stack
            .0
            .as_mut_ptr()
            .add(stack.0.len())
            .cast::<libc::c_void>()
    };

    // SAFETY: single-threaded process; `CLONE_VFORK` suspends parent until `execve` or `_exit`,
    // without mutating parent memory other than `args.child_errno`.
    let pid = unsafe {
        libc::clone(
            pty_child_entry,
            stack_top,
            libc::CLONE_VM | libc::CLONE_VFORK | libc::SIGCHLD,
            (&raw mut args).cast::<libc::c_void>(),
        )
    };
    if pid < 0 {
        return Err(format!(
            "clone(vfork) for PTY failed: {}",
            io::Error::last_os_error()
        ));
    }

    // Close slave fd in parent immediately so master sees EIO/HUP when child exits.
    drop(slave);

    let child_err = args.child_errno.load(std::sync::atomic::Ordering::Acquire);
    if child_err != 0 {
        // SAFETY: valid child pid we just spawned.
        unsafe {
            let mut st = 0;
            libc::waitpid(pid, &raw mut st, 0);
        }
        return Err(format!(
            "pty exec failed: {}",
            io::Error::from_raw_os_error(child_err)
        ));
    }

    Ok((pid, SpawnedIo::Pty { master }))
}

fn ensure_fd_above_stdio(fd: OwnedFd) -> Result<OwnedFd, String> {
    if fd.as_raw_fd() > libc::STDERR_FILENO {
        return Ok(fd);
    }
    // SAFETY: valid open fd; `F_DUPFD_CLOEXEC` duplicates it to an fd >= 3 with `O_CLOEXEC`.
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(format!(
            "fcntl(F_DUPFD_CLOEXEC) failed: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: `dup` is a freshly duplicated valid fd owned by us; `fd` drops and closes original.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn make_pipe(flags: libc::c_int) -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: valid 2-element array for Linux pipe2.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } != 0 {
        return Err(format!("pipe2 failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: pipe2 succeeded and returned two newly opened FDs.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

pub fn epoll_add(epoll_fd: RawFd, fd: RawFd, events: u32) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events,
        u64: u64::try_from(fd).unwrap_or(0),
    };
    // SAFETY: valid epoll_fd and target fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &raw mut ev) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn epoll_mod(epoll_fd: RawFd, fd: RawFd, events: u32) -> io::Result<()> {
    let mut ev = libc::epoll_event {
        events,
        u64: u64::try_from(fd).unwrap_or(0),
    };
    // SAFETY: valid epoll_fd and target fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_MOD, fd, &raw mut ev) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn epoll_del(epoll_fd: RawFd, fd: RawFd) -> io::Result<()> {
    // SAFETY: valid epoll_fd and target fd.
    if unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_DEL, fd, ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn spawn_child_skips_directory_matching_binary_in_path() {
        let dir =
            std::env::temp_dir().join(format!("pumice-agent-path-test-{}", std::process::id()));
        let fake_echo_dir = dir.join("echo");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&fake_echo_dir).unwrap();

        let req = ExecStart {
            timeout_ms: 5000,
            cwd: "/".to_string(),
            argv: vec!["echo".to_string(), "path-ok".to_string()],
            env: vec![(
                "PATH".to_string(),
                format!("{}:/usr/bin:/bin", dir.display()),
            )],
            initial_data_credit: 0,
            tty: false,
            cols: 0,
            rows: 0,
        };
        let (pid, io_handles) = spawn_child(&req).expect("should skip dir and exec /bin/echo");
        let SpawnedIo::Pipes { stdout, .. } = io_handles else {
            panic!("expected non-PTY pipe IO");
        };

        let mut status = 0;
        // SAFETY: valid child pid.
        unsafe {
            libc::waitpid(pid, &raw mut status, 0);
        }
        let mut out = String::new();
        let mut f = std::fs::File::from(stdout);
        let _ = f.read_to_string(&mut out);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
        assert_eq!(out.trim(), "path-ok");
    }
}

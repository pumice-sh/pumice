use std::sync::Arc;
use std::time::Duration;

use pumice_proto::v1::{
    CommandExit, CopyFormat as ProtoCopyFormat, PtyConfig, PtySessionInfo, RunCommandEvent,
    RunInteractiveRequest, run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    CancelReason, CopyDone, CopyFormat as WireCopyFormat, ErrorCode, ExecExitStatus, ExecStart,
};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::StreamExt;
use tracing::warn;

use crate::archive::{Compression, ExtractLimits, validate_guest_path, validate_tar_bytes};
use crate::console_client::{COPY_CHUNK_SIZE, ConsoleClient, ConsoleClientError, ExecWireEvent};
use crate::pty_session::{
    AttachOutcome, DEFAULT_PTY_SCROLLBACK_BYTES, PtyOutput, PtySession, PtyStreamKind,
    validate_pty_session_id,
};
use crate::sandbox::{ActiveRunHandle, SandboxManager};
use crate::sandbox_state::{
    CopyFromOutcome, RunCommandParams, SandboxError, SandboxPhase, map_console_err,
    map_exit_status, map_wire_error_to_status, wait_optional_vmm_exit,
};

const DEFAULT_COPY_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_PTY_COLS: u16 = 80;
const DEFAULT_PTY_ROWS: u16 = 24;
const DEFAULT_PTY_TERM: &str = "xterm-256color";
const GUEST_MOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const GUEST_UMOUNT_TIMEOUT: Duration = Duration::from_secs(3);
const GUEST_CA_COPY_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
struct ResolvedPty {
    enabled: bool,
    requested_cols: Option<u16>,
    requested_rows: Option<u16>,
    term: Option<String>,
    session_id: Option<String>,
    detach_on_disconnect: bool,
    replay_bytes: usize,
}

fn validate_pty_config(pty: Option<&PtyConfig>) -> Result<ResolvedPty, SandboxError> {
    let Some(cfg) = pty else {
        return Ok(ResolvedPty {
            enabled: false,
            requested_cols: None,
            requested_rows: None,
            term: None,
            session_id: None,
            detach_on_disconnect: false,
            replay_bytes: 0,
        });
    };
    if !cfg.enabled {
        if !cfg.session_id.is_empty() || cfg.detach_on_disconnect || cfg.replay_bytes > 0 {
            return Err(SandboxError::InvalidArgument(
                "pty.session_id, pty.detach_on_disconnect, and pty.replay_bytes require \
                 pty.enabled = true"
                    .to_string(),
            ));
        }
        return Ok(ResolvedPty {
            enabled: false,
            requested_cols: None,
            requested_rows: None,
            term: None,
            session_id: None,
            detach_on_disconnect: false,
            replay_bytes: 0,
        });
    }
    let requested_cols = if cfg.cols == 0 {
        None
    } else {
        Some(u16::try_from(cfg.cols).map_err(|_| {
            SandboxError::InvalidArgument(format!("pty.cols {} exceeds u16::MAX", cfg.cols))
        })?)
    };
    let requested_rows = if cfg.rows == 0 {
        None
    } else {
        Some(u16::try_from(cfg.rows).map_err(|_| {
            SandboxError::InvalidArgument(format!("pty.rows {} exceeds u16::MAX", cfg.rows))
        })?)
    };
    if cfg.term.contains('\0') {
        return Err(SandboxError::InvalidArgument(
            "pty.term must not contain NUL bytes".to_string(),
        ));
    }
    let term = if cfg.term.is_empty() {
        None
    } else {
        Some(cfg.term.clone())
    };
    let session_id = if cfg.session_id.is_empty() {
        if cfg.detach_on_disconnect {
            return Err(SandboxError::InvalidArgument(
                "pty.detach_on_disconnect requires a non-empty pty.session_id".to_string(),
            ));
        }
        if cfg.replay_bytes > 0 {
            return Err(SandboxError::InvalidArgument(
                "pty.replay_bytes requires a non-empty pty.session_id".to_string(),
            ));
        }
        None
    } else {
        validate_pty_session_id(&cfg.session_id)?;
        Some(cfg.session_id.clone())
    };
    let replay_bytes = if cfg.replay_bytes == 0 {
        DEFAULT_PTY_SCROLLBACK_BYTES
    } else {
        usize::try_from(cfg.replay_bytes)
            .unwrap_or(usize::MAX)
            .min(DEFAULT_PTY_SCROLLBACK_BYTES)
    };
    Ok(ResolvedPty {
        enabled: true,
        requested_cols,
        requested_rows,
        term,
        session_id,
        detach_on_disconnect: cfg.detach_on_disconnect,
        replay_bytes,
    })
}

impl SandboxManager {
    /// List named persistent PTY sessions registered on a sandbox.
    pub fn list_pty_sessions(&self, sandbox_id: &str) -> Result<Vec<PtySessionInfo>, SandboxError> {
        let guard = self
            .sandboxes
            .read()
            .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
        let entry = guard
            .get(sandbox_id)
            .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
        let mut sessions: Vec<PtySessionInfo> =
            entry.pty_sessions.values().map(|s| s.info()).collect();
        sessions.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        Ok(sessions)
    }

    /// Terminate and remove a named persistent PTY session on a sandbox.
    pub async fn close_pty_session(
        &self,
        sandbox_id: &str,
        session_id: &str,
        signal: i32,
    ) -> Result<bool, SandboxError> {
        validate_pty_session_id(session_id)?;
        if signal < 0 {
            return Err(SandboxError::InvalidArgument(
                "close_pty_session signal must be >= 0".to_string(),
            ));
        }
        let (session, active_run, console) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
            let session = entry.pty_sessions.remove(session_id).ok_or_else(|| {
                SandboxError::NotFound(format!(
                    "PTY session '{session_id}' not found in sandbox '{sandbox_id}'"
                ))
            })?;
            let active = if entry
                .active_run
                .as_ref()
                .is_some_and(|r| r.session_id.as_deref() == Some(session_id))
            {
                let taken = entry.active_run.take();
                if entry.phase == SandboxPhase::Running {
                    entry.phase = SandboxPhase::Ready;
                }
                taken
            } else {
                None
            };
            (session, active, entry.console.clone())
        };

        if let Some(active) = active_run {
            let _ = active
                .abort_tx
                .send(format!("PTY session '{session_id}' closed"));
        }
        session
            .close_and_cancel(
                console.as_deref(),
                signal,
                format!("PTY session '{session_id}' closed"),
            )
            .await;
        Ok(true)
    }

    /// Execute a command inside a `Ready` sandbox and return a live gRPC event stream receiver.
    pub async fn run_command(
        self: &Arc<Self>,
        params: RunCommandParams,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, None).await
    }

    /// Execute an interactive command (with live stdin, stdin EOF, and PTY window resizing) inside
    /// a `Ready` sandbox and return a live gRPC event stream receiver.
    pub async fn run_interactive(
        self: &Arc<Self>,
        params: RunCommandParams,
        in_stream: tonic::Streaming<RunInteractiveRequest>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, Some(in_stream)).await
    }

    async fn start_exec_stream(
        self: &Arc<Self>,
        params: RunCommandParams,
        mut in_stream: Option<tonic::Streaming<RunInteractiveRequest>>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        let resolved_pty = validate_pty_config(params.pty.as_ref())?;
        if in_stream.is_none()
            && (resolved_pty.session_id.is_some()
                || resolved_pty.detach_on_disconnect
                || params.pty.as_ref().is_some_and(|p| p.replay_bytes > 0))
        {
            return Err(SandboxError::InvalidArgument(
                "named persistent PTY sessions are only supported via RunInteractive".to_string(),
            ));
        }

        if let Some(session_id) = resolved_pty.session_id.clone()
            && let Some(stream) = in_stream
        {
            return self
                .start_or_attach_pty_session(params, resolved_pty, session_id, stream)
                .await;
        }

        if params.argv.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "RunCommand argv must not be empty".to_string(),
            ));
        }

        let (console, mut merged_env, default_cwd, vmm_exit_rx) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(&params.sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(params.sandbox_id.clone()))?;
            if let Some(ref net) = entry.network_info {
                for secret_name in &net.secret_names {
                    if params.env.contains_key(secret_name) {
                        return Err(SandboxError::InvalidArgument(format!(
                            "RunCommand env var `{secret_name}` conflicts with declared secret \
                             placeholder `{secret_name}`; remove it so real credentials never \
                             enter the guest"
                        )));
                    }
                }
            }
            entry.phase = entry
                .phase
                .transition_to(SandboxPhase::Running, &params.sandbox_id)?;
            let console = entry.console.clone().ok_or_else(|| {
                entry.phase = SandboxPhase::Ready;
                SandboxError::FailedPrecondition(format!(
                    "sandbox '{}' has no VirtioConsole connection",
                    params.sandbox_id
                ))
            })?;
            let mut env = entry.default_env.clone();
            env.extend(params.env);
            let default_cwd = entry.default_cwd.clone();
            let exit_rx = entry.vmm.as_ref().map(|v| v.subscribe_exit());
            (console, env, default_cwd, exit_rx)
        };

        if resolved_pty.enabled {
            if let Some(term) = resolved_pty.term {
                merged_env.insert("TERM".to_string(), term);
            } else {
                merged_env
                    .entry("TERM".to_string())
                    .or_insert_with(|| DEFAULT_PTY_TERM.to_string());
            }
        }

        let timeout_ms = if params.timeout_ms == 0 {
            self.config.default_command_timeout_ms
        } else {
            params.timeout_ms
        };
        let cwd = if !params.cwd.is_empty() {
            params.cwd
        } else if !default_cwd.is_empty() {
            default_cwd
        } else {
            "/".to_string()
        };
        let cols = if resolved_pty.enabled {
            resolved_pty.requested_cols.unwrap_or(DEFAULT_PTY_COLS)
        } else {
            0
        };
        let rows = if resolved_pty.enabled {
            resolved_pty.requested_rows.unwrap_or(DEFAULT_PTY_ROWS)
        } else {
            0
        };
        let start_req = ExecStart {
            timeout_ms,
            cwd,
            argv: params.argv,
            env: merged_env.into_iter().collect(),
            initial_data_credit: 0,
            tty: resolved_pty.enabled,
            cols,
            rows,
        };

        let mut exec_handle = match console.start_exec(start_req).await {
            Ok(h) => h,
            Err(err) => {
                self.abort_unregistered_run(&params.sandbox_id);
                return Err(map_console_err(err));
            }
        };

        let (abort_tx, mut abort_rx) = oneshot::channel::<String>();
        let req_id = exec_handle.req_id;
        let run_token = self.alloc_run_token();
        let installed = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            match guard.get_mut(&params.sandbox_id) {
                Some(entry)
                    if entry.phase == SandboxPhase::Running && entry.active_run.is_none() =>
                {
                    entry.active_run = Some(ActiveRunHandle {
                        req_id,
                        run_token,
                        session_id: None,
                        abort_tx,
                    });
                    true
                }
                _ => false,
            }
        };
        if !installed {
            let _ = console
                .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                .await;
            console.unregister_exec(req_id).await;
            return Err(SandboxError::FailedPrecondition(format!(
                "sandbox '{}' state changed before command could start",
                params.sandbox_id
            )));
        }

        let (out_tx, out_rx) = mpsc::channel::<Result<RunCommandEvent, tonic::Status>>(128);
        let mgr = Arc::clone(self);
        let sandbox_id = params.sandbox_id;
        let pty_enabled = resolved_pty.enabled;

        tokio::spawn(async move {
            let mut seq: u64 = 0;
            let mut vmm_exit_rx = vmm_exit_rx;
            let mut stdout_eof = false;
            let mut stderr_eof = false;
            let mut pending_exit: Option<pumice_proto::wire::ExecExit> = None;
            let mut exit_drain_deadline: Option<tokio::time::Instant> = None;
            let mut stdin_eof_sent = false;

            loop {
                if stdout_eof
                    && stderr_eof
                    && let Some(exit) = pending_exit.take()
                {
                    seq = seq.saturating_add(1);
                    let ev = RunCommandEvent {
                        event: Some(run_command_event::Event::Exit(CommandExit {
                            exit_code: exit.exit_code,
                            signal: exit.signal,
                            status: map_exit_status(exit.status) as i32,
                            duration_ms: exit.duration_ms,
                            error_message: exit.error_message,
                        })),
                        seq,
                    };
                    let _ = out_tx.send(Ok(ev)).await;
                    break;
                }

                let drain_sleep = async {
                    if let Some(deadline) = exit_drain_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };

                let next_in = async {
                    if let Some(stream) = in_stream.as_mut() {
                        stream.next().await
                    } else {
                        std::future::pending::<Option<Result<RunInteractiveRequest, tonic::Status>>>().await
                    }
                };

                tokio::select! {
                    biased;
                    abort_reason = &mut abort_rx => {
                        let msg = abort_reason.unwrap_or_else(|_| "command aborted".to_string());
                        let _ = out_tx.send(Err(tonic::Status::aborted(msg))).await;
                        break;
                    }
                    _ = out_tx.closed() => {
                        let _ = console
                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                            .await;
                        break;
                    }
                    _ = wait_optional_vmm_exit(&mut vmm_exit_rx) => {
                        let _ = out_tx
                            .send(Err(tonic::Status::internal(
                                "sandbox VMM exited unexpectedly during command execution",
                            )))
                            .await;
                        break;
                    }
                    maybe_in = next_in => {
                        match maybe_in {
                            Some(Ok(req)) => match req.input {
                                Some(run_interactive_request::Input::Start(_)) => {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(
                                            "duplicate `start` frame in RunInteractive stream",
                                        )))
                                        .await;
                                    break;
                                }
                                Some(run_interactive_request::Input::Stdin(data)) => {
                                    if stdin_eof_sent {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(
                                                "cannot send stdin after stdin_eof",
                                            )))
                                            .await;
                                        break;
                                    }
                                    if pending_exit.is_none()
                                        && let Err(err) = console.send_exec_stdin(req_id, data, false).await
                                    {
                                        let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                        break;
                                    }
                                }
                                Some(run_interactive_request::Input::StdinEof(eof)) => {
                                    if eof && !stdin_eof_sent {
                                        stdin_eof_sent = true;
                                        if pending_exit.is_none()
                                            && let Err(err) = console.send_exec_stdin(req_id, Vec::new(), true).await
                                        {
                                            let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                            break;
                                        }
                                    }
                                }
                                Some(run_interactive_request::Input::Resize(resize)) => {
                                    if !pty_enabled {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(
                                                "cannot resize non-PTY interactive session",
                                            )))
                                            .await;
                                        break;
                                    }
                                    let cols = u16::try_from(resize.cols).ok().filter(|&c| c > 0);
                                    let rows = u16::try_from(resize.rows).ok().filter(|&r| r > 0);
                                    let (Some(cols), Some(rows)) = (cols, rows) else {
                                        let _ = console
                                            .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                            .await;
                                        let _ = out_tx
                                            .send(Err(tonic::Status::invalid_argument(format!(
                                                "invalid PTY resize dimensions cols={} rows={}",
                                                resize.cols, resize.rows
                                            ))))
                                            .await;
                                        break;
                                    };
                                    if pending_exit.is_none()
                                        && let Err(err) = console.resize_pty(req_id, cols, rows).await
                                    {
                                        let _ = out_tx.send(Err(crate::service::map_sandbox_error(map_console_err(err)))).await;
                                        break;
                                    }
                                }
                                None => {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(
                                            "empty RunInteractiveRequest frame",
                                        )))
                                        .await;
                                    break;
                                }
                            },
                            Some(Err(_status)) => {
                                let _ = console
                                    .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                    .await;
                                break;
                            }
                            None => {
                                in_stream = None;
                                if !stdin_eof_sent {
                                    stdin_eof_sent = true;
                                    if pending_exit.is_none() {
                                        let _ = console.send_exec_stdin(req_id, Vec::new(), true).await;
                                    }
                                }
                            }
                        }
                    }
                    maybe_ev = exec_handle.events.recv() => {
                        match maybe_ev {
                            Some(ExecWireEvent::Stdout(bytes)) => {
                                seq = seq.saturating_add(1);
                                let ev = RunCommandEvent {
                                    event: Some(run_command_event::Event::Stdout(bytes)),
                                    seq,
                                };
                                if out_tx.send(Ok(ev)).await.is_err() {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    break;
                                }
                            }
                            Some(ExecWireEvent::Stderr(bytes)) => {
                                seq = seq.saturating_add(1);
                                let ev = RunCommandEvent {
                                    event: Some(run_command_event::Event::Stderr(bytes)),
                                    seq,
                                };
                                if out_tx.send(Ok(ev)).await.is_err() {
                                    let _ = console
                                        .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                        .await;
                                    break;
                                }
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
                                    seq = seq.saturating_add(1);
                                    let ev = RunCommandEvent {
                                        event: Some(run_command_event::Event::Exit(CommandExit {
                                            exit_code: exit.exit_code,
                                            signal: exit.signal,
                                            status: map_exit_status(exit.status) as i32,
                                            duration_ms: exit.duration_ms,
                                            error_message: exit.error_message,
                                        })),
                                        seq,
                                    };
                                    let _ = out_tx.send(Ok(ev)).await;
                                    break;
                                }
                                // Port 0 `ExecExit` raced ahead of Port 1 stdout/stderr EOFs;
                                // wait briefly for Port 1 to drain cleanly before emitting Exit.
                                pending_exit = Some(exit);
                                exit_drain_deadline =
                                    Some(tokio::time::Instant::now() + Duration::from_millis(100));
                            }
                            Some(ExecWireEvent::Error(code, msg)) => {
                                if code == ErrorCode::NotFound
                                    && let Some(exit) = pending_exit.take()
                                {
                                    seq = seq.saturating_add(1);
                                    let ev = RunCommandEvent {
                                        event: Some(run_command_event::Event::Exit(CommandExit {
                                            exit_code: exit.exit_code,
                                            signal: exit.signal,
                                            status: map_exit_status(exit.status) as i32,
                                            duration_ms: exit.duration_ms,
                                            error_message: exit.error_message,
                                        })),
                                        seq,
                                    };
                                    let _ = out_tx.send(Ok(ev)).await;
                                    break;
                                }
                                if code != ErrorCode::Busy {
                                    let _ = console
                                        .cancel_exec(
                                            req_id,
                                            libc::SIGKILL,
                                            CancelReason::UserCancelled,
                                        )
                                        .await;
                                }
                                let _ = out_tx.send(Err(map_wire_error_to_status(code, msg))).await;
                                break;
                            }
                            None => {
                                if let Some(exit) = pending_exit.take() {
                                    seq = seq.saturating_add(1);
                                    let ev = RunCommandEvent {
                                        event: Some(run_command_event::Event::Exit(CommandExit {
                                            exit_code: exit.exit_code,
                                            signal: exit.signal,
                                            status: map_exit_status(exit.status) as i32,
                                            duration_ms: exit.duration_ms,
                                            error_message: exit.error_message,
                                        })),
                                        seq,
                                    };
                                    let _ = out_tx.send(Ok(ev)).await;
                                } else {
                                    let _ = out_tx
                                        .send(Err(tonic::Status::aborted(
                                            "console stream closed before CommandExit",
                                        )))
                                        .await;
                                }
                                break;
                            }
                        }
                    }
                    () = drain_sleep => {
                        if let Some(exit) = pending_exit.take() {
                            seq = seq.saturating_add(1);
                            let ev = RunCommandEvent {
                                event: Some(run_command_event::Event::Exit(CommandExit {
                                    exit_code: exit.exit_code,
                                    signal: exit.signal,
                                    status: map_exit_status(exit.status) as i32,
                                    duration_ms: exit.duration_ms,
                                    error_message: exit.error_message,
                                })),
                                seq,
                            };
                            let _ = out_tx.send(Ok(ev)).await;
                        }
                        break;
                    }
                }
            }

            console.unregister_exec(req_id).await;
            mgr.finish_run_to_ready(&sandbox_id, run_token);
        });

        Ok(out_rx)
    }

    async fn start_or_attach_pty_session(
        self: &Arc<Self>,
        params: RunCommandParams,
        resolved_pty: ResolvedPty,
        session_id: String,
        in_stream: tonic::Streaming<RunInteractiveRequest>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        enum Action {
            Reattach {
                session: Arc<PtySession>,
                console: Arc<ConsoleClient>,
                old_active: Option<ActiveRunHandle>,
                run_token: u64,
                run_abort_rx: oneshot::Receiver<String>,
                viewer_abort_rx: oneshot::Receiver<String>,
                outcome: AttachOutcome,
            },
            Create {
                console: Arc<ConsoleClient>,
                merged_env: std::collections::HashMap<String, String>,
                default_cwd: String,
                vmm_exit_rx:
                    Option<tokio::sync::watch::Receiver<Option<crate::vmm_proc::VmmExitEvent>>>,
            },
        }

        let action = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(&params.sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(params.sandbox_id.clone()))?;
            if let Some(ref net) = entry.network_info {
                for secret_name in &net.secret_names {
                    if params.env.contains_key(secret_name) {
                        return Err(SandboxError::InvalidArgument(format!(
                            "RunCommand env var `{secret_name}` conflicts with declared secret \
                             placeholder `{secret_name}`; remove it so real credentials never \
                             enter the guest"
                        )));
                    }
                }
            }

            let existing = entry.pty_sessions.get(&session_id).cloned();
            if let Some(session) = existing
                && (session.is_alive() || params.argv.is_empty())
            {
                match entry.phase {
                    SandboxPhase::Ready => {
                        entry.phase = entry
                            .phase
                            .transition_to(SandboxPhase::Running, &params.sandbox_id)?;
                    }
                    SandboxPhase::Running => {
                        let same_session = entry
                            .active_run
                            .as_ref()
                            .is_some_and(|r| r.session_id.as_deref() == Some(session_id.as_str()));
                        if !same_session {
                            return Err(SandboxError::FailedPrecondition(format!(
                                "sandbox '{}' is busy running another command",
                                params.sandbox_id
                            )));
                        }
                    }
                    other => {
                        return Err(SandboxError::FailedPrecondition(format!(
                            "sandbox '{}' cannot attach PTY session in phase {other:?}",
                            params.sandbox_id
                        )));
                    }
                }
                let Some(console) = entry.console.clone() else {
                    if entry.phase == SandboxPhase::Running && entry.active_run.is_none() {
                        entry.phase = SandboxPhase::Ready;
                    }
                    return Err(SandboxError::FailedPrecondition(format!(
                        "sandbox '{}' has no VirtioConsole connection",
                        params.sandbox_id
                    )));
                };
                let old_active = entry.active_run.take();
                let run_token = self.alloc_run_token();
                let (run_abort_tx, run_abort_rx) = oneshot::channel::<String>();
                entry.active_run = Some(ActiveRunHandle {
                    req_id: session.req_id(),
                    run_token,
                    session_id: Some(session_id.clone()),
                    abort_tx: run_abort_tx,
                });
                let (v_tx, v_rx) = oneshot::channel::<String>();
                let outcome = session.attach(resolved_pty.replay_bytes, v_tx);
                Action::Reattach {
                    session,
                    console,
                    old_active,
                    run_token,
                    run_abort_rx,
                    viewer_abort_rx: v_rx,
                    outcome,
                }
            } else {
                if params.argv.is_empty() {
                    return Err(SandboxError::NotFound(format!(
                        "PTY session '{session_id}' not found in sandbox '{}'",
                        params.sandbox_id
                    )));
                }
                entry.phase = entry
                    .phase
                    .transition_to(SandboxPhase::Running, &params.sandbox_id)?;
                let console = entry.console.clone().ok_or_else(|| {
                    entry.phase = SandboxPhase::Ready;
                    SandboxError::FailedPrecondition(format!(
                        "sandbox '{}' has no VirtioConsole connection",
                        params.sandbox_id
                    ))
                })?;
                entry.pty_sessions.remove(&session_id);
                let mut env = entry.default_env.clone();
                env.extend(params.env);
                let default_cwd = entry.default_cwd.clone();
                let vmm_exit_rx = entry.vmm.as_ref().map(|v| v.subscribe_exit());
                Action::Create {
                    console,
                    merged_env: env,
                    default_cwd,
                    vmm_exit_rx,
                }
            }
        };

        let (session, console, run_token, run_abort_rx, viewer_abort_rx, outcome) = match action {
            Action::Reattach {
                session,
                console,
                old_active,
                run_token,
                run_abort_rx,
                viewer_abort_rx,
                outcome,
            } => {
                if let Some(prev) = old_active {
                    let _ = prev
                        .abort_tx
                        .send("PTY session attached by another viewer".to_string());
                }
                if let AttachOutcome::Attached { viewer_id, .. } = &outcome
                    && session.is_alive()
                    && session.is_current_viewer(*viewer_id)
                    && (resolved_pty.requested_cols.is_some()
                        || resolved_pty.requested_rows.is_some())
                {
                    let (cur_cols, cur_rows) = session.winsize();
                    let new_cols = resolved_pty.requested_cols.unwrap_or(cur_cols).max(1);
                    let new_rows = resolved_pty.requested_rows.unwrap_or(cur_rows).max(1);
                    if console
                        .resize_pty(session.req_id(), new_cols, new_rows)
                        .await
                        .is_ok()
                        && session.is_current_viewer(*viewer_id)
                    {
                        session.update_winsize(new_cols, new_rows);
                    }
                }
                (
                    session,
                    console,
                    run_token,
                    run_abort_rx,
                    viewer_abort_rx,
                    outcome,
                )
            }
            Action::Create {
                console,
                mut merged_env,
                default_cwd,
                vmm_exit_rx,
            } => {
                let effective_term = if let Some(term) = resolved_pty.term {
                    merged_env.insert("TERM".to_string(), term.clone());
                    term
                } else {
                    merged_env
                        .entry("TERM".to_string())
                        .or_insert_with(|| DEFAULT_PTY_TERM.to_string())
                        .clone()
                };
                let cols = resolved_pty.requested_cols.unwrap_or(DEFAULT_PTY_COLS);
                let rows = resolved_pty.requested_rows.unwrap_or(DEFAULT_PTY_ROWS);
                let cwd = if !params.cwd.is_empty() {
                    params.cwd
                } else if !default_cwd.is_empty() {
                    default_cwd
                } else {
                    "/".to_string()
                };
                let start_req = ExecStart {
                    timeout_ms: params.timeout_ms,
                    cwd,
                    argv: params.argv.clone(),
                    env: merged_env.into_iter().collect(),
                    initial_data_credit: 0,
                    tty: true,
                    cols,
                    rows,
                };
                let exec_handle = match console.start_exec(start_req).await {
                    Ok(h) => h,
                    Err(err) => {
                        self.abort_unregistered_run(&params.sandbox_id);
                        return Err(map_console_err(err));
                    }
                };
                let session = PtySession::spawn_from_exec(
                    params.sandbox_id.clone(),
                    session_id.clone(),
                    params.argv,
                    cols,
                    rows,
                    effective_term,
                    resolved_pty.detach_on_disconnect,
                    Arc::clone(&console),
                    exec_handle,
                    vmm_exit_rx,
                );
                let (v_tx, v_rx) = oneshot::channel::<String>();
                let outcome = session.attach(0, v_tx);
                let (run_abort_tx, run_abort_rx) = oneshot::channel::<String>();
                let run_token = self.alloc_run_token();
                let installed = {
                    let mut guard = self
                        .sandboxes
                        .write()
                        .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
                    match guard.get_mut(&params.sandbox_id) {
                        Some(entry)
                            if entry.phase == SandboxPhase::Running
                                && entry.active_run.is_none() =>
                        {
                            entry
                                .pty_sessions
                                .insert(session_id.clone(), Arc::clone(&session));
                            entry.active_run = Some(ActiveRunHandle {
                                req_id: session.req_id(),
                                run_token,
                                session_id: Some(session_id.clone()),
                                abort_tx: run_abort_tx,
                            });
                            true
                        }
                        _ => false,
                    }
                };
                if !installed {
                    session
                        .close_and_cancel(
                            Some(&console),
                            libc::SIGKILL,
                            "sandbox state changed before PTY session could start".to_string(),
                        )
                        .await;
                    return Err(SandboxError::FailedPrecondition(format!(
                        "sandbox '{}' state changed before PTY session could start",
                        params.sandbox_id
                    )));
                }
                (session, console, run_token, run_abort_rx, v_rx, outcome)
            }
        };

        let (out_tx, out_rx) = mpsc::channel::<Result<RunCommandEvent, tonic::Status>>(128);
        spawn_pty_viewer_task(
            Arc::clone(self),
            params.sandbox_id,
            session_id,
            session,
            console,
            run_token,
            Some(in_stream),
            run_abort_rx,
            viewer_abort_rx,
            outcome,
            out_tx,
        );
        Ok(out_rx)
    }

    fn remove_pty_session_entry(&self, sandbox_id: &str, session_id: &str) {
        if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
        {
            entry.pty_sessions.remove(session_id);
        }
    }
}

async fn cleanup_on_viewer_exit(
    mgr: &SandboxManager,
    sandbox_id: &str,
    session_id: &str,
    session: &PtySession,
    console: &ConsoleClient,
    viewer_id: u64,
    reason: &str,
) {
    let was_active = session.detach_if_viewer(viewer_id);
    if was_active && !session.detach_on_disconnect() {
        mgr.remove_pty_session_entry(sandbox_id, session_id);
        session
            .close_and_cancel(Some(console), libc::SIGKILL, reason.to_string())
            .await;
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "PTY viewer task bridges gRPC stream, session handle, and abort channels"
)]
fn spawn_pty_viewer_task(
    mgr: Arc<SandboxManager>,
    sandbox_id: String,
    session_id: String,
    session: Arc<PtySession>,
    console: Arc<ConsoleClient>,
    run_token: u64,
    mut in_stream: Option<tonic::Streaming<RunInteractiveRequest>>,
    mut run_abort_rx: oneshot::Receiver<String>,
    mut viewer_abort_rx: oneshot::Receiver<String>,
    outcome: AttachOutcome,
    out_tx: mpsc::Sender<Result<RunCommandEvent, tonic::Status>>,
) {
    tokio::spawn(async move {
        let mut seq: u64 = 0;

        let (viewer_id, replay, mut live_rx) = match outcome {
            AttachOutcome::Terminated(reason) => {
                let _ = out_tx.send(Err(tonic::Status::aborted(reason))).await;
                mgr.finish_run_to_ready(&sandbox_id, run_token);
                return;
            }
            AttachOutcome::AlreadyExited { replay, exit } => {
                for (kind, bytes) in replay {
                    seq = seq.saturating_add(1);
                    let ev = match kind {
                        PtyStreamKind::Stdout => run_command_event::Event::Stdout(bytes),
                        PtyStreamKind::Stderr => run_command_event::Event::Stderr(bytes),
                    };
                    if out_tx
                        .send(Ok(RunCommandEvent {
                            event: Some(ev),
                            seq,
                        }))
                        .await
                        .is_err()
                    {
                        mgr.finish_run_to_ready(&sandbox_id, run_token);
                        return;
                    }
                }
                seq = seq.saturating_add(1);
                let _ = out_tx
                    .send(Ok(RunCommandEvent {
                        event: Some(run_command_event::Event::Exit(exit)),
                        seq,
                    }))
                    .await;
                mgr.finish_run_to_ready(&sandbox_id, run_token);
                return;
            }
            AttachOutcome::Attached {
                viewer_id,
                replay,
                live_rx,
            } => (viewer_id, replay, live_rx),
        };

        for (kind, bytes) in replay {
            seq = seq.saturating_add(1);
            let ev = match kind {
                PtyStreamKind::Stdout => run_command_event::Event::Stdout(bytes),
                PtyStreamKind::Stderr => run_command_event::Event::Stderr(bytes),
            };
            if out_tx
                .send(Ok(RunCommandEvent {
                    event: Some(ev),
                    seq,
                }))
                .await
                .is_err()
            {
                cleanup_on_viewer_exit(
                    &mgr,
                    &sandbox_id,
                    &session_id,
                    &session,
                    &console,
                    viewer_id,
                    "PTY client disconnected",
                )
                .await;
                mgr.finish_run_to_ready(&sandbox_id, run_token);
                return;
            }
        }

        let mut stdin_eof_sent = false;
        let mut run_abort_open = true;
        let mut viewer_abort_open = true;
        let req_id = session.req_id();

        loop {
            let next_run_abort = async {
                if run_abort_open {
                    (&mut run_abort_rx).await
                } else {
                    std::future::pending().await
                }
            };
            let next_viewer_abort = async {
                if viewer_abort_open {
                    (&mut viewer_abort_rx).await
                } else {
                    std::future::pending().await
                }
            };
            let next_in = async {
                if let Some(stream) = in_stream.as_mut() {
                    stream.next().await
                } else {
                    std::future::pending::<Option<Result<RunInteractiveRequest, tonic::Status>>>()
                        .await
                }
            };

            tokio::select! {
                biased;
                abort_reason = next_run_abort => {
                    match abort_reason {
                        Ok(msg) => {
                            let _ = out_tx.send(Err(tonic::Status::aborted(msg))).await;
                            session.detach_if_viewer(viewer_id);
                            break;
                        }
                        Err(_) => {
                            run_abort_open = false;
                        }
                    }
                }
                abort_reason = next_viewer_abort => {
                    match abort_reason {
                        Ok(msg) => {
                            let _ = out_tx.send(Err(tonic::Status::aborted(msg))).await;
                            session.detach_if_viewer(viewer_id);
                            break;
                        }
                        Err(_) => {
                            viewer_abort_open = false;
                        }
                    }
                }
                () = out_tx.closed() => {
                    cleanup_on_viewer_exit(
                        &mgr,
                        &sandbox_id,
                        &session_id,
                        &session,
                        &console,
                        viewer_id,
                        "PTY client disconnected",
                    )
                    .await;
                    break;
                }
                maybe_in = next_in => {
                    match maybe_in {
                        Some(Ok(req)) => match req.input {
                            Some(run_interactive_request::Input::Start(_)) => {
                                cleanup_on_viewer_exit(
                                    &mgr,
                                    &sandbox_id,
                                    &session_id,
                                    &session,
                                    &console,
                                    viewer_id,
                                    "duplicate start frame",
                                )
                                .await;
                                let _ = out_tx
                                    .send(Err(tonic::Status::invalid_argument(
                                        "duplicate `start` frame in RunInteractive stream",
                                    )))
                                    .await;
                                break;
                            }
                            Some(run_interactive_request::Input::Stdin(data)) => {
                                if stdin_eof_sent {
                                    cleanup_on_viewer_exit(
                                        &mgr,
                                        &sandbox_id,
                                        &session_id,
                                        &session,
                                        &console,
                                        viewer_id,
                                        "stdin after stdin_eof",
                                    )
                                    .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(
                                            "cannot send stdin after stdin_eof",
                                        )))
                                        .await;
                                    break;
                                }
                                if session.is_alive()
                                    && let Err(err) = console.send_exec_stdin(req_id, data, false).await
                                {
                                    let _ = out_tx
                                        .send(Err(crate::service::map_sandbox_error(
                                            map_console_err(err),
                                        )))
                                        .await;
                                    cleanup_on_viewer_exit(
                                        &mgr,
                                        &sandbox_id,
                                        &session_id,
                                        &session,
                                        &console,
                                        viewer_id,
                                        "PTY stdin send failed",
                                    )
                                    .await;
                                    break;
                                }
                            }
                            Some(run_interactive_request::Input::StdinEof(eof)) => {
                                if eof && !stdin_eof_sent {
                                    stdin_eof_sent = true;
                                    if session.is_alive()
                                        && let Err(err) =
                                            console.send_exec_stdin(req_id, Vec::new(), true).await
                                    {
                                        let _ = out_tx
                                            .send(Err(crate::service::map_sandbox_error(
                                                map_console_err(err),
                                            )))
                                            .await;
                                        cleanup_on_viewer_exit(
                                            &mgr,
                                            &sandbox_id,
                                            &session_id,
                                            &session,
                                            &console,
                                            viewer_id,
                                            "PTY stdin EOF send failed",
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            }
                            Some(run_interactive_request::Input::Resize(resize)) => {
                                let cols = u16::try_from(resize.cols).ok().filter(|&c| c > 0);
                                let rows = u16::try_from(resize.rows).ok().filter(|&r| r > 0);
                                let (Some(cols), Some(rows)) = (cols, rows) else {
                                    cleanup_on_viewer_exit(
                                        &mgr,
                                        &sandbox_id,
                                        &session_id,
                                        &session,
                                        &console,
                                        viewer_id,
                                        "invalid PTY resize dimensions",
                                    )
                                    .await;
                                    let _ = out_tx
                                        .send(Err(tonic::Status::invalid_argument(format!(
                                            "invalid PTY resize dimensions cols={} rows={}",
                                            resize.cols, resize.rows
                                        ))))
                                        .await;
                                    break;
                                };
                                if session.is_alive() {
                                    if let Err(err) = console.resize_pty(req_id, cols, rows).await {
                                        let _ = out_tx
                                            .send(Err(crate::service::map_sandbox_error(
                                                map_console_err(err),
                                            )))
                                            .await;
                                        cleanup_on_viewer_exit(
                                            &mgr,
                                            &sandbox_id,
                                            &session_id,
                                            &session,
                                            &console,
                                            viewer_id,
                                            "PTY resize failed",
                                        )
                                        .await;
                                        break;
                                    }
                                    session.update_winsize(cols, rows);
                                }
                            }
                            None => {
                                cleanup_on_viewer_exit(
                                    &mgr,
                                    &sandbox_id,
                                    &session_id,
                                    &session,
                                    &console,
                                    viewer_id,
                                    "empty RunInteractiveRequest frame",
                                )
                                .await;
                                let _ = out_tx
                                    .send(Err(tonic::Status::invalid_argument(
                                        "empty RunInteractiveRequest frame",
                                    )))
                                    .await;
                                break;
                            }
                        },
                        Some(Err(_status)) => {
                            cleanup_on_viewer_exit(
                                &mgr,
                                &sandbox_id,
                                &session_id,
                                &session,
                                &console,
                                viewer_id,
                                "PTY client stream error",
                            )
                            .await;
                            break;
                        }
                        None => {
                            in_stream = None;
                            if !session.detach_on_disconnect() && !stdin_eof_sent {
                                stdin_eof_sent = true;
                                if session.is_alive() {
                                    let _ = console.send_exec_stdin(req_id, Vec::new(), true).await;
                                }
                            }
                        }
                    }
                }
                maybe_out = live_rx.recv() => {
                    match maybe_out {
                        Some(PtyOutput::Chunk(kind, bytes)) => {
                            seq = seq.saturating_add(1);
                            let ev = match kind {
                                PtyStreamKind::Stdout => run_command_event::Event::Stdout(bytes),
                                PtyStreamKind::Stderr => run_command_event::Event::Stderr(bytes),
                            };
                            if out_tx
                                .send(Ok(RunCommandEvent {
                                    event: Some(ev),
                                    seq,
                                }))
                                .await
                                .is_err()
                            {
                                cleanup_on_viewer_exit(
                                    &mgr,
                                    &sandbox_id,
                                    &session_id,
                                    &session,
                                    &console,
                                    viewer_id,
                                    "PTY client disconnected",
                                )
                                .await;
                                break;
                            }
                        }
                        Some(PtyOutput::Exit(exit)) => {
                            seq = seq.saturating_add(1);
                            let _ = out_tx
                                .send(Ok(RunCommandEvent {
                                    event: Some(run_command_event::Event::Exit(exit)),
                                    seq,
                                }))
                                .await;
                            session.detach_if_viewer(viewer_id);
                            break;
                        }
                        Some(PtyOutput::Error(status)) => {
                            let _ = out_tx.send(Err(status)).await;
                            session.detach_if_viewer(viewer_id);
                            break;
                        }
                        None => {
                            session.detach_if_viewer(viewer_id);
                            break;
                        }
                    }
                }
            }
        }

        mgr.finish_run_to_ready(&sandbox_id, run_token);
    });
}

impl SandboxManager {
    /// Stream a file or archive from the host into a `Ready` sandbox.
    pub async fn copy_to_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        format: WireCopyFormat,
        mode: u32,
        total_bytes: u64,
        chunks_rx: mpsc::Receiver<Vec<u8>>,
    ) -> Result<CopyDone, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;
        console
            .copy_to_guest(
                guest_path,
                format,
                mode,
                total_bytes,
                chunks_rx,
                DEFAULT_COPY_TIMEOUT,
            )
            .await
            .map_err(map_console_err)
    }

    /// Copy a file or directory archive from a `Ready` sandbox, validating untrusted tar streams
    /// against Invariant I7 before returning any bytes.
    pub async fn copy_from_sandbox(
        &self,
        sandbox_id: &str,
        guest_path: String,
        requested_format: ProtoCopyFormat,
        limits: ExtractLimits,
    ) -> Result<CopyFromOutcome, SandboxError> {
        validate_guest_path(&guest_path)
            .map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
        let console = self.require_ready_console(sandbox_id)?;

        let (resolved_proto_fmt, ack, payload, done) = match requested_format {
            ProtoCopyFormat::Unspecified => {
                match console
                    .copy_from_guest(
                        guest_path.clone(),
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                {
                    Ok((ack, data, done)) => (ProtoCopyFormat::SingleFile, ack, data, done),
                    Err(ConsoleClientError::Guest {
                        code: ErrorCode::InvalidArgument,
                        ..
                    }) => {
                        let (ack, data, done) = console
                            .copy_from_guest(
                                guest_path,
                                WireCopyFormat::TarGz,
                                limits.max_bytes,
                                DEFAULT_COPY_TIMEOUT,
                            )
                            .await
                            .map_err(map_console_err)?;
                        (ProtoCopyFormat::TarGz, ack, data, done)
                    }
                    Err(err) => return Err(map_console_err(err)),
                }
            }
            ProtoCopyFormat::SingleFile => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::SingleFile,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::SingleFile, ack, data, done)
            }
            ProtoCopyFormat::Tar => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::Tar,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::Tar, ack, data, done)
            }
            ProtoCopyFormat::TarGz => {
                let (ack, data, done) = console
                    .copy_from_guest(
                        guest_path,
                        WireCopyFormat::TarGz,
                        limits.max_bytes,
                        DEFAULT_COPY_TIMEOUT,
                    )
                    .await
                    .map_err(map_console_err)?;
                (ProtoCopyFormat::TarGz, ack, data, done)
            }
        };

        let mut files_transferred = done.files_transferred;
        if matches!(
            resolved_proto_fmt,
            ProtoCopyFormat::Tar | ProtoCopyFormat::TarGz
        ) {
            let compression = if resolved_proto_fmt == ProtoCopyFormat::TarGz {
                Compression::Gzip
            } else {
                Compression::None
            };
            let stats = validate_tar_bytes(&payload, compression, limits).map_err(|e| {
                let msg = e.to_string();
                if msg.contains("limit") {
                    SandboxError::ResourceExhausted(msg)
                } else {
                    SandboxError::InvalidArgument(msg)
                }
            })?;
            if files_transferred == 0 {
                files_transferred = stats.total_files;
            }
        }

        let total_bytes = u64::try_from(payload.len()).unwrap_or(ack.accepted_size);
        let bytes_transferred = if done.bytes_transferred == 0 {
            total_bytes
        } else {
            done.bytes_transferred
        };
        Ok(CopyFromOutcome {
            format: resolved_proto_fmt,
            total_bytes,
            mode: ack.mode,
            bytes: payload,
            bytes_transferred,
            files_transferred,
        })
    }
}

pub(crate) async fn run_internal_guest_exec(
    console: &ConsoleClient,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<(i32, String, String), SandboxError> {
    let timeout_ms = u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let mut handle = console
        .start_exec(ExecStart {
            timeout_ms,
            cwd: "/".to_string(),
            argv,
            env: Vec::new(),
            initial_data_credit: 0,
            ..Default::default()
        })
        .await
        .map_err(map_console_err)?;
    let req_id = handle.req_id;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let mut pending_exit = None;
    let mut drain_deadline: Option<tokio::time::Instant> = None;

    let res = tokio::time::timeout(timeout + Duration::from_secs(2), async {
        loop {
            if pending_exit.is_some() && stdout_eof && stderr_eof {
                break;
            }
            let drain_sleep = async {
                if let Some(d) = drain_deadline {
                    tokio::time::sleep_until(d).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                ev = handle.events.recv() => match ev {
                    Some(ExecWireEvent::Stdout(b)) => stdout.extend_from_slice(&b),
                    Some(ExecWireEvent::Stderr(b)) => stderr.extend_from_slice(&b),
                    Some(ExecWireEvent::StdoutEof) => stdout_eof = true,
                    Some(ExecWireEvent::StderrEof) => stderr_eof = true,
                    Some(ExecWireEvent::Exit(exit)) => {
                        let expect_eofs = matches!(
                            exit.status,
                            ExecExitStatus::Exited | ExecExitStatus::Signaled
                        );
                        pending_exit = Some(exit);
                        if !expect_eofs || (stdout_eof && stderr_eof) {
                            break;
                        }
                        drain_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(100));
                    }
                    Some(ExecWireEvent::Error(code, msg)) => {
                        return Err(SandboxError::Internal(format!(
                            "guest exec wire error ({code:?}): {msg}"
                        )));
                    }
                    None => {
                        if pending_exit.is_none() {
                            return Err(SandboxError::Internal(
                                "console stream closed during internal guest exec".to_string(),
                            ));
                        }
                        break;
                    }
                },
                () = drain_sleep => break,
            }
        }
        Ok::<_, SandboxError>(pending_exit)
    })
    .await;

    console.unregister_exec(req_id).await;

    let exit = match res {
        Ok(Ok(Some(exit))) => exit,
        Ok(Ok(None)) => {
            return Err(SandboxError::Internal(
                "internal guest exec ended without exit event".to_string(),
            ));
        }
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            let _ = console
                .cancel_exec(req_id, libc::SIGKILL, CancelReason::TimedOut)
                .await;
            return Err(SandboxError::DeadlineExceeded(
                "internal guest exec timed out".to_string(),
            ));
        }
    };

    let out_str = String::from_utf8_lossy(&stdout).into_owned();
    let err_str = String::from_utf8_lossy(&stderr).into_owned();
    if exit.status != ExecExitStatus::Exited {
        return Err(SandboxError::Internal(format!(
            "internal guest exec failed ({:?}): {}",
            exit.status, exit.error_message
        )));
    }
    Ok((exit.exit_code, out_str, err_str))
}

pub(crate) async fn mount_guest_disk(
    console: &ConsoleClient,
    mount_path: &str,
    read_only: bool,
) -> Result<(), SandboxError> {
    let script = if read_only {
        "mkdir -p -- \"$1\" && mount -t ext4 -o ro /dev/vda \"$1\""
    } else {
        "mkdir -p -- \"$1\" && mount -t ext4 /dev/vda \"$1\""
    };
    let (code, stdout, stderr) = run_internal_guest_exec(
        console,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
            "pumice-mount".to_string(),
            mount_path.to_string(),
        ],
        GUEST_MOUNT_TIMEOUT,
    )
    .await?;
    if code != 0 {
        return Err(SandboxError::Internal(format!(
            "failed to mount persistent disk /dev/vda at `{mount_path}` (exit={code}): \
             stdout={stdout:?} stderr={stderr:?}"
        )));
    }
    Ok(())
}

pub(crate) async fn unmount_guest_disk(console: &ConsoleClient, mount_path: &str) {
    match run_internal_guest_exec(
        console,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sync && umount -- \"$1\"".to_string(),
            "pumice-umount".to_string(),
            mount_path.to_string(),
        ],
        GUEST_UMOUNT_TIMEOUT,
    )
    .await
    {
        Ok((0, _, _)) => {}
        Ok((code, stdout, stderr)) => {
            warn!(
                mount_path,
                exit_code = code,
                stdout = %stdout.trim(),
                stderr = %stderr.trim(),
                "best-effort guest disk unmount returned non-zero status"
            );
        }
        Err(err) => {
            warn!(mount_path, error = %err, "best-effort guest disk unmount failed");
        }
    }
}

pub(crate) async fn install_mitm_ca(
    console: &ConsoleClient,
    guest_path: &str,
    ca_cert_pem: &str,
) -> Result<(), SandboxError> {
    let bytes = ca_cert_pem.as_bytes();
    let total_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let (tx, rx) = mpsc::channel(8);
    let owned = bytes.to_vec();
    tokio::spawn(async move {
        for chunk in owned.chunks(COPY_CHUNK_SIZE) {
            if tx.send(chunk.to_vec()).await.is_err() {
                break;
            }
        }
    });
    console
        .copy_to_guest(
            guest_path.to_string(),
            WireCopyFormat::SingleFile,
            0o644,
            total_bytes,
            rx,
            GUEST_CA_COPY_TIMEOUT,
        )
        .await
        .map_err(map_console_err)?;
    Ok(())
}

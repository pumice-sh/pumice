use std::sync::Arc;
use std::time::Duration;

use pumice_proto::v1::{CommandExit, RunCommandEvent, run_command_event, run_interactive_request};
use pumice_proto::wire::{CancelReason, ErrorCode, ExecExit, ExecStart};
use tokio::sync::{mpsc, oneshot};

use super::pty::validate_pty_config;
use super::{DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS, DEFAULT_PTY_TERM, InteractiveInput};
use crate::console_client::ExecWireEvent;
use crate::sandbox::{ActiveRunHandle, SandboxManager};
use crate::sandbox_state::{
    RunCommandParams, SandboxError, SandboxPhase, map_console_err, map_exit_status,
    map_wire_error_to_status, wait_optional_vmm_exit,
};

fn build_exit_event(exit: ExecExit, seq: u64) -> RunCommandEvent {
    RunCommandEvent {
        event: Some(run_command_event::Event::Exit(CommandExit {
            exit_code: exit.exit_code,
            signal: exit.signal,
            status: map_exit_status(exit.status) as i32,
            duration_ms: exit.duration_ms,
            error_message: exit.error_message,
        })),
        seq,
    }
}

impl SandboxManager {
    /// Execute a command inside a `Ready` sandbox and return a live event stream receiver.
    pub async fn run_command(
        self: &Arc<Self>,
        params: RunCommandParams,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, None).await
    }

    /// Execute an interactive command (with live stdin, stdin EOF, and PTY window resizing) inside
    /// a `Ready` sandbox and return a live event stream receiver.
    pub async fn run_interactive(
        self: &Arc<Self>,
        params: RunCommandParams,
        in_rx: mpsc::Receiver<InteractiveInput>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        self.start_exec_stream(params, Some(in_rx)).await
    }

    async fn start_exec_stream(
        self: &Arc<Self>,
        params: RunCommandParams,
        mut in_rx: Option<mpsc::Receiver<InteractiveInput>>,
    ) -> Result<mpsc::Receiver<Result<RunCommandEvent, tonic::Status>>, SandboxError> {
        let resolved_pty = validate_pty_config(params.pty.as_ref())?;
        if in_rx.is_none()
            && (resolved_pty.session_id.is_some()
                || resolved_pty.detach_on_disconnect
                || params.pty.as_ref().is_some_and(|p| p.replay_bytes > 0))
        {
            return Err(SandboxError::InvalidArgument(
                "named persistent PTY sessions are only supported via RunInteractive".to_string(),
            ));
        }

        if let Some(session_id) = resolved_pty.session_id.clone()
            && let Some(rx) = in_rx
        {
            return self
                .start_or_attach_pty_session(params, resolved_pty, session_id, rx)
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
            let mut pending_exit: Option<ExecExit> = None;
            let mut exit_drain_deadline: Option<tokio::time::Instant> = None;
            let mut stdin_eof_sent = false;

            loop {
                if stdout_eof
                    && stderr_eof
                    && let Some(exit) = pending_exit.take()
                {
                    seq = seq.saturating_add(1);
                    let _ = out_tx.send(Ok(build_exit_event(exit, seq))).await;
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
                    if let Some(rx) = in_rx.as_mut() {
                        rx.recv().await
                    } else {
                        std::future::pending::<Option<InteractiveInput>>().await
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
                            Some(InteractiveInput::Frame(req)) => match req.input {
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
                            Some(InteractiveInput::StreamError) => {
                                let _ = console
                                    .cancel_exec(req_id, libc::SIGKILL, CancelReason::UserCancelled)
                                    .await;
                                break;
                            }
                            None => {
                                in_rx = None;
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
                                    let _ = out_tx.send(Ok(build_exit_event(exit, seq))).await;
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
                                    let _ = out_tx.send(Ok(build_exit_event(exit, seq))).await;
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
                                    let _ = out_tx.send(Ok(build_exit_event(exit, seq))).await;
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
                            let _ = out_tx.send(Ok(build_exit_event(exit, seq))).await;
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
}

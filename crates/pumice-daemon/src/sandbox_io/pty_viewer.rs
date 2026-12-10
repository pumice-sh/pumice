use std::sync::Arc;

use pumice_proto::v1::{RunCommandEvent, run_command_event, run_interactive_request};
use tokio::sync::{mpsc, oneshot};

use super::InteractiveInput;
use crate::console_client::ConsoleClient;
use crate::pty_session::{AttachOutcome, PtyOutput, PtySession, PtyStreamKind};
use crate::sandbox::SandboxManager;
use crate::sandbox_state::map_console_err;

pub(super) struct PtyViewerContext {
    pub(super) mgr: Arc<SandboxManager>,
    pub(super) sandbox_id: String,
    pub(super) session_id: String,
    pub(super) session: Arc<PtySession>,
    pub(super) console: Arc<ConsoleClient>,
    pub(super) run_token: u64,
    pub(super) in_rx: Option<mpsc::Receiver<InteractiveInput>>,
    pub(super) run_abort_rx: oneshot::Receiver<String>,
    pub(super) viewer_abort_rx: oneshot::Receiver<String>,
    pub(super) outcome: AttachOutcome,
    pub(super) out_tx: mpsc::Sender<Result<RunCommandEvent, tonic::Status>>,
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

pub(super) fn spawn_pty_viewer_task(ctx: PtyViewerContext) {
    let PtyViewerContext {
        mgr,
        sandbox_id,
        session_id,
        session,
        console,
        run_token,
        mut in_rx,
        mut run_abort_rx,
        mut viewer_abort_rx,
        outcome,
        out_tx,
    } = ctx;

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
                if let Some(rx) = in_rx.as_mut() {
                    rx.recv().await
                } else {
                    std::future::pending::<Option<InteractiveInput>>().await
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
                        Some(InteractiveInput::Frame(req)) => match req.input {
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
                        Some(InteractiveInput::StreamError) => {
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
                            in_rx = None;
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

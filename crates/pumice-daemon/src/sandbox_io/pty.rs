use std::sync::Arc;

use pumice_proto::v1::{PtyConfig, PtySessionInfo, RunCommandEvent};
use pumice_proto::wire::ExecStart;
use tokio::sync::{mpsc, oneshot};

use super::pty_viewer::{PtyViewerContext, spawn_pty_viewer_task};
use super::{DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS, DEFAULT_PTY_TERM, InteractiveInput};
use crate::console_client::ConsoleClient;
use crate::pty_session::{
    AttachOutcome, DEFAULT_PTY_SCROLLBACK_BYTES, PtySession, validate_pty_session_id,
};
use crate::sandbox::{ActiveRunHandle, SandboxManager};
use crate::sandbox_state::{RunCommandParams, SandboxError, SandboxPhase, map_console_err};

#[derive(Debug, Clone)]
pub(super) struct ResolvedPty {
    pub(super) enabled: bool,
    pub(super) requested_cols: Option<u16>,
    pub(super) requested_rows: Option<u16>,
    pub(super) term: Option<String>,
    pub(super) session_id: Option<String>,
    pub(super) detach_on_disconnect: bool,
    pub(super) replay_bytes: usize,
}

pub(super) fn validate_pty_config(pty: Option<&PtyConfig>) -> Result<ResolvedPty, SandboxError> {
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

    pub(super) async fn start_or_attach_pty_session(
        self: &Arc<Self>,
        params: RunCommandParams,
        resolved_pty: ResolvedPty,
        session_id: String,
        in_rx: mpsc::Receiver<InteractiveInput>,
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
        spawn_pty_viewer_task(PtyViewerContext {
            mgr: Arc::clone(self),
            sandbox_id: params.sandbox_id,
            session_id,
            session,
            console,
            run_token,
            in_rx: Some(in_rx),
            run_abort_rx,
            viewer_abort_rx,
            outcome,
            out_tx,
        });
        Ok(out_rx)
    }

    pub(super) fn remove_pty_session_entry(&self, sandbox_id: &str, session_id: &str) {
        if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
        {
            entry.pty_sessions.remove(session_id);
        }
    }
}

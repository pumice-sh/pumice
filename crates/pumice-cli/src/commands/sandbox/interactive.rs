use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use pumice_proto::v1::{
    ClosePtySessionRequest, CommandExit, CommandExitStatus, ListPtySessionsRequest, PtyConfig,
    PtyResizeRequest, RunCommandRequest, RunInteractiveRequest, run_command_event,
    run_interactive_request,
};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use super::args::{AttachArgs, CloseSessionArgs, RunArgs, SessionsArgs};
use super::specs::map_command_exit_code;
use super::terminal::{RawTerminalGuard, StdinPumpGuard, query_terminal_winsize};
use crate::client::connect_uds;
use crate::commands::CommandContext;
use crate::output::{
    PtySessionView, RunStreamEventView, print_json, print_ndjson, print_pty_sessions_table,
};

pub async fn run_exec(ctx: &CommandContext, args: RunArgs) -> Result<ExitCode> {
    if (args.session.is_some() || args.detach_on_disconnect) && !args.tty {
        bail!("--session and --detach-on-disconnect require -t/--tty");
    }
    if args.session.as_deref() == Some("") {
        bail!("--session must not be empty");
    }
    if args.detach_on_disconnect && args.session.is_none() {
        bail!("--detach-on-disconnect requires --session <NAME>");
    }
    if args.interactive || args.tty {
        return run_interactive_exec(ctx, args).await;
    }
    let mut client = connect_uds(&ctx.socket_path).await?;
    let req = RunCommandRequest {
        sandbox_id: args.id,
        argv: args.command,
        env: args.env.into_iter().collect::<HashMap<_, _>>(),
        cwd: args.cwd.unwrap_or_default(),
        timeout_ms: args.timeout_ms.unwrap_or(0),
        pty: None,
    };

    let mut stream = client
        .run_command(req)
        .await
        .context("RunCommand RPC failed")?
        .into_inner();

    let mut last_seq: u64 = 0;
    let mut final_exit: Option<CommandExit> = None;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                if sig.is_ok() {
                    drop(stream);
                    if ctx.json {
                        print_ndjson(&RunStreamEventView::cancelled(last_seq.saturating_add(1)))?;
                    } else {
                        eprintln!("pumice: cancelled (SIGINT)");
                    }
                    return Ok(ExitCode::from(130));
                }
            }
            next_item = stream.next() => {
                match next_item {
                    Some(Ok(ev)) => {
                        last_seq = ev.seq;
                        match ev.event {
                            Some(run_command_event::Event::Stdout(bytes)) => {
                                write_stream_chunk(ctx, ev.seq, false, &bytes)?;
                            }
                            Some(run_command_event::Event::Stderr(bytes)) => {
                                write_stream_chunk(ctx, ev.seq, true, &bytes)?;
                            }
                            Some(run_command_event::Event::Exit(exit)) => {
                                if ctx.json {
                                    print_ndjson(&RunStreamEventView::exit(ev.seq, &exit))?;
                                } else if !exit.error_message.is_empty()
                                    && exit.status != CommandExitStatus::Exited as i32
                                {
                                    eprintln!("pumice: {}", exit.error_message);
                                }
                                final_exit = Some(exit);
                                break;
                            }
                            None => {}
                        }
                    }
                    Some(Err(status)) => {
                        return Err(anyhow::anyhow!("RunCommand stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    match final_exit {
        Some(exit) => Ok(map_command_exit_code(&exit)),
        None => bail!("RunCommand stream closed without CommandExit event"),
    }
}

fn detect_winsize_fd() -> Option<RawFd> {
    if io::stdin().is_terminal() {
        Some(io::stdin().as_raw_fd())
    } else if io::stdout().is_terminal() {
        Some(io::stdout().as_raw_fd())
    } else {
        None
    }
}

fn write_stream_chunk(ctx: &CommandContext, seq: u64, is_stderr: bool, bytes: &[u8]) -> Result<()> {
    if ctx.json {
        let view = if is_stderr {
            RunStreamEventView::stderr(seq, bytes)
        } else {
            RunStreamEventView::stdout(seq, bytes)
        };
        return print_ndjson(&view);
    }
    if is_stderr {
        let mut err = io::stderr().lock();
        err.write_all(bytes)?;
        err.flush()?;
    } else {
        let mut out = io::stdout().lock();
        out.write_all(bytes)?;
        out.flush()?;
    }
    Ok(())
}

async fn run_interactive_exec(ctx: &CommandContext, args: RunArgs) -> Result<ExitCode> {
    if args.cols == Some(0) {
        bail!("--cols must be greater than 0");
    }
    if args.rows == Some(0) {
        bail!("--rows must be greater than 0");
    }

    let winsize_fd = detect_winsize_fd();

    let detected_winsize = winsize_fd.and_then(query_terminal_winsize);
    let (cols, rows) = if args.tty {
        let cols = args
            .cols
            .or_else(|| detected_winsize.map(|(c, _)| c))
            .unwrap_or(80);
        let rows = args
            .rows
            .or_else(|| detected_winsize.map(|(_, r)| r))
            .unwrap_or(24);
        (cols, rows)
    } else {
        (args.cols.unwrap_or(0), args.rows.unwrap_or(0))
    };

    let term = if args.tty {
        args.term
            .or_else(|| std::env::var("TERM").ok().filter(|t| !t.is_empty()))
            .unwrap_or_else(|| "xterm-256color".to_string())
    } else {
        args.term.unwrap_or_default()
    };

    let mut client = connect_uds(&ctx.socket_path).await?;
    let start_req = RunCommandRequest {
        sandbox_id: args.id,
        argv: args.command,
        env: args.env.into_iter().collect::<HashMap<_, _>>(),
        cwd: args.cwd.unwrap_or_default(),
        timeout_ms: args.timeout_ms.unwrap_or(0),
        pty: Some(PtyConfig {
            enabled: args.tty,
            rows,
            cols,
            term,
            session_id: args.session.unwrap_or_default(),
            detach_on_disconnect: args.detach_on_disconnect,
            replay_bytes: 0,
        }),
    };

    drive_interactive_stream(ctx, &mut client, start_req, args.tty, winsize_fd).await
}

pub async fn run_attach(ctx: &CommandContext, args: AttachArgs) -> Result<ExitCode> {
    if args.session_id.is_empty() {
        bail!("session_id must not be empty");
    }
    if args.cols == Some(0) {
        bail!("--cols must be greater than 0");
    }
    if args.rows == Some(0) {
        bail!("--rows must be greater than 0");
    }

    let winsize_fd = detect_winsize_fd();

    let detected_winsize = winsize_fd.and_then(query_terminal_winsize);
    let cols = args
        .cols
        .or_else(|| detected_winsize.map(|(c, _)| c))
        .unwrap_or(0);
    let rows = args
        .rows
        .or_else(|| detected_winsize.map(|(_, r)| r))
        .unwrap_or(0);

    let mut client = connect_uds(&ctx.socket_path).await?;
    let start_req = RunCommandRequest {
        sandbox_id: args.sandbox_id,
        argv: Vec::new(),
        env: HashMap::new(),
        cwd: String::new(),
        timeout_ms: 0,
        pty: Some(PtyConfig {
            enabled: true,
            rows,
            cols,
            term: args.term.unwrap_or_default(),
            session_id: args.session_id,
            detach_on_disconnect: true,
            replay_bytes: args.replay_bytes.unwrap_or(0),
        }),
    };

    drive_interactive_stream(ctx, &mut client, start_req, true, winsize_fd).await
}

pub async fn run_sessions(ctx: &CommandContext, args: SessionsArgs) -> Result<ExitCode> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .list_pty_sessions(ListPtySessionsRequest {
            sandbox_id: args.sandbox_id.clone(),
        })
        .await
        .context("ListPtySessions RPC failed")?
        .into_inner();

    if ctx.json {
        let views: Vec<PtySessionView> = resp.sessions.iter().map(PtySessionView::from).collect();
        print_json(&serde_json::json!({
            "sandbox_id": args.sandbox_id,
            "sessions": views,
        }))?;
    } else {
        print_pty_sessions_table(&resp.sessions);
    }
    Ok(ExitCode::SUCCESS)
}

pub async fn run_close_session(ctx: &CommandContext, args: CloseSessionArgs) -> Result<ExitCode> {
    if args.session_id.is_empty() {
        bail!("session_id must not be empty");
    }
    if let Some(sig) = args.signal
        && sig < 0
    {
        bail!("--signal must be >= 0");
    }
    let mut client = connect_uds(&ctx.socket_path).await?;
    let resp = client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: args.sandbox_id,
            session_id: args.session_id,
            signal: args.signal.unwrap_or(0),
        })
        .await
        .context("ClosePtySession RPC failed")?
        .into_inner();

    if ctx.json {
        print_json(&serde_json::json!({
            "sandbox_id": resp.sandbox_id,
            "session_id": resp.session_id,
            "closed": resp.closed,
        }))?;
    } else {
        println!(
            "Closed PTY session {} in sandbox {} (closed: {})",
            resp.session_id, resp.sandbox_id, resp.closed
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Field declaration order defines teardown order (`stream` -> `tx` -> `_stdin_pump` -> `_raw_guard`).
struct InteractiveStreamGuards {
    stream: tonic::Streaming<pumice_proto::v1::RunCommandEvent>,
    tx: mpsc::Sender<RunInteractiveRequest>,
    _stdin_pump: StdinPumpGuard,
    _raw_guard: Option<RawTerminalGuard>,
}

async fn drive_interactive_stream(
    ctx: &CommandContext,
    client: &mut pumice_proto::v1::sandbox_service_client::SandboxServiceClient<
        tonic::transport::Channel,
    >,
    start_req: RunCommandRequest,
    tty: bool,
    winsize_fd: Option<RawFd>,
) -> Result<ExitCode> {
    let stdin_is_tty = io::stdin().is_terminal();
    let detach_session = start_req
        .pty
        .as_ref()
        .filter(|p| p.detach_on_disconnect && !p.session_id.is_empty())
        .map(|p| p.session_id.clone());

    let raw_guard = if tty && stdin_is_tty {
        Some(
            RawTerminalGuard::enter(io::stdin().as_raw_fd())
                .context("failed to enter raw terminal mode")?,
        )
    } else {
        None
    };

    let (tx, rx) = mpsc::channel::<RunInteractiveRequest>(64);
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(start_req)),
    })
    .await
    .map_err(|_| anyhow::anyhow!("failed to enqueue initial RunInteractive start request"))?;

    let mut sigwinch = if tty && winsize_fd.is_some() {
        Some(signal(SignalKind::window_change()).context("failed to subscribe to SIGWINCH")?)
    } else {
        None
    };

    let stdin_pump = StdinPumpGuard::spawn(io::stdin().as_raw_fd(), tx.clone())
        .context("failed to start stdin reader")?;

    let stream = client
        .run_interactive(ReceiverStream::new(rx))
        .await
        .context("RunInteractive RPC failed")?
        .into_inner();

    let mut guards = InteractiveStreamGuards {
        stream,
        tx,
        _stdin_pump: stdin_pump,
        _raw_guard: raw_guard,
    };

    let mut last_seq: u64 = 0;
    let mut final_exit: Option<CommandExit> = None;
    let mut cancelled = false;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            sig = &mut ctrl_c => {
                if sig.is_ok() {
                    cancelled = true;
                    break;
                }
            }
            Some(()) = async {
                match sigwinch.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(fd) = winsize_fd
                    && let Some((new_cols, new_rows)) = query_terminal_winsize(fd)
                {
                    let _ = guards.tx.try_send(RunInteractiveRequest {
                        input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
                            cols: new_cols,
                            rows: new_rows,
                        })),
                    });
                }
            }
            next_item = guards.stream.next() => {
                match next_item {
                    Some(Ok(ev)) => {
                        last_seq = ev.seq;
                        match ev.event {
                            Some(run_command_event::Event::Stdout(bytes)) => {
                                write_stream_chunk(ctx, ev.seq, false, &bytes)?;
                            }
                            Some(run_command_event::Event::Stderr(bytes)) => {
                                write_stream_chunk(ctx, ev.seq, true, &bytes)?;
                            }
                            Some(run_command_event::Event::Exit(exit)) => {
                                final_exit = Some(exit);
                                break;
                            }
                            None => {}
                        }
                    }
                    Some(Err(status)) => {
                        return Err(anyhow::anyhow!("RunInteractive stream error: {status}"));
                    }
                    None => break,
                }
            }
        }
    }

    drop(guards);

    if cancelled {
        if ctx.json {
            print_ndjson(&RunStreamEventView::cancelled(last_seq.saturating_add(1)))?;
        } else if let Some(session_id) = detach_session {
            eprintln!("pumice: detached from PTY session '{session_id}' (SIGINT)");
        } else {
            eprintln!("pumice: cancelled (SIGINT)");
        }
        return Ok(ExitCode::from(130));
    }

    match final_exit {
        Some(exit) => {
            if ctx.json {
                print_ndjson(&RunStreamEventView::exit(last_seq, &exit))?;
            } else if !exit.error_message.is_empty()
                && exit.status != CommandExitStatus::Exited as i32
            {
                eprintln!("pumice: {}", exit.error_message);
            }
            Ok(map_command_exit_code(&exit))
        }
        None => bail!("RunInteractive stream closed without CommandExit event"),
    }
}

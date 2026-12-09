//! Single-iteration soak worker execution (`fork -> exec -> rollback -> PTY -> workspace -> destroy`).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    ForkSandboxRequest, ListPtySessionsRequest, PtyConfig, PtySessionState, RemoveSandboxRequest,
    RollbackSandboxRequest, RunCommandRequest, RunInteractiveRequest,
    SyncWorkspaceFromSandboxRequest, SyncWorkspaceToSandboxRequest, run_command_event,
    run_interactive_request,
};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::gates::run_command_ok;

const SOAK_STEP_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct IterationSample {
    pub fork_ms: f64,
    pub exec_ms: f64,
    pub rollback_ms: f64,
    pub vmm_rollback_us: f64,
    pub pty_attach_detach_ms: f64,
    pub workspace_sync_ms: f64,
    pub destroy_ms: f64,
    pub iteration_ms: f64,
}

pub(super) async fn run_single_soak_iteration(
    client: &mut SandboxServiceClient<Channel>,
    checkpoint_id: &str,
    worker_branch: &str,
    worker_idx: usize,
    iter_idx: usize,
    is_warmup: bool,
) -> Result<IterationSample> {
    let iter_t0 = Instant::now();
    let tag = if is_warmup { "warm" } else { "soak" };

    let t_fork = Instant::now();
    let sb = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: checkpoint_id.to_string(),
            name: format!("{tag}-w{worker_idx}-i{iter_idx}"),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .with_context(|| format!("worker {worker_idx} iter {iter_idx} fork failed"))?
        .into_inner()
        .sandbox
        .context("empty ForkSandboxResponse")?;
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1_000.0;

    let step_res = async {
        let t_exec = Instant::now();
        let exec_cmd = format!(
            "dd if=/dev/zero of=/tmp/soak-dirty.bin bs=1M count=1 2>/dev/null && \
             printf 'mutated-{worker_idx}-{iter_idx}\\n' > /workspace/baseline.txt && \
             printf 'ok\\n'"
        );
        let exec_out = run_command_ok(
            client,
            &sb.id,
            vec!["/bin/sh".into(), "-c".into(), exec_cmd],
        )
        .await
        .with_context(|| format!("worker {worker_idx} iter {iter_idx} exec failed"))?;
        if exec_out.trim() != "ok" {
            bail!("unexpected soak exec output: {exec_out:?}");
        }
        let exec_ms = t_exec.elapsed().as_secs_f64() * 1_000.0;

        let t_rb = Instant::now();
        let rb = client
            .rollback_sandbox(RollbackSandboxRequest {
                sandbox_id: sb.id.clone(),
            })
            .await
            .with_context(|| format!("worker {worker_idx} iter {iter_idx} rollback failed"))?
            .into_inner();
        let rollback_ms = t_rb.elapsed().as_secs_f64() * 1_000.0;
        let vmm_rollback_us = rb.rollback_us as f64;

        let verify_out = run_command_ok(
            client,
            &sb.id,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "test ! -e /tmp/soak-dirty.bin && cat /workspace/baseline.txt".into(),
            ],
        )
        .await
        .with_context(|| {
            format!("worker {worker_idx} iter {iter_idx} post-rollback check failed")
        })?;
        if verify_out.trim() != "c0-v1" {
            bail!(
                "worker {worker_idx} iter {iter_idx} post-rollback invariance failed: {verify_out:?}"
            );
        }

        let t_pty = Instant::now();
        run_pty_attach_detach_cycle(client, &sb.id, worker_idx, iter_idx)
            .await
            .with_context(|| format!("worker {worker_idx} iter {iter_idx} PTY cycle failed"))?;
        let pty_attach_detach_ms = t_pty.elapsed().as_secs_f64() * 1_000.0;

        let t_ws = Instant::now();
        let push_resp = client
            .sync_workspace_to_sandbox(SyncWorkspaceToSandboxRequest {
                sandbox_id: sb.id.clone(),
                branch: worker_branch.to_string(),
                guest_path: "/workspace/soak".into(),
                full_sync: false,
            })
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} sync_workspace_to_sandbox failed")
            })?
            .into_inner();
        if push_resp.written_entries == 0 && push_resp.unchanged_entries == 0 {
            bail!("workspace push reported zero entries");
        }

        let ws_cmd = format!(
            "cat /workspace/soak/app.txt >/dev/null && \
             printf 'w{worker_idx}-i{iter_idx}\\n' > /workspace/soak/iter.txt"
        );
        run_command_ok(client, &sb.id, vec!["/bin/sh".into(), "-c".into(), ws_cmd])
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} guest workspace edit failed")
            })?;

        let pull_resp = client
            .sync_workspace_from_sandbox(SyncWorkspaceFromSandboxRequest {
                sandbox_id: sb.id.clone(),
                branch: worker_branch.to_string(),
                guest_path: "/workspace/soak".into(),
                message: format!("soak w{worker_idx} i{iter_idx}"),
                author: "pumice-bench".into(),
            })
            .await
            .with_context(|| {
                format!("worker {worker_idx} iter {iter_idx} sync_workspace_from_sandbox failed")
            })?
            .into_inner();
        if pull_resp.file_count == 0 {
            bail!("workspace pull reported 0 files");
        }
        let workspace_sync_ms = t_ws.elapsed().as_secs_f64() * 1_000.0;

        Ok::<(f64, f64, f64, f64, f64), anyhow::Error>((
            exec_ms,
            rollback_ms,
            vmm_rollback_us,
            pty_attach_detach_ms,
            workspace_sync_ms,
        ))
    }
    .await;

    let t_destroy = Instant::now();
    let rm_res = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id.clone(),
            force: step_res.is_err(),
        })
        .await;
    let destroy_ms = t_destroy.elapsed().as_secs_f64() * 1_000.0;

    let (exec_ms, rollback_ms, vmm_rollback_us, pty_attach_detach_ms, workspace_sync_ms) =
        step_res?;
    rm_res.with_context(|| format!("worker {worker_idx} iter {iter_idx} destroy failed"))?;

    Ok(IterationSample {
        fork_ms,
        exec_ms,
        rollback_ms,
        vmm_rollback_us,
        pty_attach_detach_ms,
        workspace_sync_ms,
        destroy_ms,
        iteration_ms: iter_t0.elapsed().as_secs_f64() * 1_000.0,
    })
}

async fn run_pty_attach_detach_cycle(
    client: &mut SandboxServiceClient<Channel>,
    sandbox_id: &str,
    worker_idx: usize,
    iter_idx: usize,
) -> Result<()> {
    let session_id = format!("soak-w{worker_idx}-i{iter_idx}");

    let (tx1, rx1) = mpsc::channel::<RunInteractiveRequest>(16);
    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sandbox_id.to_string(),
            argv: vec!["/bin/sh".into()],
            env: HashMap::new(),
            cwd: "/".into(),
            timeout_ms: 15_000,
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                session_id: session_id.clone(),
                detach_on_disconnect: true,
                replay_bytes: 0,
            }),
        })),
    })
    .await
    .context("PTY start send failed")?;

    let mut events1 = client
        .run_interactive(ReceiverStream::new(rx1))
        .await
        .context("PTY run_interactive start failed")?
        .into_inner();

    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"export SOAK_PTY=alive42; echo BEFORE'_'DETACH\n".to_vec(),
        )),
    })
    .await
    .context("PTY stdin send failed")?;

    let mut out1 = String::new();
    let deadline1 = tokio::time::Instant::now() + SOAK_STEP_TIMEOUT;
    while !out1.contains("BEFORE_DETACH") {
        let rem = deadline1.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("timed out waiting for BEFORE_DETACH (out1={out1:?})");
        }
        let ev = tokio::time::timeout(rem, events1.next())
            .await
            .context("timed out reading PTY attach #1 stream")?
            .context("PTY attach #1 stream ended early")?
            .context("PTY attach #1 stream gRPC error")?;
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            out1.push_str(&String::from_utf8_lossy(&b));
        }
    }

    drop(events1);
    drop(tx1);

    let detach_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_detached = false;
    while tokio::time::Instant::now() < detach_deadline {
        let sessions = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sandbox_id.to_string(),
            })
            .await?
            .into_inner()
            .sessions;
        if sessions
            .iter()
            .any(|s| s.session_id == session_id && s.state == PtySessionState::Detached as i32)
        {
            saw_detached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !saw_detached {
        bail!("PTY session {session_id} did not transition to Detached");
    }

    let (tx2, rx2) = mpsc::channel::<RunInteractiveRequest>(16);
    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sandbox_id.to_string(),
            argv: Vec::new(),
            env: HashMap::new(),
            cwd: String::new(),
            timeout_ms: 15_000,
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: String::new(),
                session_id: session_id.clone(),
                detach_on_disconnect: true,
                replay_bytes: 4096,
            }),
        })),
    })
    .await
    .context("PTY reattach send failed")?;

    let mut events2 = client
        .run_interactive(ReceiverStream::new(rx2))
        .await
        .context("PTY run_interactive reattach failed")?
        .into_inner();

    let mut replayed = String::new();
    let deadline2 = tokio::time::Instant::now() + SOAK_STEP_TIMEOUT;
    while !replayed.contains("BEFORE_DETACH") {
        let rem = deadline2.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            bail!("timed out waiting for PTY scrollback replay (got={replayed:?})");
        }
        let ev = tokio::time::timeout(rem, events2.next())
            .await
            .context("timed out reading PTY replay")?
            .context("PTY reattach stream ended during replay")?
            .context("PTY reattach stream error during replay")?;
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            replayed.push_str(&String::from_utf8_lossy(&b));
        }
    }

    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"echo REATTACH_$SOAK_PTY; exit 0\n".to_vec(),
        )),
    })
    .await
    .context("PTY reattach stdin send failed")?;

    let mut out2 = String::new();
    let mut exit_code = None;
    while let Some(ev) = tokio::time::timeout(SOAK_STEP_TIMEOUT, events2.next())
        .await
        .context("timed out waiting for PTY exit")?
    {
        match ev?.event {
            Some(run_command_event::Event::Stdout(b)) => {
                out2.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                exit_code = Some(ex.exit_code);
                break;
            }
            _ => {}
        }
    }
    drop(events2);
    drop(tx2);

    if exit_code != Some(0) || !out2.contains("REATTACH_alive42") {
        bail!("PTY reattach validation failed: exit_code={exit_code:?} out2={out2:?}");
    }

    Ok(())
}

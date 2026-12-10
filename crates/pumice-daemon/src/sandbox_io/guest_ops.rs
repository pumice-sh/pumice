use std::time::Duration;

use pumice_proto::wire::{CancelReason, CopyFormat as WireCopyFormat, ExecExitStatus, ExecStart};
use tokio::sync::mpsc;
use tracing::warn;

use crate::console_client::{COPY_CHUNK_SIZE, ConsoleClient, ExecWireEvent};
use crate::sandbox_state::{SandboxError, map_console_err};

const GUEST_MOUNT_TIMEOUT: Duration = Duration::from_secs(10);
const GUEST_UMOUNT_TIMEOUT: Duration = Duration::from_secs(3);
const GUEST_CA_COPY_TIMEOUT: Duration = Duration::from_secs(15);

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

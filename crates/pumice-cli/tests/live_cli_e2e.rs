#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command as StdCommand, Stdio};
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use pumice_cli::client::connect_uds;
    use pumice_cli::commands::daemon::find_in_path;
    use pumice_daemon::config::{resolve_assets_dir, resolve_vmm_bin};
    use pumice_daemon::doctor::{check_kvm_available, verify_assets};
    use pumice_proto::v1::GetCapabilitiesRequest;
    use serde_json::{Value, json};
    use tar::{Builder, EntryType, Header};
    use tempfile::TempDir;
    use tokio::io::unix::AsyncFd;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::Command;

    fn pumice_bin() -> &'static str {
        env!("CARGO_BIN_EXE_pumice")
    }

    fn binary_supports_pumice_apis(bin: &Path) -> bool {
        let Ok(bytes) = fs::read(bin) else {
            return false;
        };
        bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
    }

    fn resolve_pumiced_bin() -> Option<PathBuf> {
        if let Ok(from_env) = std::env::var("PUMICED_BIN")
            && !from_env.is_empty()
        {
            let p = PathBuf::from(from_env);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Some(dir) = Path::new(pumice_bin()).parent() {
            let sibling = dir.join("pumiced");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
        find_in_path("pumiced")
    }

    fn resolve_vmm_bin_for_test() -> Option<PathBuf> {
        if let Ok(explicit) = std::env::var("PUMICE_VMM_BIN")
            && !explicit.trim().is_empty()
        {
            return resolve_vmm_bin(None);
        }
        if let Some(fc) = resolve_vmm_bin(None)
            && binary_supports_pumice_apis(&fc)
        {
            return Some(fc);
        }
        let sibling = Path::new(pumice_bin()).parent()?.join("pumice-vmm");
        if sibling.is_file() {
            return Some(sibling);
        }
        resolve_vmm_bin(None)
    }

    fn require_live_cli_prereqs(test_name: &str) -> Option<(PathBuf, PathBuf, PathBuf)> {
        if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
            eprintln!("skipping {test_name}: /dev/kvm unavailable ({err})");
            return None;
        }
        let assets_dir = resolve_assets_dir(None);
        if let Err(err) = verify_assets(&assets_dir) {
            eprintln!(
                "skipping {test_name}: offline assets unavailable at {} ({err})",
                assets_dir.display()
            );
            return None;
        }
        let Some(fc_bin) = resolve_vmm_bin_for_test() else {
            eprintln!("skipping {test_name}: firecracker binary unavailable");
            return None;
        };
        if !binary_supports_pumice_apis(&fc_bin) {
            eprintln!(
                "skipping {test_name}: firecracker binary {} lacks pumice APIs",
                fc_bin.display()
            );
            return None;
        }
        let Some(pumiced_bin) = resolve_pumiced_bin() else {
            eprintln!("skipping {test_name}: pumiced binary unavailable (build pumice-daemon)");
            return None;
        };
        Some((assets_dir, fc_bin, pumiced_bin))
    }

    struct LiveDaemonGuard {
        _tmp: TempDir,
        socket_path: PathBuf,
        log_path: PathBuf,
        child: Option<Child>,
    }

    impl LiveDaemonGuard {
        async fn spawn(assets_dir: &Path, fc_bin: &Path, pumiced_bin: &Path) -> Self {
            let tmp = TempDir::new().expect("create live daemon tempdir");
            let run_dir = tmp.path().join("run");
            let state_dir = tmp.path().join("state");
            fs::create_dir_all(&run_dir).unwrap();
            fs::create_dir_all(&state_dir).unwrap();

            let socket_path = run_dir.join("pumiced.sock");
            let log_path = tmp.path().join("pumiced.log");
            let log_out = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .expect("open pumiced log");
            let log_err = log_out.try_clone().expect("clone pumiced log fd");

            let mut child = StdCommand::new(pumiced_bin)
                .args([
                    "--socket",
                    socket_path.to_str().unwrap(),
                    "--assets-dir",
                    assets_dir.to_str().unwrap(),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--vmm-bin",
                    fc_bin.to_str().unwrap(),
                    "--spare-pool-size",
                    "1",
                    "--disable-prewarm",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_out))
                .stderr(Stdio::from(log_err))
                .spawn()
                .expect("spawn real pumiced");

            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().expect("poll spawned pumiced") {
                    let logs = fs::read_to_string(&log_path).unwrap_or_default();
                    panic!("pumiced exited prematurely ({status}):\n{logs}");
                }
                if let Ok(mut client) = connect_uds(&socket_path).await
                    && client
                        .get_capabilities(GetCapabilitiesRequest {})
                        .await
                        .is_ok()
                {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let logs = fs::read_to_string(&log_path).unwrap_or_default();
                    panic!("timed out waiting for pumiced socket:\n{logs}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            Self {
                _tmp: tmp,
                socket_path,
                log_path,
                child: Some(child),
            }
        }

        async fn shutdown_gracefully(&mut self) -> std::process::ExitStatus {
            let mut child = self.child.take().expect("pumiced child already waited");
            let pid = i32::try_from(child.id()).expect("pumiced pid fits i32");
            // SAFETY: `pid` is the exact `pumiced` child spawned by this guard.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().expect("poll pumiced shutdown") {
                    return status;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let logs = fs::read_to_string(&self.log_path).unwrap_or_default();
                    panic!("timed out waiting for graceful SIGTERM shutdown of pumiced:\n{logs}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }

    impl Drop for LiveDaemonGuard {
        fn drop(&mut self) {
            let Some(mut child) = self.child.take() else {
                return;
            };
            if let Ok(pid) = i32::try_from(child.id()) {
                // SAFETY: `pid` is the exact `pumiced` child spawned by this guard.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    match child.try_wait() {
                        Ok(Some(_)) => return,
                        Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                        Err(_) => break,
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    async fn run_pumice(socket: &Path, args: &[&str]) -> std::process::Output {
        Command::new(pumice_bin())
            .arg("--socket")
            .arg(socket)
            .args(args)
            .output()
            .await
            .expect("run pumice CLI")
    }

    async fn run_pumice_local(args: &[&str]) -> std::process::Output {
        Command::new(pumice_bin())
            .args(args)
            .output()
            .await
            .expect("run local pumice CLI")
    }

    fn open_host_pty(cols: u16, rows: u16) -> (AsyncFd<OwnedFd>, OwnedFd) {
        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `master_fd`, `slave_fd`, and `ws` point to valid initialized stack storage.
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws,
            )
        };
        assert_eq!(rc, 0, "openpty failed");
        // SAFETY: `openpty` returned newly opened owned file descriptors.
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        // SAFETY: `openpty` returned newly opened owned file descriptors.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: `fd` is an open file descriptor owned by this process.
            let rc_cloexec = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc_cloexec, 0);
        }
        // SAFETY: `master` is a valid open file descriptor.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        // SAFETY: `master` is a valid open file descriptor.
        let rc_nb =
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc_nb, 0);
        // SAFETY: `master` is open and configured non-blocking for `AsyncFd`.
        let async_master = unsafe { AsyncFd::register(master) }.expect("register PTY AsyncFd");
        (async_master, slave)
    }

    async fn read_pty_until(master: &AsyncFd<OwnedFd>, needle: &str, timeout: Duration) -> String {
        let mut collected = Vec::new();
        let mut buf = [0u8; 1024];
        let deadline = tokio::time::Instant::now() + timeout;
        while !String::from_utf8_lossy(&collected).contains(needle) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for {needle:?}; captured={:?}",
                String::from_utf8_lossy(&collected)
            );
            let mut guard = tokio::time::timeout(rem, master.readable())
                .await
                .expect("PTY readable timeout")
                .expect("PTY readable error");
            match guard.try_io(|inner| {
                // SAFETY: `inner` is valid and `buf` is a writable slice of `buf.len()` bytes.
                let n = unsafe {
                    libc::read(
                        inner.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(usize::try_from(n).unwrap_or(0))
                }
            }) {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => collected.extend_from_slice(&buf[..n]),
                Ok(Err(err)) if err.raw_os_error() == Some(libc::EIO) => break,
                Ok(Err(err)) => panic!("PTY master read error: {err}"),
                Err(_) => continue,
            }
        }
        String::from_utf8_lossy(&collected).into_owned()
    }

    async fn write_pty_all(master: &AsyncFd<OwnedFd>, mut payload: &[u8]) {
        while !payload.is_empty() {
            let mut guard = tokio::time::timeout(Duration::from_secs(5), master.writable())
                .await
                .expect("PTY writable timeout")
                .expect("PTY writable error");
            match guard.try_io(|inner| {
                // SAFETY: `inner` is valid and `payload` is a readable byte slice.
                let n = unsafe {
                    libc::write(
                        inner.get_ref().as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(usize::try_from(n).unwrap_or(0))
                }
            }) {
                Ok(Ok(n)) => payload = &payload[n..],
                Ok(Err(err)) => panic!("PTY master write error: {err}"),
                Err(_) => continue,
            }
        }
    }

    #[tokio::test]
    async fn live_kvm_cli_named_pty_session_run_sessions_attach_and_close() {
        let Some((assets_dir, fc_bin, pumiced_bin)) = require_live_cli_prereqs(
            "live_kvm_cli_named_pty_session_run_sessions_attach_and_close",
        ) else {
            return;
        };

        let daemon = LiveDaemonGuard::spawn(&assets_dir, &fc_bin, &pumiced_bin).await;

        let status_out = run_pumice(&daemon.socket_path, &["--json", "daemon", "status"]).await;
        assert!(
            status_out.status.success(),
            "daemon status failed: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
        assert_eq!(status_json["running"], true);
        assert_eq!(status_json["capabilities"]["kvm_available"], true);

        let create_out = run_pumice(
            &daemon.socket_path,
            &["--json", "sandbox", "create", "--name", "live-cli-pty"],
        )
        .await;
        assert!(
            create_out.status.success(),
            "sandbox create failed: {}\nlogs:\n{}",
            String::from_utf8_lossy(&create_out.stderr),
            fs::read_to_string(&daemon.log_path).unwrap_or_default()
        );
        let created: Value = serde_json::from_slice(&create_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

        let (master1, slave1) = open_host_pty(80, 24);
        let mut child_run = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .args([
                "sandbox",
                "run",
                "-it",
                "--session",
                "dev",
                "--detach-on-disconnect",
                &sb_id,
                "--",
                "/bin/sh",
            ])
            .stdin(Stdio::from(slave1.try_clone().unwrap()))
            .stdout(Stdio::from(slave1.try_clone().unwrap()))
            .stderr(Stdio::from(slave1))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice sandbox run -it --session");
        let run_pid = i32::try_from(child_run.id().expect("child_run pid")).unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        write_pty_all(
            &master1,
            b"export MY_VAR=live_e2e_ok; echo BEFORE'_'DETACH\n",
        )
        .await;
        let out1 = read_pty_until(&master1, "BEFORE_DETACH", Duration::from_secs(10)).await;
        assert!(out1.contains("BEFORE_DETACH"), "out1={out1}");

        // SAFETY: `run_pid` is the live `pumice` child spawned above.
        assert_eq!(unsafe { libc::kill(run_pid, libc::SIGINT) }, 0);
        let run_status = tokio::time::timeout(Duration::from_secs(10), child_run.wait())
            .await
            .expect("wait detached run")
            .unwrap();
        assert_eq!(run_status.code(), Some(130));
        let detach_banner = read_pty_until(
            &master1,
            "detached from PTY session 'dev'",
            Duration::from_secs(5),
        )
        .await;
        assert!(detach_banner.contains("detached from PTY session 'dev'"));
        drop(master1);

        let mut detached_ok = false;
        for _ in 0..40 {
            let sess_out = run_pumice(
                &daemon.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
            let sessions = sess_json["sessions"].as_array().unwrap();
            if sessions.len() == 1 && sessions[0]["state"] == "DETACHED" {
                assert_eq!(sessions[0]["session_id"], "dev");
                assert_eq!(sessions[0]["detach_on_disconnect"], true);
                assert!(sessions[0]["buffered_bytes"].as_u64().unwrap() > 0);
                detached_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(detached_ok, "session 'dev' never reached DETACHED state");

        let sess_human = run_pumice(&daemon.socket_path, &["sandbox", "sessions", &sb_id]).await;
        assert!(sess_human.status.success());
        let sess_human_str = String::from_utf8_lossy(&sess_human.stdout);
        assert!(sess_human_str.contains("SESSION_ID"), "{sess_human_str}");
        assert!(sess_human_str.contains("dev"), "{sess_human_str}");
        assert!(sess_human_str.contains("DETACHED"), "{sess_human_str}");

        let ready_out = run_pumice(
            &daemon.socket_path,
            &[
                "sandbox",
                "run",
                &sb_id,
                "--",
                "/bin/sh",
                "-c",
                "echo STILL_READY",
            ],
        )
        .await;
        assert!(ready_out.status.success());
        assert!(String::from_utf8_lossy(&ready_out.stdout).contains("STILL_READY"));

        let (master2, slave2) = open_host_pty(120, 40);
        let mut child_attach = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .args([
                "sandbox",
                "attach",
                &sb_id,
                "dev",
                "--replay-bytes",
                "4096",
                "--cols",
                "120",
                "--rows",
                "40",
            ])
            .stdin(Stdio::from(slave2.try_clone().unwrap()))
            .stdout(Stdio::from(slave2.try_clone().unwrap()))
            .stderr(Stdio::from(slave2))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice sandbox attach");

        let replayed = read_pty_until(&master2, "BEFORE_DETACH", Duration::from_secs(10)).await;
        assert!(replayed.contains("BEFORE_DETACH"), "replayed={replayed}");

        write_pty_all(&master2, b"stty size; echo VAR'_'$MY_VAR; exit 0\n").await;
        let out2 = read_pty_until(&master2, "VAR_live_e2e_ok", Duration::from_secs(10)).await;
        assert!(
            out2.contains("40 120"),
            "expected 40x120 resize in out2={out2}"
        );
        assert!(out2.contains("VAR_live_e2e_ok"), "out2={out2}");

        let attach_status = tokio::time::timeout(Duration::from_secs(10), child_attach.wait())
            .await
            .expect("wait exited attach")
            .unwrap();
        assert!(
            attach_status.success(),
            "attach exited with {attach_status}"
        );
        drop(master2);

        let mut exited_ok = false;
        for _ in 0..40 {
            let sess_out = run_pumice(
                &daemon.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
            let sessions = sess_json["sessions"].as_array().unwrap();
            if sessions.len() == 1 && sessions[0]["state"] == "EXITED" {
                assert_eq!(sessions[0]["exit"]["exit_code"], 0);
                exited_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(exited_ok, "session 'dev' never reached EXITED state");

        let close_out = run_pumice(
            &daemon.socket_path,
            &["--json", "sandbox", "close-session", &sb_id, "dev"],
        )
        .await;
        assert!(close_out.status.success());
        let close_json: Value = serde_json::from_slice(&close_out.stdout).unwrap();
        assert_eq!(close_json["sandbox_id"], sb_id);
        assert_eq!(close_json["session_id"], "dev");
        assert_eq!(close_json["closed"], true);

        let after_close = run_pumice(
            &daemon.socket_path,
            &["--json", "sandbox", "sessions", &sb_id],
        )
        .await;
        assert!(after_close.status.success());
        let after_json: Value = serde_json::from_slice(&after_close.stdout).unwrap();
        assert_eq!(after_json["sessions"].as_array().unwrap().len(), 0);

        let (master3, slave3) = open_host_pty(80, 24);
        let mut child_live_mcp = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .args([
                "sandbox",
                "run",
                "-it",
                "--session",
                "mcp-live",
                "--detach-on-disconnect",
                &sb_id,
                "--",
                "/bin/sh",
                "-c",
                "echo MCP'_'LIVE_READY; sleep 60",
            ])
            .stdin(Stdio::from(slave3.try_clone().unwrap()))
            .stdout(Stdio::from(slave3.try_clone().unwrap()))
            .stderr(Stdio::from(slave3))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice sandbox run -it --session mcp-live");
        let mcp_live_pid = i32::try_from(child_live_mcp.id().expect("child_live_mcp pid")).unwrap();
        let ready_out = read_pty_until(&master3, "MCP_LIVE_READY", Duration::from_secs(10)).await;
        assert!(
            ready_out.contains("MCP_LIVE_READY"),
            "ready_out={ready_out}"
        );

        // SAFETY: `mcp_live_pid` is the live `pumice` child spawned above.
        assert_eq!(unsafe { libc::kill(mcp_live_pid, libc::SIGINT) }, 0);
        let detach_status = tokio::time::timeout(Duration::from_secs(10), child_live_mcp.wait())
            .await
            .expect("wait detached mcp-live")
            .unwrap();
        assert_eq!(detach_status.code(), Some(130));
        drop(master3);

        let mut mcp_detached = false;
        for _ in 0..40 {
            let sess_out = run_pumice(
                &daemon.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
            let sessions = sess_json["sessions"].as_array().unwrap();
            if sessions.len() == 1 && sessions[0]["state"] == "DETACHED" {
                mcp_detached = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(mcp_detached, "session 'mcp-live' never reached DETACHED");

        let mut mcp_child = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice mcp against live pumiced");
        let mut mcp_in = mcp_child.stdin.take().unwrap();
        let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap()).lines();

        let mut mcp_resps = Vec::new();
        for req in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "pumice_pty_session_list", "arguments": { "sandbox_id": sb_id } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "pumice_pty_session_close",
                    "arguments": { "sandbox_id": sb_id, "session_id": "mcp-live", "signal": 15 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "pumice_pty_session_list", "arguments": { "sandbox_id": sb_id } }
            }),
        ] {
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            mcp_in.write_all(line.as_bytes()).await.unwrap();
            mcp_in.flush().await.unwrap();

            let resp_line = tokio::time::timeout(Duration::from_secs(10), mcp_out.next_line())
                .await
                .expect("mcp stdout timeout")
                .unwrap()
                .expect("unexpected EOF from pumice mcp");
            let parsed: Value = serde_json::from_str(&resp_line).unwrap_or_else(|e| {
                panic!("non-JSON stdout from live pumice mcp `{resp_line}`: {e}")
            });
            mcp_resps.push(parsed);
        }
        drop(mcp_in);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), mcp_out.next_line())
                .await
                .expect("mcp EOF timeout")
                .unwrap()
                .is_none(),
            "unexpected trailing stdout line from pumice mcp"
        );
        let mcp_status = tokio::time::timeout(Duration::from_secs(5), mcp_child.wait())
            .await
            .expect("wait pumice mcp")
            .unwrap();
        assert!(mcp_status.success(), "pumice mcp failed: {mcp_status}");
        assert_eq!(mcp_resps.len(), 4);
        assert_eq!(
            mcp_resps[1]["result"]["structuredContent"]["sessions"][0]["session_id"],
            "mcp-live"
        );
        assert_eq!(
            mcp_resps[1]["result"]["structuredContent"]["sessions"][0]["state"],
            "DETACHED"
        );
        assert_eq!(mcp_resps[2]["result"]["structuredContent"]["closed"], true);
        assert_eq!(
            mcp_resps[3]["result"]["structuredContent"]["sessions"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

        let after_mcp_run = run_pumice(
            &daemon.socket_path,
            &[
                "sandbox",
                "run",
                &sb_id,
                "--",
                "/bin/sh",
                "-c",
                "echo AFTER_MCP_CLOSE",
            ],
        )
        .await;
        assert!(after_mcp_run.status.success());
        assert!(String::from_utf8_lossy(&after_mcp_run.stdout).contains("AFTER_MCP_CLOSE"));

        let rm_out = run_pumice(&daemon.socket_path, &["sandbox", "rm", &sb_id, "--force"]).await;
        assert!(rm_out.status.success());
    }

    #[tokio::test]
    async fn live_kvm_cli_and_mcp_network_hot_reload_and_secret_rotation() {
        let Some((assets_dir, fc_bin, pumiced_bin)) =
            require_live_cli_prereqs("live_kvm_cli_and_mcp_network_hot_reload_and_secret_rotation")
        else {
            return;
        };

        let mut daemon = LiveDaemonGuard::spawn(&assets_dir, &fc_bin, &pumiced_bin).await;
        let secret_dir = TempDir::new().expect("create secret tempdir");
        let secret_path = secret_dir.path().join("api_key.secret");
        fs::write(&secret_path, "sk-live-initial-secret-001\n").unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600)).unwrap();

        let base_out = run_pumice(
            &daemon.socket_path,
            &["--json", "sandbox", "create", "--name", "hotreload-base"],
        )
        .await;
        assert!(
            base_out.status.success(),
            "base create failed: {}\nlogs:\n{}",
            String::from_utf8_lossy(&base_out.stderr),
            fs::read_to_string(&daemon.log_path).unwrap_or_default()
        );
        let base_json: Value = serde_json::from_slice(&base_out.stdout).unwrap();
        let base_id = base_json["sandbox"]["id"].as_str().unwrap().to_string();

        let ckpt_out = run_pumice(
            &daemon.socket_path,
            &[
                "--json",
                "checkpoint",
                "create",
                &base_id,
                "--name",
                "hotreload-ckpt",
            ],
        )
        .await;
        assert!(
            ckpt_out.status.success(),
            "checkpoint create failed: {}",
            String::from_utf8_lossy(&ckpt_out.stderr)
        );
        let ckpt_json: Value = serde_json::from_slice(&ckpt_out.stdout).unwrap();
        let ckpt_id = ckpt_json["checkpoint"]["id"].as_str().unwrap().to_string();

        let rm_base =
            run_pumice(&daemon.socket_path, &["sandbox", "rm", &base_id, "--force"]).await;
        assert!(rm_base.status.success());

        let initial_secret_spec = format!("API_KEY=file:{}@api.openai.com", secret_path.display());
        let fork_out = run_pumice(
            &daemon.socket_path,
            &[
                "--json",
                "sandbox",
                "fork",
                &ckpt_id,
                "--name",
                "hotreload-sb",
                "--allow-host",
                "api.openai.com:443",
                "--secret",
                &initial_secret_spec,
            ],
        )
        .await;
        assert!(
            fork_out.status.success(),
            "sandbox fork failed: {}\nlogs:\n{}",
            String::from_utf8_lossy(&fork_out.stderr),
            fs::read_to_string(&daemon.log_path).unwrap_or_default()
        );
        let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
        let sb_id = forked["sandbox"]["id"].as_str().unwrap().to_string();
        assert_eq!(forked["sandbox"]["network"]["enabled"], true);
        assert_eq!(
            forked["sandbox"]["network"]["allowed_hosts"],
            json!(["api.openai.com:443"])
        );
        assert_eq!(
            forked["sandbox"]["network"]["secret_names"],
            json!(["API_KEY"])
        );
        let placeholder = forked["sandbox"]["network"]["secret_placeholders"]["API_KEY"]
            .as_str()
            .expect("API_KEY placeholder missing")
            .to_string();
        assert!(
            placeholder.starts_with("pumice_secret_"),
            "unexpected placeholder format: {placeholder}"
        );
        assert_ne!(placeholder, "sk-live-initial-secret-001");

        let (master1, slave1) = open_host_pty(80, 24);
        let mut child_run = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .args([
                "sandbox",
                "run",
                "-it",
                "--session",
                "hotreload",
                "--detach-on-disconnect",
                &sb_id,
                "--",
                "/bin/sh",
            ])
            .stdin(Stdio::from(slave1.try_clone().unwrap()))
            .stdout(Stdio::from(slave1.try_clone().unwrap()))
            .stderr(Stdio::from(slave1))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice sandbox run -it --session hotreload");
        let run_pid = i32::try_from(child_run.id().expect("child_run pid")).unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        write_pty_all(
            &master1,
            b"export HOTRELOAD_STATE=alive_across_reloads; echo KEY=$API_KEY; echo LIVE'_'PTY_READY\n",
        )
        .await;
        let out1 = read_pty_until(&master1, "LIVE_PTY_READY", Duration::from_secs(10)).await;
        assert!(out1.contains("LIVE_PTY_READY"), "out1={out1}");
        assert!(
            out1.contains(&placeholder),
            "guest PTY must receive placeholder token; out1={out1}"
        );
        assert!(
            !out1.contains("sk-live-initial-secret-001"),
            "real secret leaked into guest PTY; out1={out1}"
        );

        // SAFETY: `run_pid` is the exact `pumice` child spawned above.
        assert_eq!(unsafe { libc::kill(run_pid, libc::SIGINT) }, 0);
        let run_status = tokio::time::timeout(Duration::from_secs(10), child_run.wait())
            .await
            .expect("wait detached run")
            .unwrap();
        assert_eq!(run_status.code(), Some(130));
        let detach_banner = read_pty_until(
            &master1,
            "detached from PTY session 'hotreload'",
            Duration::from_secs(5),
        )
        .await;
        assert!(detach_banner.contains("detached from PTY session 'hotreload'"));
        drop(master1);

        let mut detached_ok = false;
        for _ in 0..40 {
            let sess_out = run_pumice(
                &daemon.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
            let sessions = sess_json["sessions"].as_array().unwrap();
            if sessions.len() == 1 && sessions[0]["state"] == "DETACHED" {
                assert_eq!(sessions[0]["session_id"], "hotreload");
                detached_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            detached_ok,
            "session 'hotreload' never reached DETACHED state"
        );

        let two_host_secret_spec = format!(
            "API_KEY=file:{}@api.openai.com,api.anthropic.com",
            secret_path.display()
        );
        let upd_cli_out = run_pumice(
            &daemon.socket_path,
            &[
                "--json",
                "sandbox",
                "update-network",
                &sb_id,
                "--allow-host",
                "api.openai.com:443",
                "--allow-host",
                "api.anthropic.com:443",
                "--secret",
                &two_host_secret_spec,
            ],
        )
        .await;
        assert!(
            upd_cli_out.status.success(),
            "update-network failed: {}",
            String::from_utf8_lossy(&upd_cli_out.stderr)
        );
        let upd_cli: Value = serde_json::from_slice(&upd_cli_out.stdout).unwrap();
        assert_eq!(upd_cli["network"]["enabled"], true);
        assert_eq!(
            upd_cli["network"]["allowed_hosts"],
            json!(["api.openai.com:443", "api.anthropic.com:443"])
        );
        assert_eq!(upd_cli["network"]["secret_names"], json!(["API_KEY"]));
        assert_eq!(
            upd_cli["network"]["secret_placeholders"]["API_KEY"],
            placeholder
        );
        assert_eq!(
            upd_cli["sandbox"]["network"]["allowed_hosts"],
            json!(["api.openai.com:443", "api.anthropic.com:443"])
        );

        fs::write(&secret_path, "sk-live-rotated-cli-002\n").unwrap();
        let reload_cli_out = run_pumice(
            &daemon.socket_path,
            &["--json", "sandbox", "reload-secrets", &sb_id],
        )
        .await;
        assert!(
            reload_cli_out.status.success(),
            "reload-secrets failed: {}",
            String::from_utf8_lossy(&reload_cli_out.stderr)
        );
        let reload_cli: Value = serde_json::from_slice(&reload_cli_out.stdout).unwrap();
        assert_eq!(reload_cli["reloaded_secret_names"], json!(["API_KEY"]));
        assert_eq!(reload_cli["network"]["secret_names"], json!(["API_KEY"]));
        assert_eq!(
            reload_cli["network"]["secret_placeholders"]["API_KEY"],
            placeholder
        );
        assert_eq!(
            reload_cli["network"]["allowed_hosts"],
            json!(["api.openai.com:443", "api.anthropic.com:443"])
        );

        fs::write(&secret_path, "sk-live-rotated-mcp-003\n").unwrap();
        let mut mcp_child = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice mcp against live pumiced");
        let mut mcp_in = mcp_child.stdin.take().unwrap();
        let mut mcp_out = BufReader::new(mcp_child.stdout.take().unwrap()).lines();

        let mut mcp_resps = Vec::new();
        for req in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "sandbox_update_network",
                    "arguments": {
                        "sandbox_id": sb_id,
                        "network": {
                            "enabled": true,
                            "allowed_hosts": [
                                "api.openai.com:443",
                                "api.anthropic.com:443",
                                "generativelanguage.googleapis.com:443"
                            ],
                            "deny_connect": true,
                            "secrets": [{
                                "name": "API_KEY",
                                "allowed_hosts": [
                                    "api.openai.com",
                                    "api.anthropic.com",
                                    "generativelanguage.googleapis.com"
                                ],
                                "host_file_path": secret_path.to_string_lossy()
                            }]
                        }
                    }
                }
            }),
        ] {
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            mcp_in.write_all(line.as_bytes()).await.unwrap();
            mcp_in.flush().await.unwrap();

            let resp_line = tokio::time::timeout(Duration::from_secs(10), mcp_out.next_line())
                .await
                .expect("mcp stdout timeout")
                .unwrap()
                .expect("unexpected EOF from pumice mcp");
            let parsed: Value = serde_json::from_str(&resp_line).unwrap_or_else(|e| {
                panic!("non-JSON stdout from live pumice mcp `{resp_line}`: {e}")
            });
            assert_eq!(parsed["jsonrpc"], "2.0");
            mcp_resps.push(parsed);
        }

        fs::write(&secret_path, "sk-live-rotated-mcp-004\n").unwrap();

        for req in [
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "sandbox_reload_secrets",
                    "arguments": {
                        "sandbox_id": sb_id
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "pumice_pty_session_list",
                    "arguments": { "sandbox_id": sb_id }
                }
            }),
        ] {
            let mut line = serde_json::to_string(&req).unwrap();
            line.push('\n');
            mcp_in.write_all(line.as_bytes()).await.unwrap();
            mcp_in.flush().await.unwrap();

            let resp_line = tokio::time::timeout(Duration::from_secs(10), mcp_out.next_line())
                .await
                .expect("mcp stdout timeout")
                .unwrap()
                .expect("unexpected EOF from pumice mcp");
            let parsed: Value = serde_json::from_str(&resp_line).unwrap_or_else(|e| {
                panic!("non-JSON stdout from live pumice mcp `{resp_line}`: {e}")
            });
            assert_eq!(parsed["jsonrpc"], "2.0");
            mcp_resps.push(parsed);
        }
        drop(mcp_in);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), mcp_out.next_line())
                .await
                .expect("mcp EOF timeout")
                .unwrap()
                .is_none(),
            "unexpected trailing stdout line from pumice mcp"
        );
        let mcp_status = tokio::time::timeout(Duration::from_secs(5), mcp_child.wait())
            .await
            .expect("wait pumice mcp")
            .unwrap();
        assert!(mcp_status.success(), "pumice mcp failed: {mcp_status}");

        assert_eq!(mcp_resps.len(), 4);
        assert_eq!(mcp_resps[1]["result"]["isError"], false);
        assert_eq!(
            mcp_resps[1]["result"]["structuredContent"]["network"]["allowed_hosts"],
            json!([
                "api.openai.com:443",
                "api.anthropic.com:443",
                "generativelanguage.googleapis.com:443"
            ])
        );
        assert_eq!(
            mcp_resps[1]["result"]["structuredContent"]["network"]["deny_connect"],
            true
        );
        assert_eq!(
            mcp_resps[1]["result"]["structuredContent"]["network"]["secret_placeholders"]["API_KEY"],
            placeholder
        );

        assert_eq!(mcp_resps[2]["result"]["isError"], false);
        assert_eq!(
            mcp_resps[2]["result"]["structuredContent"]["reloaded_secret_names"],
            json!(["API_KEY"])
        );
        assert_eq!(
            mcp_resps[2]["result"]["structuredContent"]["network"]["secret_placeholders"]["API_KEY"],
            placeholder
        );
        assert_eq!(
            mcp_resps[2]["result"]["structuredContent"]["network"]["deny_connect"],
            true
        );

        assert_eq!(mcp_resps[3]["result"]["isError"], false);
        assert_eq!(
            mcp_resps[3]["result"]["structuredContent"]["sessions"][0]["session_id"],
            "hotreload"
        );
        assert_eq!(
            mcp_resps[3]["result"]["structuredContent"]["sessions"][0]["state"],
            "DETACHED"
        );

        let get_human = run_pumice(&daemon.socket_path, &["sandbox", "get", &sb_id]).await;
        assert!(get_human.status.success());
        let get_human_str = String::from_utf8_lossy(&get_human.stdout);
        assert!(
            get_human_str.contains("Deny CONNECT:  enabled"),
            "get_human_str={get_human_str}"
        );
        assert!(
            get_human_str.contains("generativelanguage.googleapis.com:443"),
            "get_human_str={get_human_str}"
        );

        let (master2, slave2) = open_host_pty(110, 32);
        let mut child_attach = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&daemon.socket_path)
            .args([
                "sandbox",
                "attach",
                &sb_id,
                "hotreload",
                "--replay-bytes",
                "4096",
                "--cols",
                "110",
                "--rows",
                "32",
            ])
            .stdin(Stdio::from(slave2.try_clone().unwrap()))
            .stdout(Stdio::from(slave2.try_clone().unwrap()))
            .stderr(Stdio::from(slave2))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn pumice sandbox attach");

        let replayed = read_pty_until(&master2, "LIVE_PTY_READY", Duration::from_secs(10)).await;
        assert!(replayed.contains("LIVE_PTY_READY"), "replayed={replayed}");

        write_pty_all(
            &master2,
            b"echo PROXY=$HTTP_PROXY; printf 'CONNECT api.openai.com:443 HTTP/1.1\\r\\nHost: api.openai.com:443\\r\\nConnection: close\\r\\n\\r\\n' | nc 127.0.0.1 3128; echo ''; stty size; echo STATE'_'$HOTRELOAD_STATE; exit 0\n",
        )
        .await;
        let out2 = read_pty_until(
            &master2,
            "STATE_alive_across_reloads",
            Duration::from_secs(10),
        )
        .await;
        assert!(
            out2.contains("PROXY=http://127.0.0.1:3128"),
            "expected guest proxy URL in out2={out2}"
        );
        assert!(
            out2.contains("403 Forbidden") && out2.contains("CONNECT tunneling denied by policy"),
            "expected live proxy to enforce hot-reloaded deny_connect=true in out2={out2}"
        );
        assert!(
            out2.contains("32 110"),
            "expected 32x110 resize in out2={out2}"
        );
        assert!(out2.contains("STATE_alive_across_reloads"), "out2={out2}");

        let attach_status = tokio::time::timeout(Duration::from_secs(10), child_attach.wait())
            .await
            .expect("wait exited attach")
            .unwrap();
        assert!(
            attach_status.success(),
            "attach exited with {attach_status}"
        );
        drop(master2);

        let mut exited_ok = false;
        for _ in 0..40 {
            let sess_out = run_pumice(
                &daemon.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_out.stdout).unwrap();
            let sessions = sess_json["sessions"].as_array().unwrap();
            if sessions.len() == 1 && sessions[0]["state"] == "EXITED" {
                assert_eq!(sessions[0]["exit"]["exit_code"], 0);
                exited_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(exited_ok, "session 'hotreload' never reached EXITED state");

        let rm_sb = run_pumice(&daemon.socket_path, &["sandbox", "rm", &sb_id, "--force"]).await;
        assert!(rm_sb.status.success());
        let rm_cp = run_pumice(
            &daemon.socket_path,
            &["checkpoint", "rm", &ckpt_id, "--force"],
        )
        .await;
        assert!(rm_cp.status.success());

        let term_status = daemon.shutdown_gracefully().await;
        assert!(
            term_status.success(),
            "pumiced did not exit cleanly on SIGTERM: {term_status}\nlogs:\n{}",
            fs::read_to_string(&daemon.log_path).unwrap_or_default()
        );
    }

    fn make_tar(entries: &[(&str, EntryType, &[u8], Option<&str>)], gzip: bool) -> Vec<u8> {
        let mut raw = Vec::new();
        {
            let mut builder = Builder::new(&mut raw);
            for (path, kind, body, link) in entries {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(*kind);
                hdr.set_size(if matches!(kind, EntryType::Regular) {
                    body.len() as u64
                } else {
                    0
                });
                hdr.set_mode(0o755);
                hdr.set_cksum();
                if let Some(target) = link {
                    builder.append_link(&mut hdr, path, target).unwrap();
                } else {
                    builder.append_data(&mut hdr, path, *body).unwrap();
                }
            }
            builder.finish().unwrap();
        }
        if gzip {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            gz.write_all(&raw).unwrap();
            gz.finish().unwrap()
        } else {
            raw
        }
    }

    fn extract_ext4_file(ext4_img: &Path, guest_path: &str, host_dest: &Path) -> bool {
        let cmd = format!("dump {guest_path} {}", host_dest.display());
        let Ok(out) = StdCommand::new("debugfs")
            .arg("-R")
            .arg(&cmd)
            .arg(ext4_img)
            .output()
        else {
            return false;
        };
        if out.status.success() && host_dest.is_file() && fs::metadata(host_dest).unwrap().len() > 0
        {
            let _ = fs::set_permissions(host_dest, fs::Permissions::from_mode(0o755));
            true
        } else {
            false
        }
    }

    fn build_bootable_docker_tar(
        dest: &Path,
        busybox_bytes: &[u8],
        ld_musl_name: &str,
        ld_musl_bytes: &[u8],
        shared_payload: &[u8],
        unique_payload: &[u8],
        tag: &str,
    ) {
        let ld_path = format!("lib/{ld_musl_name}");
        let raw_layer = make_tar(
            &[
                ("bin", EntryType::Directory, b"", None),
                ("bin/busybox", EntryType::Regular, busybox_bytes, None),
                ("bin/sh", EntryType::Symlink, b"", Some("/bin/busybox")),
                ("bin/pwd", EntryType::Symlink, b"", Some("/bin/busybox")),
                ("bin/cat", EntryType::Symlink, b"", Some("/bin/busybox")),
                ("lib", EntryType::Directory, b"", None),
                (&ld_path, EntryType::Regular, ld_musl_bytes, None),
                ("opt", EntryType::Directory, b"", None),
                ("opt/shared.bin", EntryType::Regular, shared_payload, None),
                ("opt/unique.bin", EntryType::Regular, unique_payload, None),
            ],
            false,
        );
        let config_json = json!({
            "architecture": pumice_cli::oci::host_oci_arch(),
            "os": "linux",
            "config": {
                "WorkingDir": "/opt",
                "Env": [
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "APP_ENV=live-e2e"
                ]
            }
        })
        .to_string()
        .into_bytes();
        let manifest_json = json!([{
            "Config": "config.json",
            "RepoTags": [tag],
            "Layers": ["layer.tar"]
        }])
        .to_string()
        .into_bytes();
        let outer = make_tar(
            &[
                ("config.json", EntryType::Regular, &config_json, None),
                ("manifest.json", EntryType::Regular, &manifest_json, None),
                ("layer.tar", EntryType::Regular, &raw_layer, None),
            ],
            true,
        );
        fs::write(dest, outer).unwrap();
    }

    #[tokio::test]
    async fn live_kvm_cli_image_import_warm_ls_inspect_rm_and_gc() {
        let Some((assets_dir, fc_bin, pumiced_bin)) =
            require_live_cli_prereqs("live_kvm_cli_image_import_warm_ls_inspect_rm_and_gc")
        else {
            return;
        };
        let ext4_img = assets_dir.join("rootfs.ext4");
        let vmlinux = assets_dir.join("vmlinux");
        if !ext4_img.is_file() || !vmlinux.is_file() {
            eprintln!(
                "skipping live_kvm_cli_image_import_warm_ls_inspect_rm_and_gc: {} lacks rootfs.ext4 or vmlinux",
                assets_dir.display()
            );
            return;
        }
        if find_in_path("mkfs.ext4").is_none() || find_in_path("debugfs").is_none() {
            eprintln!(
                "skipping live_kvm_cli_image_import_warm_ls_inspect_rm_and_gc: mkfs.ext4/debugfs unavailable"
            );
            return;
        }

        let work = TempDir::new().unwrap();
        let agent_bin = work.path().join("pumice-agent");
        let busybox_bin = work.path().join("busybox");
        let ld_musl_name = format!("ld-musl-{}.so.1", std::env::consts::ARCH);
        let ld_musl_bin = work.path().join(&ld_musl_name);
        if !extract_ext4_file(&ext4_img, "/sbin/pumice-agent", &agent_bin)
            || !extract_ext4_file(&ext4_img, "/bin/busybox", &busybox_bin)
            || !extract_ext4_file(&ext4_img, &format!("/lib/{ld_musl_name}"), &ld_musl_bin)
        {
            eprintln!(
                "skipping live_kvm_cli_image_import_warm_ls_inspect_rm_and_gc: failed to extract guest runtime binaries from {}",
                ext4_img.display()
            );
            return;
        }

        let busybox_bytes = fs::read(&busybox_bin).unwrap();
        let ld_musl_bytes = fs::read(&ld_musl_bin).unwrap();
        let shared_payload = vec![0x5Au8; 256 * 1024];
        let unique_v1 = vec![0xA1u8; 64 * 1024];
        let unique_v2 = vec![0xB2u8; 64 * 1024];

        let tar_v1 = work.path().join("app-v1.tar.gz");
        let tar_v2 = work.path().join("app-v2.tar.gz");
        build_bootable_docker_tar(
            &tar_v1,
            &busybox_bytes,
            &ld_musl_name,
            &ld_musl_bytes,
            &shared_payload,
            &unique_v1,
            "demo/app:v1",
        );
        build_bootable_docker_tar(
            &tar_v2,
            &busybox_bytes,
            &ld_musl_name,
            &ld_musl_bytes,
            &shared_payload,
            &unique_v2,
            "demo/app:v2",
        );

        let daemon = LiveDaemonGuard::spawn(&assets_dir, &fc_bin, &pumiced_bin).await;
        let images_dir = work.path().join("images");

        let imp1 = run_pumice(
            &daemon.socket_path,
            &[
                "--json",
                "image",
                "import",
                tar_v1.to_str().unwrap(),
                "--name",
                "app-v1",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                agent_bin.to_str().unwrap(),
                "--kernel",
                vmlinux.to_str().unwrap(),
                "--warm",
                "--checkpoint-name",
                "app-v1-c0",
            ],
        )
        .await;
        assert!(
            imp1.status.success(),
            "image import --warm failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&imp1.stdout),
            String::from_utf8_lossy(&imp1.stderr)
        );
        let imp1_json: Value = serde_json::from_slice(&imp1.stdout).unwrap();
        assert_eq!(imp1_json["name"], "app-v1");
        assert_eq!(imp1_json["working_dir"], "/opt");
        let warm_cp_id = imp1_json["warm_checkpoint_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(warm_cp_id.starts_with("cp-"), "warm_cp_id={warm_cp_id}");

        let fork_out = run_pumice(
            &daemon.socket_path,
            &[
                "--json",
                "sandbox",
                "fork",
                &warm_cp_id,
                "--name",
                "from-imported",
            ],
        )
        .await;
        assert!(
            fork_out.status.success(),
            "sandbox fork from warm imported image failed: {}",
            String::from_utf8_lossy(&fork_out.stderr)
        );
        let forked: Value = serde_json::from_slice(&fork_out.stdout).unwrap();
        let sb_id = forked["sandbox"]["id"].as_str().unwrap().to_string();

        let run_out = run_pumice(
            &daemon.socket_path,
            &[
                "sandbox",
                "run",
                &sb_id,
                "--",
                "/bin/sh",
                "-c",
                "pwd && printf '%s' \"$APP_ENV\"",
            ],
        )
        .await;
        assert!(run_out.status.success());
        let run_stdout = String::from_utf8_lossy(&run_out.stdout);
        assert!(run_stdout.contains("/opt"), "run_stdout={run_stdout}");
        assert!(run_stdout.contains("live-e2e"), "run_stdout={run_stdout}");

        let rm_sb = run_pumice(&daemon.socket_path, &["sandbox", "rm", &sb_id, "--force"]).await;
        assert!(rm_sb.status.success());
        let rm_cp = run_pumice(
            &daemon.socket_path,
            &["checkpoint", "rm", &warm_cp_id, "--force"],
        )
        .await;
        assert!(rm_cp.status.success());

        let imp2 = run_pumice_local(&[
            "--json",
            "image",
            "import",
            tar_v2.to_str().unwrap(),
            "--name",
            "app-v2",
            "--images-dir",
            images_dir.to_str().unwrap(),
            "--agent-bin",
            agent_bin.to_str().unwrap(),
            "--kernel",
            vmlinux.to_str().unwrap(),
        ])
        .await;
        assert!(
            imp2.status.success(),
            "image import app-v2 failed: {}",
            String::from_utf8_lossy(&imp2.stderr)
        );
        let imp2_json: Value = serde_json::from_slice(&imp2.stdout).unwrap();
        assert!(
            imp2_json["cas"]["dedup_bytes_saved"].as_u64().unwrap() > 0,
            "expected CAS dedup savings: {imp2_json}"
        );

        let ls_json_out = run_pumice_local(&[
            "--json",
            "image",
            "ls",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(ls_json_out.status.success());
        let listed: Value = serde_json::from_slice(&ls_json_out.stdout).unwrap();
        let arr = listed.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["name"], "app-v1");
        assert_eq!(arr[1]["name"], "app-v2");
        assert!(arr[1]["cas"]["dedup_bytes_saved"].as_u64().unwrap() > 0);

        let ls_human =
            run_pumice_local(&["image", "ls", "--images-dir", images_dir.to_str().unwrap()]).await;
        assert!(ls_human.status.success());
        let ls_human_str = String::from_utf8_lossy(&ls_human.stdout);
        assert!(ls_human_str.contains("app-v1"), "{ls_human_str}");
        assert!(ls_human_str.contains("app-v2"), "{ls_human_str}");

        let insp_json_out = run_pumice_local(&[
            "--json",
            "image",
            "inspect",
            "app-v2",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(insp_json_out.status.success());
        let inspected: Value = serde_json::from_slice(&insp_json_out.stdout).unwrap();
        assert_eq!(inspected["name"], "app-v2");
        assert_eq!(inspected["rootfs_fs"], "ext4");
        assert_eq!(inspected["image_config"]["working_dir"], "/opt");
        assert_eq!(inspected["image_config"]["env"]["APP_ENV"], "live-e2e");
        assert!(inspected["cas"]["shared_blob_count"].as_u64().unwrap() > 0);

        let insp_human = run_pumice_local(&[
            "image",
            "inspect",
            "app-v2",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(insp_human.status.success());
        let insp_human_str = String::from_utf8_lossy(&insp_human.stdout);
        assert!(insp_human_str.contains("CAS Shared:"), "{insp_human_str}");

        let rm_img = run_pumice_local(&[
            "--json",
            "image",
            "rm",
            "app-v1",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(rm_img.status.success());

        let gc_out = run_pumice_local(&[
            "--json",
            "image",
            "gc",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(gc_out.status.success());
        let gc_json: Value = serde_json::from_slice(&gc_out.stdout).unwrap();
        assert!(
            gc_json["removed_blobs"].as_u64().unwrap() > 0,
            "gc_json={gc_json}"
        );
        assert!(
            gc_json["reclaimed_bytes"].as_u64().unwrap() > 0,
            "gc_json={gc_json}"
        );
        assert_eq!(gc_json["remaining_images"], 1);
        assert!(gc_json["remaining_blobs"].as_u64().unwrap() > 0);

        let gc_human =
            run_pumice_local(&["image", "gc", "--images-dir", images_dir.to_str().unwrap()]).await;
        assert!(gc_human.status.success());
        assert!(
            String::from_utf8_lossy(&gc_human.stdout).contains("removed 0 blob(s)"),
            "{}",
            String::from_utf8_lossy(&gc_human.stdout)
        );

        let insp_after = run_pumice_local(&[
            "--json",
            "image",
            "inspect",
            "app-v2",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .await;
        assert!(insp_after.status.success());
    }
}

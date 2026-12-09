mod common;

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::process::Stdio;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use serde_json::Value;
    use tokio::io::AsyncWriteExt;
    use tokio::io::unix::AsyncFd;
    use tokio::process::Command;

    use crate::common::MockServer;

    fn pumice_bin() -> &'static str {
        env!("CARGO_BIN_EXE_pumice")
    }

    async fn run_pumice(socket: &Path, args: &[&str]) -> std::process::Output {
        Command::new(pumice_bin())
            .arg("--socket")
            .arg(socket)
            .args(args)
            .output()
            .await
            .expect("spawn pumice binary")
    }

    #[tokio::test]
    async fn cli_tls_mitm_and_disk_attachment_create_fork_get_ls() {
        let server = MockServer::start().await;

        let bad_tls_host = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--network",
                "--upstream-tls-host",
                "api.openai.com",
            ],
        )
        .await;
        assert!(!bad_tls_host.status.success());
        assert!(
            String::from_utf8_lossy(&bad_tls_host.stderr)
                .contains("--upstream-tls-host requires --upstream-tls-mode matched")
        );

        let bad_mitm_host = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--network",
                "--mitm-host",
                "api.openai.com:443",
            ],
        )
        .await;
        assert!(!bad_mitm_host.status.success());
        assert!(
            String::from_utf8_lossy(&bad_mitm_host.stderr)
                .contains("--mitm-host requires --enable-mitm")
        );

        let bad_mitm_ca = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--network",
                "--mitm-ca-guest-path",
                "/etc/ssl/mitm.pem",
            ],
        )
        .await;
        assert!(!bad_mitm_ca.status.success());
        assert!(
            String::from_utf8_lossy(&bad_mitm_ca.stderr)
                .contains("--mitm-ca-guest-path requires --enable-mitm")
        );

        let bad_tls_host_none = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--upstream-tls-mode",
                "none",
                "--upstream-tls-host",
                "api.openai.com",
            ],
        )
        .await;
        assert!(!bad_tls_host_none.status.success());

        let bad_tls_host_all = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--upstream-tls-mode",
                "all",
                "--upstream-tls-host",
                "api.openai.com",
            ],
        )
        .await;
        assert!(!bad_tls_host_all.status.success());

        let empty_mitm_host = run_pumice(
            &server.socket_path,
            &["sandbox", "create", "--enable-mitm", "--mitm-host", "   "],
        )
        .await;
        assert!(!empty_mitm_host.status.success());

        let empty_mitm_ca = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--enable-mitm",
                "--mitm-ca-guest-path",
                "   ",
            ],
        )
        .await;
        assert!(!empty_mitm_ca.status.success());

        let bad_disk = run_pumice(
            &server.socket_path,
            &["sandbox", "create", "--disk", "work-disk:relative/path"],
        )
        .await;
        assert!(!bad_disk.status.success());

        let mk_disk = run_pumice(
            &server.socket_path,
            &[
                "disk",
                "create",
                "work-disk",
                "--size",
                "512M",
                "--label",
                "agent-data",
                "--json",
            ],
        )
        .await;
        assert!(
            mk_disk.status.success(),
            "disk create failed: {}",
            String::from_utf8_lossy(&mk_disk.stderr)
        );

        let created_out = run_pumice(
            &server.socket_path,
            &[
                "--json",
                "sandbox",
                "create",
                "--name",
                "tls-mitm-sb",
                "--allow-host",
                "api.openai.com:443",
                "--upstream-tls-mode",
                "matched",
                "--upstream-tls-host",
                "api.openai.com",
                "--enable-mitm",
                "--mitm-host",
                "api.openai.com:443",
                "--mitm-ca-guest-path",
                "/etc/ssl/pumice-mitm.crt",
                "--disk",
                "work-disk:/mnt/work:ro",
            ],
        )
        .await;
        assert!(
            created_out.status.success(),
            "create failed: {}",
            String::from_utf8_lossy(&created_out.stderr)
        );
        let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();
        assert_eq!(
            created["sandbox"]["network"]["upstream_tls_mode"],
            "MATCHED_HOSTS"
        );
        assert_eq!(created["sandbox"]["network"]["mitm_enabled"], true);
        assert_eq!(
            created["sandbox"]["network"]["mitm_hosts"],
            serde_json::json!(["api.openai.com:443"])
        );
        assert_eq!(
            created["sandbox"]["network"]["mitm_ca_guest_path"],
            "/etc/ssl/pumice-mitm.crt"
        );
        assert_eq!(created["sandbox"]["disk"]["disk_id"], "work-disk");
        assert_eq!(created["sandbox"]["disk"]["mount_path"], "/mnt/work");
        assert_eq!(created["sandbox"]["disk"]["read_only"], true);

        let get_human = run_pumice(&server.socket_path, &["sandbox", "get", &sb_id]).await;
        assert!(get_human.status.success());
        let get_text = String::from_utf8_lossy(&get_human.stdout);
        assert!(
            get_text.contains("Upstream TLS:") && get_text.contains("MATCHED_HOSTS"),
            "get_text={get_text}"
        );
        assert!(
            get_text.contains("MITM:") && get_text.contains("MITM Hosts:"),
            "get_text={get_text}"
        );
        assert!(
            get_text.contains("/etc/ssl/pumice-mitm.crt"),
            "get_text={get_text}"
        );
        assert!(
            get_text.contains("Disk:") && get_text.contains("work-disk -> /mnt/work (ro"),
            "get_text={get_text}"
        );

        let ls_human = run_pumice(&server.socket_path, &["sandbox", "ls"]).await;
        assert!(ls_human.status.success());
        let ls_text = String::from_utf8_lossy(&ls_human.stdout);
        assert!(
            ls_text.contains("DISK")
                && ls_text.contains("work-disk:/mnt/work:ro")
                && ls_text.contains("tls=matched,mitm"),
            "ls_text={ls_text}"
        );

        let ckpt_out = run_pumice(
            &server.socket_path,
            &["checkpoint", "create", &sb_id, "--name", "c0", "--json"],
        )
        .await;
        assert!(ckpt_out.status.success());
        let ckpt: Value = serde_json::from_slice(&ckpt_out.stdout).unwrap();
        let ckpt_id = ckpt["checkpoint"]["id"].as_str().unwrap().to_string();

        let fork_human = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "fork",
                &ckpt_id,
                "--upstream-tls-mode",
                "all",
                "--disk",
                "fork-disk:/data",
            ],
        )
        .await;
        assert!(
            fork_human.status.success(),
            "fork failed: {}",
            String::from_utf8_lossy(&fork_human.stderr)
        );
        let fork_text = String::from_utf8_lossy(&fork_human.stdout);
        assert!(
            fork_text.contains("ALL_ALLOWLISTED") && fork_text.contains("fork-disk -> /data (rw)"),
            "fork_text={fork_text}"
        );
    }

    #[tokio::test]
    async fn cli_disk_subcommands_end_to_end_json_and_human() {
        let server = MockServer::start().await;

        let c1 = run_pumice(
            &server.socket_path,
            &[
                "disk", "create", "disk-a", "--size", "512M", "--label", "weights", "--json",
            ],
        )
        .await;
        assert!(
            c1.status.success(),
            "{}",
            String::from_utf8_lossy(&c1.stderr)
        );
        let c1_json: Value = serde_json::from_slice(&c1.stdout).unwrap();
        assert_eq!(c1_json["disk"]["id"], "disk-a");
        assert_eq!(c1_json["disk"]["logical_bytes"], 512 * 1024 * 1024);
        assert_eq!(c1_json["disk"]["label"], "weights");

        let c2 = run_pumice(
            &server.socket_path,
            &["disk", "create", "disk-b", "--size", "2G"],
        )
        .await;
        assert!(c2.status.success());
        assert!(String::from_utf8_lossy(&c2.stdout).contains("2 GiB"));

        let snap = run_pumice(
            &server.socket_path,
            &["disk", "snapshot", "disk-a", "snap-1", "--json"],
        )
        .await;
        assert!(snap.status.success());
        let snap_json: Value = serde_json::from_slice(&snap.stdout).unwrap();
        assert_eq!(snap_json["disk_id"], "disk-a");
        assert_eq!(snap_json["snapshot_id"], "snap-1");
        assert_eq!(snap_json["clone_method"], "REFLINK");

        let get_json_out =
            run_pumice(&server.socket_path, &["disk", "get", "disk-a", "--json"]).await;
        assert!(get_json_out.status.success());
        let get_json: Value = serde_json::from_slice(&get_json_out.stdout).unwrap();
        assert_eq!(get_json["snapshots"], serde_json::json!(["snap-1"]));

        let get_human = run_pumice(&server.socket_path, &["disk", "get", "disk-a"]).await;
        assert!(get_human.status.success());
        let get_human_str = String::from_utf8_lossy(&get_human.stdout);
        assert!(get_human_str.contains("512 MiB") && get_human_str.contains("snap-1"));

        let clone_out = run_pumice(
            &server.socket_path,
            &[
                "disk",
                "clone",
                "disk-a",
                "disk-a-clone",
                "--snapshot",
                "snap-1",
                "--json",
            ],
        )
        .await;
        assert!(clone_out.status.success());
        let clone_json: Value = serde_json::from_slice(&clone_out.stdout).unwrap();
        assert_eq!(clone_json["disk"]["id"], "disk-a-clone");
        assert_eq!(clone_json["clone_method"], "REFLINK");

        let rb_out = run_pumice(
            &server.socket_path,
            &["disk", "rollback", "disk-a", "snap-1", "--json"],
        )
        .await;
        assert!(rb_out.status.success());
        let rb_json: Value = serde_json::from_slice(&rb_out.stdout).unwrap();
        assert_eq!(rb_json["disk"]["id"], "disk-a");
        assert_eq!(rb_json["clone_method"], "REFLINK");

        let ls_table = run_pumice(&server.socket_path, &["disk", "ls"]).await;
        assert!(ls_table.status.success());
        let ls_str = String::from_utf8_lossy(&ls_table.stdout);
        assert!(
            ls_str.contains("disk-a")
                && ls_str.contains("disk-a-clone")
                && ls_str.contains("disk-b")
        );

        let ls_json_out = run_pumice(&server.socket_path, &["disk", "ls", "--json"]).await;
        assert!(ls_json_out.status.success());
        let ls_json: Value = serde_json::from_slice(&ls_json_out.stdout).unwrap();
        assert_eq!(ls_json["disks"].as_array().unwrap().len(), 3);

        let rm_out = run_pumice(
            &server.socket_path,
            &["disk", "rm", "disk-a-clone", "--json"],
        )
        .await;
        assert!(rm_out.status.success());
        let rm_json: Value = serde_json::from_slice(&rm_out.stdout).unwrap();
        assert_eq!(rm_json["deleted"], true);
    }

    #[tokio::test]
    async fn cli_sandbox_run_interactive_stdin_eof_and_exit_code() {
        let server = MockServer::start().await;

        let created_out = run_pumice(&server.socket_path, &["sandbox", "create", "--json"]).await;
        let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

        let mut child = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args([
                "sandbox",
                "run",
                "-it",
                "--cols",
                "120",
                "--rows",
                "40",
                "--term",
                "vt100",
                &sb_id,
                "--",
                "exit-after-eof",
                "42",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn interactive run");

        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"hello interactive\n").await.unwrap();
            stdin.flush().await.unwrap();
            drop(stdin);
        }

        let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("interactive run timed out")
            .unwrap();
        assert_eq!(out.status.code(), Some(42));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello interactive\n");
        assert!(server.state.last_interactive_eof.load(Ordering::SeqCst));
        assert_eq!(
            *server.state.last_interactive_stdin.lock().unwrap(),
            b"hello interactive\n"
        );
        let start_req = server
            .state
            .last_interactive_start
            .lock()
            .unwrap()
            .clone()
            .unwrap();
        let pty = start_req.pty.unwrap();
        assert!(pty.enabled);
        assert_eq!(pty.cols, 120);
        assert_eq!(pty.rows, 40);
        assert_eq!(pty.term, "vt100");

        let mut child2 = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args(["sandbox", "run", "-i", &sb_id, "--", "exit-code", "7"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn immediate-exit interactive run");

        let _keep_stdin_open = child2.stdin.take().unwrap();
        let out2 = tokio::time::timeout(Duration::from_secs(5), child2.wait_with_output())
            .await
            .expect("immediate-exit interactive run hung on open stdin")
            .unwrap();
        assert_eq!(out2.status.code(), Some(7));
    }

    #[tokio::test]
    async fn cli_sandbox_run_tty_raw_termios_restore_and_sigwinch_resize() {
        let server = MockServer::start().await;
        let created_out = run_pumice(&server.socket_path, &["sandbox", "create", "--json"]).await;
        let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let initial_ws = libc::winsize {
            ws_row: 33,
            ws_col: 111,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid pointers for `openpty`; `termios` is null and `winsize` is initialized.
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &initial_ws,
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());
        // SAFETY: `openpty` succeeded and returned unique owned fds.
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        // SAFETY: `openpty` succeeded and returned unique owned fds.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: `fd` is a valid open file descriptor.
            let rc_cloexec = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc_cloexec, 0);
        }

        let mut before_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `slave` is a valid PTY fd.
        let rc_before = unsafe { libc::tcgetattr(slave.as_raw_fd(), before_termios.as_mut_ptr()) };
        assert_eq!(rc_before, 0);
        // SAFETY: `tcgetattr` succeeded.
        let before_termios = unsafe { before_termios.assume_init() };

        let slave_in = slave.try_clone().unwrap();
        let slave_out = slave.try_clone().unwrap();
        let slave_err = slave.try_clone().unwrap();

        let mut child = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .env("TERM", "xterm-256color")
            .args(["sandbox", "run", "-it", &sb_id, "--", "echo-pty"])
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err))
            .spawn()
            .expect("spawn PTY child");

        let pid = i32::try_from(child.id().expect("child pid")).expect("pid fits i32");

        // Set `O_NONBLOCK` on the test-owned PTY master and wrap in `AsyncFd` for deterministic
        // close. SAFETY: `master` is a valid PTY master fd owned exclusively by this test.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        // SAFETY: `master` is valid and `flags | O_NONBLOCK` is valid for `F_SETFL`.
        let rc_nb =
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc_nb, 0);
        // SAFETY: `master` is a valid non-blocking fd owned exclusively by `AsyncFd` until dropped.
        let async_master = unsafe { AsyncFd::register(master) }.unwrap();

        async fn read_master_until(
            async_master: &AsyncFd<OwnedFd>,
            collected: &mut Vec<u8>,
            needle: &str,
        ) {
            let mut buf = [0u8; 512];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !String::from_utf8_lossy(collected).contains(needle) {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(
                    !rem.is_zero(),
                    "timed out waiting for `{needle}` in PTY output: {}",
                    String::from_utf8_lossy(collected)
                );
                let mut guard = tokio::time::timeout(rem, async_master.readable())
                    .await
                    .expect("master readable timeout")
                    .unwrap();
                match guard.try_io(|inner| {
                    // SAFETY: `inner` is a valid open fd and `buf` is a writable slice.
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
                    Ok(Err(err)) => panic!("master read error: {err}"),
                    Err(_would_block) => continue,
                }
            }
        }

        let mut collected = Vec::new();
        read_master_until(&async_master, &mut collected, "pty=true cols=111 rows=33").await;

        let mut during_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `slave` is a valid open PTY fd.
        let rc_during = unsafe { libc::tcgetattr(slave.as_raw_fd(), during_termios.as_mut_ptr()) };
        assert_eq!(rc_during, 0);
        // SAFETY: `tcgetattr` succeeded.
        let during_termios = unsafe { during_termios.assume_init() };
        assert_eq!(
            during_termios.c_lflag & (libc::ICANON | libc::ECHO),
            0,
            "expected raw mode while running, got c_lflag={:#x}",
            during_termios.c_lflag
        );

        let resized_ws = libc::winsize {
            ws_row: 48,
            ws_col: 160,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `async_master` is a valid PTY master fd and `resized_ws` is initialized.
        let rc_resize = unsafe {
            libc::ioctl(
                async_master.get_ref().as_raw_fd(),
                libc::TIOCSWINSZ,
                &resized_ws,
            )
        };
        assert_eq!(rc_resize, 0);
        // SAFETY: `pid` is our spawned child process.
        let rc_kill = unsafe { libc::kill(pid, libc::SIGWINCH) };
        assert_eq!(rc_kill, 0);

        read_master_until(&async_master, &mut collected, "[resize:160x48]").await;

        {
            let mut guard = async_master.writable().await.unwrap();
            let written = guard
                .try_io(|inner| {
                    let payload = b"raw-pty-msg";
                    // SAFETY: `inner` is valid and `payload` is a readable byte buffer.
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
                })
                .unwrap()
                .unwrap();
            assert_eq!(written, b"raw-pty-msg".len());
        }
        read_master_until(&async_master, &mut collected, "raw-pty-msg").await;

        {
            let mut guard = async_master.writable().await.unwrap();
            let written = guard
                .try_io(|inner| {
                    let payload = b"__EXIT__";
                    // SAFETY: `inner` is valid and `payload` is a readable byte buffer.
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
                })
                .unwrap()
                .unwrap();
            assert_eq!(written, b"__EXIT__".len());
        }

        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("PTY child did not exit")
            .unwrap();
        assert!(status.success(), "child exited with {status}");

        let mut after_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `slave` and `async_master` are still open in the test process.
        let rc_after = unsafe { libc::tcgetattr(slave.as_raw_fd(), after_termios.as_mut_ptr()) };
        assert_eq!(rc_after, 0);
        // SAFETY: `tcgetattr` succeeded.
        let after_termios = unsafe { after_termios.assume_init() };
        assert_eq!(
            after_termios.c_lflag, before_termios.c_lflag,
            "termios c_lflag not restored on exit"
        );
        assert_eq!(
            after_termios.c_iflag, before_termios.c_iflag,
            "termios c_iflag not restored on exit"
        );
        assert_eq!(
            after_termios.c_oflag, before_termios.c_oflag,
            "termios c_oflag not restored on exit"
        );
        drop(async_master);

        let resizes = server
            .state
            .last_interactive_resizes
            .lock()
            .unwrap()
            .clone();
        assert_eq!(resizes, vec![(160, 48)]);
        assert_eq!(
            *server.state.last_interactive_stdin.lock().unwrap(),
            b"raw-pty-msg__EXIT__"
        );
    }

    #[tokio::test]
    async fn cli_sandbox_run_tty_sigint_restores_termios_and_json_ndjson_interactive() {
        let server = MockServer::start().await;
        let created_out = run_pumice(&server.socket_path, &["sandbox", "create", "--json"]).await;
        let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

        let mut child_json = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args([
                "--json",
                "sandbox",
                "run",
                "-i",
                &sb_id,
                "--",
                "exit-after-eof",
                "42",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn json interactive run");
        {
            let mut stdin = child_json.stdin.take().unwrap();
            stdin.write_all(b"ndjson-line\n").await.unwrap();
            stdin.flush().await.unwrap();
            drop(stdin);
        }
        let out_json = tokio::time::timeout(Duration::from_secs(5), child_json.wait_with_output())
            .await
            .expect("json interactive run timed out")
            .unwrap();
        assert_eq!(out_json.status.code(), Some(42));
        let ndjson_lines: Vec<Value> = String::from_utf8_lossy(&out_json.stdout)
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid NDJSON line"))
            .collect();
        assert_eq!(ndjson_lines.len(), 2, "lines={ndjson_lines:?}");
        assert_eq!(ndjson_lines[0]["event"], "stdout");
        assert_eq!(ndjson_lines[0]["data"], "ndjson-line\n");
        assert_eq!(ndjson_lines[1]["event"], "exit");
        assert_eq!(ndjson_lines[1]["exit_code"], 42);
        assert_eq!(ndjson_lines[1]["status"], "EXITED");

        let mut child_flood = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args(["sandbox", "run", "-i", &sb_id, "--", "exit-code", "7"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn flood interactive run");
        let mut flood_stdin = child_flood.stdin.take().unwrap();
        let writer_task = tokio::spawn(async move {
            let chunk = vec![b'x'; 32 * 1024];
            for _ in 0..40 {
                if flood_stdin.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        let out_flood =
            tokio::time::timeout(Duration::from_secs(5), child_flood.wait_with_output())
                .await
                .expect("flooded stdin interactive run deadlocked")
                .unwrap();
        writer_task.abort();
        assert_eq!(out_flood.status.code(), Some(7));

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid pointers for `openpty`.
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `openpty` returned owned file descriptors.
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        // SAFETY: `openpty` returned owned file descriptors.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: `fd` is a valid open file descriptor.
            let rc_cloexec = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc_cloexec, 0);
        }

        let mut before_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `slave` is a valid open PTY fd.
        let rc_before = unsafe { libc::tcgetattr(slave.as_raw_fd(), before_termios.as_mut_ptr()) };
        assert_eq!(rc_before, 0);
        // SAFETY: `tcgetattr` succeeded.
        let before_termios = unsafe { before_termios.assume_init() };

        let mut child_sigint = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args(["sandbox", "run", "-it", &sb_id, "--", "echo-pty"])
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()))
            .spawn()
            .expect("spawn PTY child for SIGINT test");
        let pid = i32::try_from(child_sigint.id().expect("child pid")).unwrap();

        // SAFETY: `master` is a valid PTY master fd.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        // SAFETY: `master` is valid.
        let rc_nb =
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc_nb, 0);
        // SAFETY: `master` is valid and non-blocking.
        let async_master = unsafe { AsyncFd::register(master) }.unwrap();

        let mut collected = Vec::new();
        let mut buf = [0u8; 512];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !String::from_utf8_lossy(&collected).contains("pty=true") {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for PTY banner");
            let mut guard = tokio::time::timeout(rem, async_master.readable())
                .await
                .unwrap()
                .unwrap();
            match guard.try_io(|inner| {
                // SAFETY: `inner` is valid and `buf` is writable.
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
                Ok(Err(err)) => panic!("master read error: {err}"),
                Err(_) => continue,
            }
        }

        // SAFETY: `pid` is our live child process.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGINT) }, 0);
        let status = tokio::time::timeout(Duration::from_secs(5), child_sigint.wait())
            .await
            .expect("PTY child did not exit after SIGINT")
            .unwrap();
        assert_eq!(status.code(), Some(130));

        let mut after_termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `slave` and `async_master` are still open.
        let rc_after = unsafe { libc::tcgetattr(slave.as_raw_fd(), after_termios.as_mut_ptr()) };
        assert_eq!(rc_after, 0);
        // SAFETY: `tcgetattr` succeeded.
        let after_termios = unsafe { after_termios.assume_init() };
        assert_eq!(after_termios.c_lflag, before_termios.c_lflag);
        assert_eq!(after_termios.c_iflag, before_termios.c_iflag);
        assert_eq!(after_termios.c_oflag, before_termios.c_oflag);
        drop(async_master);
    }

    #[tokio::test]
    async fn cli_named_pty_session_run_detach_sessions_attach_and_close() {
        let server = MockServer::start().await;
        let created_out = run_pumice(&server.socket_path, &["sandbox", "create", "--json"]).await;
        assert!(created_out.status.success());
        let created: Value = serde_json::from_slice(&created_out.stdout).unwrap();
        let sb_id = created["sandbox"]["id"].as_str().unwrap().to_string();

        let err_session_no_tty = run_pumice(
            &server.socket_path,
            &["sandbox", "run", &sb_id, "--session", "dev", "--", "sh"],
        )
        .await;
        assert!(!err_session_no_tty.status.success());
        assert!(
            String::from_utf8_lossy(&err_session_no_tty.stderr)
                .contains("--session and --detach-on-disconnect require -t/--tty")
        );

        let err_detach_no_tty = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "run",
                &sb_id,
                "--detach-on-disconnect",
                "--",
                "sh",
            ],
        )
        .await;
        assert!(!err_detach_no_tty.status.success());

        let err_detach_no_session = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "run",
                "-t",
                &sb_id,
                "--detach-on-disconnect",
                "--",
                "sh",
            ],
        )
        .await;
        assert!(!err_detach_no_session.status.success());
        assert!(
            String::from_utf8_lossy(&err_detach_no_session.stderr)
                .contains("--detach-on-disconnect requires --session")
        );

        let mut master_fd: libc::c_int = -1;
        let mut slave_fd: libc::c_int = -1;
        let ws = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid pointers for `openpty`.
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &ws,
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: `openpty` returned owned file descriptors.
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        // SAFETY: `openpty` returned owned file descriptors.
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: `fd` is a valid open file descriptor.
            let rc_cloexec = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_eq!(rc_cloexec, 0);
        }
        // SAFETY: `master` is a valid PTY master fd.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        // SAFETY: `master` is valid.
        let rc_nb =
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_eq!(rc_nb, 0);
        // SAFETY: `master` is valid and non-blocking.
        let async_master = unsafe { AsyncFd::register(master) }.unwrap();

        let mut child_run = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args([
                "sandbox",
                "run",
                "-it",
                "--session",
                "dev",
                "--detach-on-disconnect",
                &sb_id,
                "--",
                "echo-pty",
            ])
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()))
            .spawn()
            .expect("spawn named pty run");
        let run_pid = i32::try_from(child_run.id().expect("child pid")).unwrap();

        async fn read_until(master_ref: &AsyncFd<OwnedFd>, needle: &str) -> String {
            let mut collected = Vec::new();
            let mut buf = [0u8; 512];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !String::from_utf8_lossy(&collected).contains(needle) {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for {needle:?}");
                let mut guard = tokio::time::timeout(rem, master_ref.readable())
                    .await
                    .unwrap()
                    .unwrap();
                match guard.try_io(|inner| {
                    // SAFETY: `inner` is valid and `buf` is writable.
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
                    Ok(Err(err)) => panic!("master read error: {err}"),
                    Err(_) => continue,
                }
            }
            String::from_utf8_lossy(&collected).into_owned()
        }

        let banner = read_until(&async_master, "pty=true").await;
        assert!(banner.contains("cols=80 rows=24"), "banner={banner}");

        {
            let mut guard = async_master.writable().await.unwrap();
            guard
                .try_io(|inner| {
                    let payload = b"BEFORE_DETACH\n";
                    // SAFETY: `inner` is valid and `payload` is a readable byte buffer.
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
                })
                .unwrap()
                .unwrap();
        }
        let echoed = read_until(&async_master, "BEFORE_DETACH").await;
        assert!(echoed.contains("BEFORE_DETACH"));

        // SAFETY: `run_pid` is our live child process.
        assert_eq!(unsafe { libc::kill(run_pid, libc::SIGINT) }, 0);
        let run_status = tokio::time::timeout(Duration::from_secs(5), child_run.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run_status.code(), Some(130));
        let detach_msg = read_until(&async_master, "detached from PTY session 'dev'").await;
        assert!(detach_msg.contains("detached from PTY session 'dev'"));

        let mut detached_found = false;
        for _ in 0..30 {
            let sess_json_out = run_pumice(
                &server.socket_path,
                &["--json", "sandbox", "sessions", &sb_id],
            )
            .await;
            assert!(sess_json_out.status.success());
            let sess_json: Value = serde_json::from_slice(&sess_json_out.stdout).unwrap();
            let arr = sess_json["sessions"].as_array().unwrap();
            if arr.len() == 1 && arr[0]["state"] == "DETACHED" {
                assert_eq!(arr[0]["session_id"], "dev");
                assert!(arr[0]["buffered_bytes"].as_u64().unwrap() > 0);
                detached_found = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            detached_found,
            "expected DETACHED session in sessions --json"
        );

        let sess_human = run_pumice(&server.socket_path, &["sandbox", "sessions", &sb_id]).await;
        assert!(sess_human.status.success());
        let sess_human_str = String::from_utf8_lossy(&sess_human.stdout);
        assert!(sess_human_str.contains("SESSION_ID"));
        assert!(sess_human_str.contains("dev"));
        assert!(sess_human_str.contains("DETACHED"));

        let mut child_attach = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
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
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave))
            .spawn()
            .expect("spawn pty attach");
        let attach_pid = i32::try_from(child_attach.id().expect("attach pid")).unwrap();

        let replayed = read_until(&async_master, "BEFORE_DETACH").await;
        assert!(replayed.contains("BEFORE_DETACH"), "replayed={replayed}");

        // SAFETY: `attach_pid` is our live child process.
        assert_eq!(unsafe { libc::kill(attach_pid, libc::SIGINT) }, 0);
        let attach_status = tokio::time::timeout(Duration::from_secs(5), child_attach.wait())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(attach_status.code(), Some(130));
        drop(async_master);

        let resizes = server
            .state
            .last_interactive_resizes
            .lock()
            .unwrap()
            .clone();
        assert!(resizes.contains(&(120, 40)), "resizes={resizes:?}");

        let mut child_single = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .args(["sandbox", "attach", &sb_id, "dev", "--cols", "132"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn single-axis attach");
        {
            let mut stdin = child_single.stdin.take().unwrap();
            stdin.write_all(b"__EXIT__").await.unwrap();
            stdin.flush().await.unwrap();
            let single_out =
                tokio::time::timeout(Duration::from_secs(5), child_single.wait_with_output())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(single_out.status.success());
        }
        let resizes_single = server
            .state
            .last_interactive_resizes
            .lock()
            .unwrap()
            .clone();
        assert_eq!(resizes_single, vec![(132, 40)]);

        let exited_attach = run_pumice(
            &server.socket_path,
            &["sandbox", "attach", &sb_id, "dev", "--replay-bytes", "64"],
        )
        .await;
        assert!(exited_attach.status.success());
        assert!(String::from_utf8_lossy(&exited_attach.stdout).contains("BEFORE_DETACH"));

        let close_out = run_pumice(
            &server.socket_path,
            &["--json", "sandbox", "close-session", &sb_id, "dev"],
        )
        .await;
        assert!(close_out.status.success());
        let close_json: Value = serde_json::from_slice(&close_out.stdout).unwrap();
        assert_eq!(close_json["sandbox_id"], sb_id);
        assert_eq!(close_json["session_id"], "dev");
        assert_eq!(close_json["closed"], true);

        let empty_out = run_pumice(
            &server.socket_path,
            &["--json", "sandbox", "sessions", &sb_id],
        )
        .await;
        assert!(empty_out.status.success());
        let empty_json: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
        assert_eq!(empty_json["sessions"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn cli_sandbox_get_prints_deny_connect_parity() {
        let server = MockServer::start().await;

        let created_deny_out = run_pumice(
            &server.socket_path,
            &[
                "--json",
                "sandbox",
                "create",
                "--name",
                "deny-connect-on",
                "--allow-host",
                "api.openai.com:443",
                "--deny-connect",
            ],
        )
        .await;
        assert!(
            created_deny_out.status.success(),
            "create failed: {}",
            String::from_utf8_lossy(&created_deny_out.stderr)
        );
        let created_deny: Value = serde_json::from_slice(&created_deny_out.stdout).unwrap();
        let sb_deny_id = created_deny["sandbox"]["id"].as_str().unwrap().to_string();
        assert_eq!(created_deny["sandbox"]["network"]["deny_connect"], true);

        let get_deny = run_pumice(&server.socket_path, &["sandbox", "get", &sb_deny_id]).await;
        assert!(get_deny.status.success());
        let get_deny_text = String::from_utf8_lossy(&get_deny.stdout);
        assert!(
            get_deny_text.contains(
                "Allowlist:     api.openai.com:443\nDeny CONNECT:  enabled\nUpstream TLS:"
            ),
            "get_deny_text={get_deny_text}"
        );

        let created_allow_out = run_pumice(
            &server.socket_path,
            &[
                "--json",
                "sandbox",
                "create",
                "--name",
                "deny-connect-off",
                "--allow-host",
                "api.openai.com:443",
            ],
        )
        .await;
        assert!(created_allow_out.status.success());
        let created_allow: Value = serde_json::from_slice(&created_allow_out.stdout).unwrap();
        let sb_allow_id = created_allow["sandbox"]["id"].as_str().unwrap().to_string();
        assert_eq!(created_allow["sandbox"]["network"]["deny_connect"], false);

        let get_allow = run_pumice(&server.socket_path, &["sandbox", "get", &sb_allow_id]).await;
        assert!(get_allow.status.success());
        let get_allow_text = String::from_utf8_lossy(&get_allow.stdout);
        assert!(
            !get_allow_text.contains("Deny CONNECT:"),
            "unexpected Deny CONNECT in get_allow_text={get_allow_text}"
        );

        let upd_human = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "update-network",
                &sb_allow_id,
                "--allow-host",
                "api.openai.com:443",
                "--deny-connect",
            ],
        )
        .await;
        assert!(upd_human.status.success());
        let upd_text = String::from_utf8_lossy(&upd_human.stdout);
        assert!(
            upd_text.contains("Deny CONNECT:  enabled"),
            "upd_text={upd_text}"
        );

        let get_after_upd =
            run_pumice(&server.socket_path, &["sandbox", "get", &sb_allow_id]).await;
        assert!(get_after_upd.status.success());
        let get_after_upd_text = String::from_utf8_lossy(&get_after_upd.stdout);
        assert!(
            get_after_upd_text.contains("Deny CONNECT:  enabled"),
            "get_after_upd_text={get_after_upd_text}"
        );
    }

    #[tokio::test]
    async fn cli_cache_promote_ls_rm_and_sandbox_cache_attachment() {
        let server = MockServer::start().await;

        let mk = run_pumice(
            &server.socket_path,
            &["disk", "create", "seed-disk", "--size", "64M", "--json"],
        )
        .await;
        assert!(
            mk.status.success(),
            "{}",
            String::from_utf8_lossy(&mk.stderr)
        );

        let promoted = run_pumice(
            &server.socket_path,
            &["cache", "promote", "seed-disk", "rust-deps", "--json"],
        )
        .await;
        assert!(
            promoted.status.success(),
            "{}",
            String::from_utf8_lossy(&promoted.stderr)
        );
        let promoted_json: Value = serde_json::from_slice(&promoted.stdout).unwrap();
        assert_eq!(promoted_json["cache"]["key"], "rust-deps");

        let listed = run_pumice(&server.socket_path, &["cache", "ls"]).await;
        assert!(listed.status.success());
        let listed_text = String::from_utf8_lossy(&listed.stdout);
        assert!(
            listed_text.contains("rust-deps"),
            "listed_text={listed_text}"
        );

        let sb = run_pumice(
            &server.socket_path,
            &[
                "sandbox",
                "create",
                "--cache",
                "rust-deps:/deps:ro",
                "--json",
            ],
        )
        .await;
        assert!(
            sb.status.success(),
            "{}",
            String::from_utf8_lossy(&sb.stderr)
        );
        let sb_json: Value = serde_json::from_slice(&sb.stdout).unwrap();
        assert_eq!(sb_json["sandbox"]["disk"]["cache_key"], "rust-deps");
        assert_eq!(sb_json["sandbox"]["disk"]["ephemeral"], true);
        assert_eq!(sb_json["sandbox"]["disk"]["mount_path"], "/deps");
        assert_eq!(sb_json["sandbox"]["disk"]["read_only"], true);

        let rm = run_pumice(&server.socket_path, &["cache", "rm", "rust-deps", "--json"]).await;
        assert!(
            rm.status.success(),
            "{}",
            String::from_utf8_lossy(&rm.stderr)
        );
        let rm_json: Value = serde_json::from_slice(&rm.stdout).unwrap();
        assert_eq!(rm_json["cache_key"], "rust-deps");
        assert_eq!(rm_json["deleted"], true);
    }
}

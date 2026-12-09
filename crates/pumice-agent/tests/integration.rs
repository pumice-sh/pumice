//! Host-side integration tests for `pumice-agent`.
//!
//! Spawns the real `pumice-agent` binary with `--no-init --subreaper` connected via
//! two independent Unix domain socket listeners simulating `/dev/vport0p0` (Port 0 control)
//! and `/dev/vport0p1` (Port 1 data).

#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_proto::wire::{
    AgentReady, CancelReason, CopyAck, CopyDirection, CopyDone, CopyFormat, CopyStart, ErrorCode,
    ErrorPayload, ExecCancel, ExecExit, ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE,
    FlowCredit, Frame, MsgType, NetClose, NetCloseReason, NetData, NetOpen, NetOpenAck,
    PROTOCOL_VERSION, Ping, Pong, PtyResize,
};

const IO_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

struct TestHarness {
    _dir: TempDir,
    child: Child,
    ctrl: UnixStream,
    data: UnixStream,
    ctrl_rx: Vec<u8>,
    data_rx: Vec<u8>,
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        path.push(format!("pumice-agent-test-{tag}-{pid}-{nanos}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

impl TestHarness {
    fn spawn(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let ctrl_path = dir.path().join("vport0p0.sock");
        let data_path = dir.path().join("vport0p1.sock");

        let ctrl_listener = UnixListener::bind(&ctrl_path).unwrap();
        let data_listener = UnixListener::bind(&data_path).unwrap();

        let bin = env!("CARGO_BIN_EXE_pumice-agent");
        let child = Command::new(bin)
            .arg("--no-init")
            .arg("--subreaper")
            .arg("--ctrl-path")
            .arg(&ctrl_path)
            .arg("--data-path")
            .arg(&data_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn pumice-agent");

        let (ctrl, _) = ctrl_listener.accept().expect("accept ctrl");
        let (data, _) = data_listener.accept().expect("accept data");
        ctrl.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        data.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let mut harness = Self {
            _dir: dir,
            child,
            ctrl,
            data,
            ctrl_rx: Vec::new(),
            data_rx: Vec::new(),
        };

        let ready_frame = harness.recv_ctrl(IO_WAIT_TIMEOUT);
        assert_eq!(ready_frame.header.msg_type, MsgType::AgentReady);
        assert_eq!(ready_frame.header.epoch_id, 0);
        assert_eq!(ready_frame.header.req_id, 0);
        let ready = AgentReady::decode(&ready_frame.payload).unwrap();
        assert_eq!(ready.protocol_version, u32::from(PROTOCOL_VERSION));
        assert_eq!(ready.pid, harness.child.id());

        harness
    }

    fn spawn_with_proxy(tag: &str) -> (Self, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let proxy_raw_fd = listener.as_raw_fd();
        // SAFETY: `proxy_raw_fd` is a valid open socket owned by `listener`.
        unsafe {
            let flags = libc::fcntl(proxy_raw_fd, libc::F_GETFD);
            assert!(flags >= 0);
            assert_eq!(
                libc::fcntl(proxy_raw_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC),
                0
            );
        }

        let dir = TempDir::new(tag);
        let ctrl_path = dir.path().join("vport0p0.sock");
        let data_path = dir.path().join("vport0p1.sock");

        let ctrl_listener = UnixListener::bind(&ctrl_path).unwrap();
        let data_listener = UnixListener::bind(&data_path).unwrap();

        let bin = env!("CARGO_BIN_EXE_pumice-agent");
        let child = Command::new(bin)
            .arg("--no-init")
            .arg("--subreaper")
            .arg("--ctrl-path")
            .arg(&ctrl_path)
            .arg("--data-path")
            .arg(&data_path)
            .arg("--proxy-fd")
            .arg(proxy_raw_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn pumice-agent");
        drop(listener);

        let (ctrl, _) = ctrl_listener.accept().expect("accept ctrl");
        let (data, _) = data_listener.accept().expect("accept data");
        ctrl.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        data.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let mut harness = Self {
            _dir: dir,
            child,
            ctrl,
            data,
            ctrl_rx: Vec::new(),
            data_rx: Vec::new(),
        };

        let ready_frame = harness.recv_ctrl(IO_WAIT_TIMEOUT);
        assert_eq!(ready_frame.header.msg_type, MsgType::AgentReady);
        (harness, proxy_port)
    }

    fn send_ctrl(&mut self, frame: &Frame) {
        let bytes = frame.encode().unwrap();
        self.ctrl.write_all(&bytes).unwrap();
    }

    fn send_data(&mut self, frame: &Frame) {
        let bytes = frame.encode().unwrap();
        self.data.write_all(&bytes).unwrap();
    }

    fn recv_ctrl(&mut self, timeout: Duration) -> Frame {
        recv_frame(&mut self.ctrl, &mut self.ctrl_rx, timeout)
            .expect("timed out waiting for ctrl frame")
    }

    fn try_recv_ctrl(&mut self, timeout: Duration) -> Option<Frame> {
        recv_frame(&mut self.ctrl, &mut self.ctrl_rx, timeout)
    }

    fn try_recv_data(&mut self, timeout: Duration) -> Option<Frame> {
        recv_frame(&mut self.data, &mut self.data_rx, timeout)
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let _ = self.ctrl.shutdown(std::net::Shutdown::Both);
        let _ = self.data.shutdown(std::net::Shutdown::Both);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn recv_frame(stream: &mut UnixStream, buf: &mut Vec<u8>, timeout: Duration) -> Option<Frame> {
    let deadline = Instant::now() + timeout;
    let mut tmp = [0u8; 16 * 1024];
    loop {
        if let Ok(Some((frame, consumed))) = Frame::decode_stream(buf) {
            buf.drain(..consumed);
            return Some(frame);
        }
        if Instant::now() >= deadline {
            return None;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

#[test]
fn ping_pong_and_epoch_echoing() {
    let mut h = TestHarness::spawn("ping");

    for (epoch, req, nonce) in [(0u64, 1u64, 0x1111), (7, 2, 0x2222), (42, 3, 0xDEAD_BEEF)] {
        let f = Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            epoch,
            req,
            Ping { nonce }.encode(),
        )
        .unwrap();
        h.send_ctrl(&f);

        let reply = h.recv_ctrl(Duration::from_secs(2));
        assert_eq!(reply.header.msg_type, MsgType::Pong);
        assert_eq!(reply.header.epoch_id, epoch);
        assert_eq!(reply.header.req_id, req);
        let pong = Pong::decode(&reply.payload).unwrap();
        assert_eq!(pong.nonce, nonce);
    }
}

#[test]
fn exec_streams_stdout_stderr_env_cwd_and_exit() {
    let mut h = TestHarness::spawn("exec-basic");
    let workdir = h._dir.path().to_str().unwrap().to_string();

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "pwd; echo \"val=$MY_TEST_VAR\"; echo err-line >&2; exit 42".into(),
        ],
        cwd: workdir.clone(),
        env: vec![("MY_TEST_VAR".into(), "pumice_ok".into())],
        timeout_ms: 5_000,
        initial_data_credit: 256 * 1024,
        ..Default::default()
    };
    let f = Frame::new(MsgType::ExecStart, FLAG_NONE, 3, 100, req.encode().unwrap()).unwrap();
    h.send_ctrl(&f);

    let exit_frame = h.recv_ctrl(Duration::from_secs(5));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    assert_eq!(exit_frame.header.epoch_id, 3);
    assert_eq!(exit_frame.header.req_id, 100);
    let exit = ExecExit::decode(&exit_frame.payload).unwrap();
    assert_eq!(exit.exit_code, 42);
    assert_eq!(exit.signal, 0);
    assert_eq!(exit.status, ExecExitStatus::Exited);

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !(out_eof && err_eof) && Instant::now() < deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(100)) {
            assert_eq!(df.header.epoch_id, 3);
            assert_eq!(df.header.req_id, 100);
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    stdout.extend_from_slice(&df.payload);
                    if (df.header.flags & FLAG_EOF) != 0 {
                        out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    stderr.extend_from_slice(&df.payload);
                    if (df.header.flags & FLAG_EOF) != 0 {
                        err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
    }

    assert!(out_eof && err_eof);
    let out_str = String::from_utf8(stdout).unwrap();
    let err_str = String::from_utf8(stderr).unwrap();
    assert!(out_str.contains(&workdir), "stdout was: {out_str:?}");
    assert!(out_str.contains("val=pumice_ok"), "stdout was: {out_str:?}");
    assert_eq!(err_str, "err-line\n");

    let bad = ExecStart {
        argv: vec!["/nonexistent/pumice_binary_xyz".into()],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 0,
        initial_data_credit: 0,
        ..Default::default()
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 3, 101, bad.encode().unwrap()).unwrap());
    let bad_reply = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(bad_reply.header.msg_type, MsgType::ExecExit);
    let bad_exit = ExecExit::decode(&bad_reply.payload).unwrap();
    assert_eq!(bad_exit.status, ExecExitStatus::SpawnError);
    assert!(!bad_exit.error_message.is_empty());
}

#[test]
fn exec_cancel_during_stdout_flood_never_blocks_port0() {
    let mut h = TestHarness::spawn("cancel-flood");

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "while true; do printf \
             'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\n'; done"
                .into(),
        ],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 30_000,
        initial_data_credit: 1024 * 1024,
        ..Default::default()
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 5, 200, req.encode().unwrap()).unwrap());

    std::thread::sleep(Duration::from_millis(120));

    let ping_start = Instant::now();
    h.send_ctrl(
        &Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            5,
            201,
            Ping { nonce: 777 }.encode(),
        )
        .unwrap(),
    );
    let pong = h.recv_ctrl(Duration::from_millis(500));
    assert_eq!(pong.header.msg_type, MsgType::Pong);
    assert_eq!(Pong::decode(&pong.payload).unwrap().nonce, 777);
    assert!(
        ping_start.elapsed() < Duration::from_millis(300),
        "Port 0 Ping was delayed: {:?}",
        ping_start.elapsed()
    );

    let cancel_start = Instant::now();
    h.send_ctrl(
        &Frame::new(
            MsgType::ExecCancel,
            FLAG_NONE,
            5,
            200,
            ExecCancel {
                signal: libc::SIGKILL,
                reason: CancelReason::UserCancelled,
            }
            .encode(),
        )
        .unwrap(),
    );

    let exit_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    assert_eq!(exit_frame.header.req_id, 200);
    let exit = ExecExit::decode(&exit_frame.payload).unwrap();
    assert_eq!(exit.status, ExecExitStatus::Cancelled);
    assert_eq!(exit.signal, libc::SIGKILL);
    assert!(
        cancel_start.elapsed() < Duration::from_secs(1),
        "ExecCancel took too long: {:?}",
        cancel_start.elapsed()
    );
}

#[test]
fn exec_timeout_kills_process_group() {
    let mut h = TestHarness::spawn("timeout");

    let req = ExecStart {
        argv: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 120,
        initial_data_credit: 65_536,
        ..Default::default()
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 300, req.encode().unwrap()).unwrap());

    let exit_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    let exit = ExecExit::decode(&exit_frame.payload).unwrap();
    assert_eq!(exit.status, ExecExitStatus::TimedOut);
    assert_eq!(exit.signal, libc::SIGKILL);
}

#[test]
fn background_daemon_survives_main_exit_and_orphans_are_reaped() {
    let mut h = TestHarness::spawn("daemon-and-reap");
    let pid_file = h._dir.path().join("daemon.pid");
    let pid_file_str = pid_file.to_str().unwrap().to_string();

    let cmd = format!("(sleep 15) & echo $! > {pid_file_str}; echo main-done");
    let req = ExecStart {
        argv: vec!["/bin/sh".into(), "-c".into(), cmd],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 65_536,
        ..Default::default()
    };
    let t0 = Instant::now();
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 400, req.encode().unwrap()).unwrap());

    let exit_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    let exit = ExecExit::decode(&exit_frame.payload).unwrap();
    assert_eq!(exit.exit_code, 0);
    assert_eq!(exit.status, ExecExitStatus::Exited);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "main exit hung waiting on inherited-pipe daemon: {:?}",
        t0.elapsed()
    );

    let daemon_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // SAFETY: kill(pid, 0) checks process existence without sending a signal.
    let daemon_alive = unsafe { libc::kill(daemon_pid, 0) };
    assert_eq!(
        daemon_alive, 0,
        "detached daemon {daemon_pid} should still be alive"
    );

    // SAFETY: terminating our own test sleep process.
    unsafe {
        libc::kill(daemon_pid, libc::SIGKILL);
    }

    let reap_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let proc_stat = PathBuf::from(format!("/proc/{daemon_pid}/stat"));
        if !proc_stat.exists() {
            break;
        }
        assert!(
            Instant::now() < reap_deadline,
            "orphaned daemon {daemon_pid} remained as zombie: {:?}",
            fs::read_to_string(&proc_stat)
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let orphan_pids_file = h._dir.path().join("orphans.pids");
    let orphan_cmd = format!(
        "for i in 1 2 3; do (sleep 0.05) </dev/null >/dev/null 2>&1 & echo $! >> {}; done",
        orphan_pids_file.display()
    );
    h.send_ctrl(
        &Frame::new(
            MsgType::ExecStart,
            FLAG_NONE,
            1,
            401,
            ExecStart {
                argv: vec!["/bin/sh".into(), "-c".into(), orphan_cmd],
                cwd: String::new(),
                env: vec![],
                timeout_ms: 5_000,
                initial_data_credit: 65_536,
                ..Default::default()
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    let _ = h.recv_ctrl(Duration::from_secs(2));

    let pids: Vec<i32> = fs::read_to_string(&orphan_pids_file)
        .unwrap()
        .lines()
        .map(|l| l.trim().parse().unwrap())
        .collect();
    assert_eq!(pids.len(), 3);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if pids
            .iter()
            .all(|p| !Path::new(&format!("/proc/{p}/stat")).exists())
        {
            break;
        }
        assert!(Instant::now() < deadline, "orphan zombies were not reaped");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn copy_single_file_and_tar_gz_roundtrip_and_safety() {
    let mut h = TestHarness::spawn("copy-roundtrip");

    let payload: Vec<u8> = (0usize..(320 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let dst_file = h._dir.path().join("nested/hello.bin");

    let start = CopyStart {
        direction: CopyDirection::HostToGuest,
        format: CopyFormat::SingleFile,
        guest_path: dst_file.to_str().unwrap().to_string(),
        mode: 0o755,
        total_bytes: payload.len() as u64,
        initial_credit: 0,
    };
    h.send_ctrl(
        &Frame::new(
            MsgType::CopyStart,
            FLAG_NONE,
            2,
            500,
            start.encode().unwrap(),
        )
        .unwrap(),
    );
    let ack_frame = h.recv_ctrl(IO_WAIT_TIMEOUT);
    assert_eq!(ack_frame.header.msg_type, MsgType::CopyAck);
    let mut credit = u64::from(CopyAck::decode(&ack_frame.payload).unwrap().initial_credit);
    assert!(credit > 0);

    let mut offset = 0usize;
    let mut saw_flow_credit = false;
    while offset < payload.len() {
        while credit == 0 {
            let fc_frame = h
                .try_recv_data(IO_WAIT_TIMEOUT)
                .expect("expected FlowCredit replenishment");
            assert_eq!(fc_frame.header.msg_type, MsgType::FlowCredit);
            let fc = FlowCredit::decode(&fc_frame.payload).unwrap();
            credit += u64::from(fc.credit_bytes);
            saw_flow_credit = true;
        }
        let credit_usize = usize::try_from(credit).unwrap();
        let chunk_len = (payload.len() - offset).min(64 * 1024).min(credit_usize);
        let is_last = offset + chunk_len == payload.len();
        let flags = if is_last { FLAG_EOF } else { FLAG_NONE };
        h.send_data(
            &Frame::new(
                MsgType::CopyChunk,
                flags,
                2,
                500,
                payload[offset..offset + chunk_len].to_vec(),
            )
            .unwrap(),
        );
        offset += chunk_len;
        credit -= chunk_len as u64;
    }

    let done_frame = h.recv_ctrl(IO_WAIT_TIMEOUT);
    assert_eq!(done_frame.header.msg_type, MsgType::CopyDone);
    let done = CopyDone::decode(&done_frame.payload).unwrap();
    assert_eq!(done.bytes_transferred, payload.len() as u64);
    assert_eq!(done.files_transferred, 1);
    assert!(saw_flow_credit, "expected FlowCredit for >256 KiB upload");
    assert_eq!(fs::read(&dst_file).unwrap(), payload);
    assert_eq!(
        fs::metadata(&dst_file).unwrap().permissions().mode() & 0o777,
        0o755
    );

    while h.try_recv_data(Duration::from_millis(20)).is_some() {}

    let start_dl = CopyStart {
        direction: CopyDirection::GuestToHost,
        format: CopyFormat::SingleFile,
        guest_path: dst_file.to_str().unwrap().to_string(),
        mode: 0,
        total_bytes: 0,
        initial_credit: 64 * 1024,
    };
    h.send_ctrl(
        &Frame::new(
            MsgType::CopyStart,
            FLAG_NONE,
            2,
            501,
            start_dl.encode().unwrap(),
        )
        .unwrap(),
    );
    let ack_dl = h.recv_ctrl(IO_WAIT_TIMEOUT);
    assert_eq!(ack_dl.header.msg_type, MsgType::CopyAck);

    let mut downloaded = Vec::new();
    let mut dl_eof = false;
    while !dl_eof {
        let cf = h
            .try_recv_data(IO_WAIT_TIMEOUT)
            .expect("expected CopyChunk");
        assert_eq!(cf.header.msg_type, MsgType::CopyChunk);
        assert_eq!(cf.header.req_id, 501);
        downloaded.extend_from_slice(&cf.payload);
        if (cf.header.flags & FLAG_EOF) != 0 {
            dl_eof = true;
        } else {
            h.send_data(
                &Frame::new(
                    MsgType::FlowCredit,
                    FLAG_NONE,
                    2,
                    501,
                    FlowCredit {
                        credit_bytes: 64 * 1024,
                    }
                    .encode(),
                )
                .unwrap(),
            );
        }
    }
    let dl_done = CopyDone::decode(&h.recv_ctrl(IO_WAIT_TIMEOUT).payload).unwrap();
    assert_eq!(dl_done.bytes_transferred, payload.len() as u64);
    assert_eq!(downloaded, payload);

    let mut tar_gz_bytes = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_gz_bytes, Compression::fast());
        let mut builder = tar::Builder::new(enc);

        let data_a = b"alpha content";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data_a.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "sub/a.txt", &data_a[..])
            .unwrap();

        let data_b = b"beta content";
        let mut hdr_b = tar::Header::new_gnu();
        hdr_b.set_size(data_b.len() as u64);
        hdr_b.set_mode(0o600);
        hdr_b.set_cksum();
        builder
            .append_data(&mut hdr_b, "b.txt", &data_b[..])
            .unwrap();

        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap();
    }

    let extract_dir = h._dir.path().join("extracted");
    h.send_ctrl(
        &Frame::new(
            MsgType::CopyStart,
            FLAG_NONE,
            2,
            502,
            CopyStart {
                direction: CopyDirection::HostToGuest,
                format: CopyFormat::TarGz,
                guest_path: extract_dir.to_str().unwrap().to_string(),
                mode: 0,
                total_bytes: tar_gz_bytes.len() as u64,
                initial_credit: 0,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(
        h.recv_ctrl(IO_WAIT_TIMEOUT).header.msg_type,
        MsgType::CopyAck
    );
    h.send_data(&Frame::new(MsgType::CopyChunk, FLAG_EOF, 2, 502, tar_gz_bytes).unwrap());
    let tar_done = h.recv_ctrl(IO_WAIT_TIMEOUT);
    assert_eq!(tar_done.header.msg_type, MsgType::CopyDone);
    assert_eq!(
        fs::read(extract_dir.join("sub/a.txt")).unwrap(),
        b"alpha content"
    );
    assert_eq!(
        fs::read(extract_dir.join("b.txt")).unwrap(),
        b"beta content"
    );

    h.send_ctrl(
        &Frame::new(
            MsgType::CopyStart,
            FLAG_NONE,
            2,
            503,
            CopyStart {
                direction: CopyDirection::GuestToHost,
                format: CopyFormat::TarGz,
                guest_path: extract_dir.to_str().unwrap().to_string(),
                mode: 0,
                total_bytes: 0,
                initial_credit: 256 * 1024,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    assert_eq!(
        h.recv_ctrl(IO_WAIT_TIMEOUT).header.msg_type,
        MsgType::CopyAck
    );

    let mut dl_archive = Vec::new();
    loop {
        let cf = h.try_recv_data(IO_WAIT_TIMEOUT).unwrap();
        dl_archive.extend_from_slice(&cf.payload);
        if (cf.header.flags & FLAG_EOF) != 0 {
            break;
        }
    }
    assert_eq!(
        h.recv_ctrl(IO_WAIT_TIMEOUT).header.msg_type,
        MsgType::CopyDone
    );

    let mut archive = tar::Archive::new(GzDecoder::new(&dl_archive[..]));
    let mut seen = Vec::new();
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let p = e.path().unwrap().to_path_buf();
        if e.header().entry_type().is_file() {
            let mut s = String::new();
            e.read_to_string(&mut s).unwrap();
            seen.push((p.to_string_lossy().into_owned(), s));
        }
    }
    seen.sort();
    assert_eq!(
        seen,
        vec![
            ("b.txt".to_string(), "beta content".to_string()),
            ("sub/a.txt".to_string(), "alpha content".to_string()),
        ]
    );

    h.send_ctrl(
        &Frame::new(
            MsgType::CopyStart,
            FLAG_NONE,
            2,
            504,
            CopyStart {
                direction: CopyDirection::HostToGuest,
                format: CopyFormat::SingleFile,
                guest_path: "/tmp/../etc/passwd".to_string(),
                mode: 0o644,
                total_bytes: 0,
                initial_credit: 0,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    let err_frame = h.recv_ctrl(IO_WAIT_TIMEOUT);
    assert_eq!(err_frame.header.msg_type, MsgType::Error);
    let err = ErrorPayload::decode(&err_frame.payload).unwrap();
    assert_eq!(err.code, ErrorCode::PathTraversal);
}

#[test]
fn malformed_wire_frames_resync_without_crashing_agent() {
    let mut h = TestHarness::spawn("malformed-resync");

    let ping = Frame::new(
        MsgType::Ping,
        FLAG_NONE,
        9,
        600,
        Ping { nonce: 9999 }.encode(),
    )
    .unwrap();
    let mut stream_bytes = vec![0xFF, 0x00, 0x13, 0x37, 0xBA, 0xAD, 0xF0, 0x0D];
    stream_bytes.extend_from_slice(&ping.encode().unwrap());
    h.ctrl.write_all(&stream_bytes).unwrap();

    let mut saw_error = false;
    let mut saw_pong = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !saw_pong && Instant::now() < deadline {
        if let Some(f) = h.try_recv_ctrl(Duration::from_millis(200)) {
            match f.header.msg_type {
                MsgType::Error => {
                    let e = ErrorPayload::decode(&f.payload).unwrap();
                    assert_eq!(e.code, ErrorCode::InvalidFrame);
                    saw_error = true;
                }
                MsgType::Pong => {
                    assert_eq!(f.header.epoch_id, 9);
                    assert_eq!(f.header.req_id, 600);
                    assert_eq!(Pong::decode(&f.payload).unwrap().nonce, 9999);
                    saw_pong = true;
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
    assert!(saw_error && saw_pong);
}

#[test]
fn proxy_tunnel_multiplexes_tcp_enforces_credit_and_fail_closed() {
    let (mut h, proxy_port) = TestHarness::spawn_with_proxy("tunnel");

    h.send_ctrl(&Frame::new(MsgType::Ping, FLAG_NONE, 3, 1, Ping { nonce: 11 }.encode()).unwrap());
    let pong = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(pong.header.epoch_id, 3);

    let mut c1 = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    c1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut c2 = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    c2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let mut opens = Vec::new();
    for _ in 0..2 {
        let f = h
            .try_recv_data(Duration::from_secs(2))
            .expect("expected NetOpen");
        assert_eq!(f.header.msg_type, MsgType::NetOpen);
        assert_eq!(f.header.epoch_id, 3);
        let open = NetOpen::decode(&f.payload).unwrap();
        assert_eq!(open.dst_port, proxy_port);
        assert!(open.initial_credit > 0);
        opens.push(open);
    }
    let conn1 = opens[0].conn_id;
    let conn2 = opens[1].conn_id;
    assert_ne!(conn1, conn2);

    h.send_data(
        &Frame::new(
            MsgType::NetClose,
            FLAG_NONE,
            3,
            u64::from(conn2),
            NetClose {
                conn_id: conn2,
                reason: NetCloseReason::PolicyDenied,
                message: "denied".into(),
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    let mut tmp = [0u8; 64];
    let c2_read = c2.read(&mut tmp);
    assert!(matches!(c2_read, Ok(0) | Err(_)));

    h.send_data(
        &Frame::new(
            MsgType::NetOpenAck,
            FLAG_NONE,
            3,
            u64::from(conn1),
            NetOpenAck {
                conn_id: conn1,
                initial_credit: 64 * 1024,
            }
            .encode(),
        )
        .unwrap(),
    );
    let req = b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n";
    c1.write_all(req).unwrap();
    c1.shutdown(std::net::Shutdown::Write).unwrap();

    let mut req_seen = Vec::new();
    let mut saw_req_eof = false;
    while !saw_req_eof {
        let f = h
            .try_recv_data(Duration::from_secs(2))
            .expect("expected NetData from guest");
        assert_eq!(f.header.msg_type, MsgType::NetData);
        assert_eq!(f.header.epoch_id, 3);
        let nd = NetData::decode(&f.payload).unwrap();
        assert_eq!(nd.conn_id, conn1);
        req_seen.extend_from_slice(&nd.data);
        if f.header.is_eof() {
            saw_req_eof = true;
        }
    }
    assert_eq!(req_seen, req);

    let resp_payload: Vec<u8> = (0usize..(320 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let reader_thread = std::thread::spawn(move || {
        let mut got = Vec::new();
        c1.read_to_end(&mut got).unwrap();
        got
    });

    let mut peer_credit = opens[0].initial_credit as usize;
    let mut offset = 0usize;
    let mut saw_credit_replenish = false;
    while offset < resp_payload.len() {
        while peer_credit == 0 {
            let cf = h
                .try_recv_data(Duration::from_secs(2))
                .expect("expected credit replenishment NetData from agent");
            assert_eq!(cf.header.msg_type, MsgType::NetData);
            let nd = NetData::decode(&cf.payload).unwrap();
            assert_eq!(nd.conn_id, conn1);
            assert!(nd.credit_bytes > 0);
            peer_credit += nd.credit_bytes as usize;
            saw_credit_replenish = true;
        }
        let chunk = (resp_payload.len() - offset)
            .min(32 * 1024)
            .min(peer_credit);
        let is_last = offset + chunk == resp_payload.len();
        let flags = if is_last { FLAG_EOF } else { FLAG_NONE };
        h.send_data(
            &Frame::new(
                MsgType::NetData,
                flags,
                3,
                u64::from(conn1),
                NetData {
                    conn_id: conn1,
                    credit_bytes: 0,
                    data: resp_payload[offset..offset + chunk].to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap(),
        );
        offset += chunk;
        peer_credit -= chunk;
    }

    let got = reader_thread.join().unwrap();
    assert_eq!(got, resp_payload);
    assert!(saw_credit_replenish);

    let mut c3 = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    c3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut open3 = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while open3.is_none() && Instant::now() < deadline {
        if let Some(f) = h.try_recv_data(Duration::from_millis(100))
            && f.header.msg_type == MsgType::NetOpen
        {
            open3 = Some(NetOpen::decode(&f.payload).unwrap());
        }
    }
    assert!(open3.is_some());

    h.send_ctrl(&Frame::new(MsgType::Ping, FLAG_NONE, 4, 2, Ping { nonce: 22 }.encode()).unwrap());
    let pong4 = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(pong4.header.epoch_id, 4);
    let c3_res = c3.read(&mut tmp);
    assert!(matches!(c3_res, Ok(0) | Err(_)));
}

#[test]
fn proxy_tunnel_handles_rst_at_zero_credit_without_spinning_and_streams_upload() {
    use std::os::fd::AsRawFd;

    let (mut h, proxy_port) = TestHarness::spawn_with_proxy("tunnel-rst-upload");

    let c1 = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    let f1 = h.try_recv_data(Duration::from_secs(2)).unwrap();
    let open1 = NetOpen::decode(&f1.payload).unwrap();
    h.send_data(
        &Frame::new(
            MsgType::NetOpenAck,
            FLAG_NONE,
            0,
            u64::from(open1.conn_id),
            NetOpenAck {
                conn_id: open1.conn_id,
                initial_credit: 16,
            }
            .encode(),
        )
        .unwrap(),
    );
    let mut c1 = c1;
    c1.write_all(&[b'A'; 64]).unwrap();

    let first_data = h.try_recv_data(Duration::from_secs(2)).unwrap();
    assert_eq!(first_data.header.msg_type, MsgType::NetData);
    let nd1 = NetData::decode(&first_data.payload).unwrap();
    assert_eq!(nd1.data.len(), 16);

    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: valid TCP socket FD and initialized linger struct.
    unsafe {
        libc::setsockopt(
            c1.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast::<libc::c_void>(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::linger>()).unwrap(),
        );
    }
    drop(c1);

    let close_frame = h
        .try_recv_data(Duration::from_secs(2))
        .expect("expected NetClose after RST at zero tx_credit");
    assert_eq!(close_frame.header.msg_type, MsgType::NetClose);
    let close_msg = NetClose::decode(&close_frame.payload).unwrap();
    assert_eq!(close_msg.conn_id, open1.conn_id);
    assert_eq!(close_msg.reason, NetCloseReason::Reset);

    h.send_ctrl(
        &Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            0,
            99,
            Ping { nonce: 777 }.encode(),
        )
        .unwrap(),
    );
    let pong = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(Pong::decode(&pong.payload).unwrap().nonce, 777);

    let mut c2 = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    let f2 = h.try_recv_data(Duration::from_secs(2)).unwrap();
    let open2 = NetOpen::decode(&f2.payload).unwrap();
    h.send_data(
        &Frame::new(
            MsgType::NetOpenAck,
            FLAG_NONE,
            0,
            u64::from(open2.conn_id),
            NetOpenAck {
                conn_id: open2.conn_id,
                initial_credit: 64 * 1024,
            }
            .encode(),
        )
        .unwrap(),
    );

    let upload: Vec<u8> = (0usize..(320 * 1024))
        .map(|i| u8::try_from((i * 7) % 251).unwrap())
        .collect();
    let upload_clone = upload.clone();
    let writer = std::thread::spawn(move || {
        c2.write_all(&upload_clone).unwrap();
        c2.shutdown(std::net::Shutdown::Write).unwrap();
    });

    let mut received = Vec::new();
    let mut uncredited = 0usize;
    let mut saw_eof = false;
    while !saw_eof {
        let f = h
            .try_recv_data(Duration::from_secs(2))
            .expect("expected upload NetData");
        assert_eq!(f.header.msg_type, MsgType::NetData);
        let nd = NetData::decode(&f.payload).unwrap();
        assert_eq!(nd.conn_id, open2.conn_id);
        received.extend_from_slice(&nd.data);
        uncredited += nd.data.len();
        if f.header.is_eof() {
            saw_eof = true;
        } else if uncredited >= 32 * 1024 {
            let grant = u32::try_from(uncredited).unwrap();
            uncredited = 0;
            h.send_data(
                &Frame::new(
                    MsgType::NetData,
                    FLAG_NONE,
                    0,
                    u64::from(open2.conn_id),
                    NetData {
                        conn_id: open2.conn_id,
                        credit_bytes: grant,
                        data: Vec::new(),
                    }
                    .encode()
                    .unwrap(),
                )
                .unwrap(),
            );
        }
    }
    writer.join().unwrap();
    assert_eq!(received, upload);
}

#[test]
fn exec_pty_interactive_stdin_resize_and_merged_output() {
    let mut h = TestHarness::spawn("pty-interactive");

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "stty size; echo err-via-tty >&2; read line; echo \"got:$line\"; stty size".into(),
        ],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 256 * 1024,
        tty: true,
        cols: 90,
        rows: 30,
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 700, req.encode().unwrap()).unwrap());

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for initial PTY output; got: {:?}",
            String::from_utf8_lossy(&out)
        );
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            assert_eq!(df.header.msg_type, MsgType::ExecStdout);
            out.extend_from_slice(&df.payload);
            let s = String::from_utf8_lossy(&out);
            if s.contains("30 90") && s.contains("err-via-tty") {
                break;
            }
        }
    }

    h.send_ctrl(
        &Frame::new(
            MsgType::PtyResize,
            FLAG_NONE,
            1,
            700,
            PtyResize {
                exec_id: 700,
                cols: 132,
                rows: 48,
            }
            .encode(),
        )
        .unwrap(),
    );
    h.send_ctrl(
        &Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            1,
            701,
            Ping { nonce: 99 }.encode(),
        )
        .unwrap(),
    );
    let pong = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(pong.header.msg_type, MsgType::Pong);
    assert_eq!(Pong::decode(&pong.payload).unwrap().nonce, 99);

    h.send_data(
        &Frame::new(
            MsgType::ExecStdin,
            FLAG_NONE,
            1,
            700,
            ExecStdin {
                exec_id: 700,
                data: b"hello-pty\n".to_vec(),
                eof: false,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );

    let exit_frame = h.recv_ctrl(Duration::from_secs(3));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    assert_eq!(exit_frame.header.req_id, 700);
    let exit = ExecExit::decode(&exit_frame.payload).unwrap();
    assert_eq!(exit.status, ExecExitStatus::Exited);
    assert_eq!(exit.exit_code, 0);

    let mut out_eof = false;
    let mut err_eof = false;
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while !(out_eof && err_eof) && Instant::now() < drain_deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    out.extend_from_slice(&df.payload);
                    if df.header.is_eof() {
                        out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    assert!(df.payload.is_empty());
                    if df.header.is_eof() {
                        err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
    }
    assert!(out_eof && err_eof);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("got:hello-pty"), "output was: {text:?}");
    assert!(text.contains("48 132"), "resized stty missing: {text:?}");

    h.send_ctrl(
        &Frame::new(
            MsgType::PtyResize,
            FLAG_NONE,
            1,
            702,
            PtyResize {
                exec_id: 9999,
                cols: 80,
                rows: 24,
            }
            .encode(),
        )
        .unwrap(),
    );
    let err_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(err_frame.header.msg_type, MsgType::Error);
    assert_eq!(
        ErrorPayload::decode(&err_frame.payload).unwrap().code,
        ErrorCode::NotFound
    );
}

#[test]
fn exec_non_pty_stdin_pipe_and_pty_eof_work_cleanly() {
    let mut h = TestHarness::spawn("stdin-both");

    let non_pty = ExecStart {
        argv: vec!["/bin/cat".into()],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 65_536,
        ..Default::default()
    };
    h.send_ctrl(
        &Frame::new(
            MsgType::ExecStart,
            FLAG_NONE,
            2,
            800,
            non_pty.encode().unwrap(),
        )
        .unwrap(),
    );

    h.send_ctrl(
        &Frame::new(
            MsgType::PtyResize,
            FLAG_NONE,
            2,
            801,
            PtyResize {
                exec_id: 800,
                cols: 80,
                rows: 24,
            }
            .encode(),
        )
        .unwrap(),
    );
    let err_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(err_frame.header.msg_type, MsgType::Error);
    assert_eq!(
        ErrorPayload::decode(&err_frame.payload).unwrap().code,
        ErrorCode::InvalidArgument
    );

    h.send_data(
        &Frame::new(
            MsgType::ExecStdin,
            FLAG_NONE,
            2,
            800,
            ExecStdin {
                exec_id: 800,
                data: b"alpha-".to_vec(),
                eof: false,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );
    h.send_data(
        &Frame::new(
            MsgType::ExecStdin,
            FLAG_EOF,
            2,
            800,
            ExecStdin {
                exec_id: 800,
                data: b"beta\n".to_vec(),
                eof: true,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );

    let exit1 = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit1.header.msg_type, MsgType::ExecExit);
    assert_eq!(exit1.header.req_id, 800);
    assert_eq!(ExecExit::decode(&exit1.payload).unwrap().exit_code, 0);

    let mut non_pty_out = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !(out_eof && err_eof) && Instant::now() < deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    non_pty_out.extend_from_slice(&df.payload);
                    if df.header.is_eof() {
                        out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    if df.header.is_eof() {
                        err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
    }
    assert!(out_eof && err_eof);
    assert_eq!(non_pty_out, b"alpha-beta\n");

    let pty_cat = ExecStart {
        argv: vec!["/bin/cat".into()],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 65_536,
        tty: true,
        cols: 80,
        rows: 24,
    };
    h.send_ctrl(
        &Frame::new(
            MsgType::ExecStart,
            FLAG_NONE,
            2,
            802,
            pty_cat.encode().unwrap(),
        )
        .unwrap(),
    );
    h.send_data(
        &Frame::new(
            MsgType::ExecStdin,
            FLAG_EOF,
            2,
            802,
            ExecStdin {
                exec_id: 802,
                data: b"pty-eof-ok\n".to_vec(),
                eof: true,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );

    let exit2 = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit2.header.msg_type, MsgType::ExecExit);
    assert_eq!(exit2.header.req_id, 802);
    let ex2 = ExecExit::decode(&exit2.payload).unwrap();
    assert_eq!(ex2.exit_code, 0, "pty_cat exit2={ex2:?}");

    let mut pty_out = Vec::new();
    let mut pty_out_eof = false;
    let mut pty_err_eof = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while !(pty_out_eof && pty_err_eof) && Instant::now() < deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    pty_out.extend_from_slice(&df.payload);
                    if df.header.is_eof() {
                        pty_out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    if df.header.is_eof() {
                        pty_err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
    }
    assert!(pty_out_eof && pty_err_eof);
    let pty_str = String::from_utf8_lossy(&pty_out);
    assert!(
        pty_str.contains("pty-eof-ok"),
        "pty output was: {pty_str:?}"
    );
}

#[test]
fn exec_large_stdin_pipeline_buffers_and_flushes_cleanly() {
    let mut h = TestHarness::spawn("large-stdin");

    let req = ExecStart {
        argv: vec!["/bin/cat".into()],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 512 * 1024,
        ..Default::default()
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 850, req.encode().unwrap()).unwrap());

    let payload: Vec<u8> = (0usize..(160 * 1024))
        .map(|i| u8::try_from((i * 13 + 5) % 251).unwrap())
        .collect();
    for (idx, chunk) in payload.chunks(32 * 1024).enumerate() {
        let is_last = (idx + 1) * 32 * 1024 >= payload.len();
        h.send_data(
            &Frame::new(
                MsgType::ExecStdin,
                if is_last { FLAG_EOF } else { FLAG_NONE },
                1,
                850,
                ExecStdin {
                    exec_id: 850,
                    data: chunk.to_vec(),
                    eof: is_last,
                }
                .encode()
                .unwrap(),
            )
            .unwrap(),
        );
    }

    let mut received = Vec::new();
    let mut out_eof = false;
    let mut err_eof = false;
    let mut exit_seen = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !(out_eof && err_eof && exit_seen) && Instant::now() < deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(20)) {
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    received.extend_from_slice(&df.payload);
                    if df.header.is_eof() {
                        out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    if df.header.is_eof() {
                        err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
        if !exit_seen && let Some(cf) = h.try_recv_ctrl(Duration::from_millis(10)) {
            assert_eq!(cf.header.msg_type, MsgType::ExecExit);
            assert_eq!(ExecExit::decode(&cf.payload).unwrap().exit_code, 0);
            exit_seen = true;
        }
    }
    assert!(out_eof && err_eof && exit_seen);
    assert_eq!(received, payload);
}

#[test]
fn exec_pty_flood_never_blocks_port0_and_cancels_cleanly() {
    let mut h = TestHarness::spawn("pty-flood");

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "while true; do printf 'PTYFLOOD_LINE\\n'; done".into(),
        ],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 30_000,
        initial_data_credit: 1024 * 1024,
        tty: true,
        cols: 80,
        rows: 24,
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 3, 900, req.encode().unwrap()).unwrap());

    std::thread::sleep(Duration::from_millis(100));

    h.send_ctrl(
        &Frame::new(
            MsgType::PtyResize,
            FLAG_NONE,
            3,
            901,
            PtyResize {
                exec_id: 900,
                cols: 100,
                rows: 40,
            }
            .encode(),
        )
        .unwrap(),
    );
    h.send_ctrl(
        &Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            3,
            902,
            Ping { nonce: 12345 }.encode(),
        )
        .unwrap(),
    );
    let pong = h.recv_ctrl(Duration::from_millis(500));
    assert_eq!(pong.header.msg_type, MsgType::Pong);
    assert_eq!(Pong::decode(&pong.payload).unwrap().nonce, 12345);

    h.send_ctrl(
        &Frame::new(
            MsgType::ExecCancel,
            FLAG_NONE,
            3,
            900,
            ExecCancel {
                signal: libc::SIGHUP,
                reason: CancelReason::UserCancelled,
            }
            .encode(),
        )
        .unwrap(),
    );
    let exit = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit.header.msg_type, MsgType::ExecExit);
    assert_eq!(
        ExecExit::decode(&exit.payload).unwrap().status,
        ExecExitStatus::Cancelled
    );
}

#[test]
fn exec_pty_raw_mode_passes_ctrl_d_and_delivers_sigwinch() {
    let mut h = TestHarness::spawn("pty-raw-mode");

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "trap 'echo GOT_WINCH:$(stty size)' WINCH; stty raw -echo; printf 'READY\\n'; dd bs=1 \
             count=4 2>/dev/null | od -An -tx1; printf 'RAW_DONE\\n'"
                .into(),
        ],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 5_000,
        initial_data_credit: 256 * 1024,
        tty: true,
        cols: 80,
        rows: 24,
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 950, req.encode().unwrap()).unwrap());

    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for READY; got: {:?}",
            String::from_utf8_lossy(&out)
        );
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            assert_eq!(df.header.msg_type, MsgType::ExecStdout);
            out.extend_from_slice(&df.payload);
            if String::from_utf8_lossy(&out).contains("READY") {
                break;
            }
        }
    }

    h.send_ctrl(
        &Frame::new(
            MsgType::PtyResize,
            FLAG_NONE,
            1,
            950,
            PtyResize {
                exec_id: 950,
                cols: 111,
                rows: 37,
            }
            .encode(),
        )
        .unwrap(),
    );
    h.send_ctrl(
        &Frame::new(
            MsgType::Ping,
            FLAG_NONE,
            1,
            951,
            Ping { nonce: 77 }.encode(),
        )
        .unwrap(),
    );
    let pong = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(pong.header.msg_type, MsgType::Pong);
    assert_eq!(Pong::decode(&pong.payload).unwrap().nonce, 77);

    h.send_data(
        &Frame::new(
            MsgType::ExecStdin,
            FLAG_NONE,
            1,
            950,
            ExecStdin {
                exec_id: 950,
                data: vec![b'a', 0x04, b'b', b'\n'],
                eof: false,
            }
            .encode()
            .unwrap(),
        )
        .unwrap(),
    );

    let exit_frame = h.recv_ctrl(Duration::from_secs(3));
    assert_eq!(exit_frame.header.msg_type, MsgType::ExecExit);
    assert_eq!(ExecExit::decode(&exit_frame.payload).unwrap().exit_code, 0);

    let mut out_eof = false;
    let mut err_eof = false;
    let drain_deadline = Instant::now() + Duration::from_secs(2);
    while !(out_eof && err_eof) && Instant::now() < drain_deadline {
        if let Some(df) = h.try_recv_data(Duration::from_millis(50)) {
            match df.header.msg_type {
                MsgType::ExecStdout => {
                    out.extend_from_slice(&df.payload);
                    if df.header.is_eof() {
                        out_eof = true;
                    }
                }
                MsgType::ExecStderr => {
                    if df.header.is_eof() {
                        err_eof = true;
                    }
                }
                other => panic!("unexpected data frame: {other:?}"),
            }
        }
    }
    assert!(out_eof && err_eof);
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("GOT_WINCH:37 111"), "missing winch: {text:?}");
    assert!(
        text.contains("61 04 62 0a"),
        "missing raw 0x04 hex: {text:?}"
    );
    assert!(text.contains("RAW_DONE"), "missing RAW_DONE: {text:?}");
}

#[test]
fn exec_stdin_overflow_reports_resource_exhausted_instead_of_hanging() {
    let mut h = TestHarness::spawn("stdin-overflow");

    let req = ExecStart {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "sleep 5; cat >/dev/null".into(),
        ],
        cwd: String::new(),
        env: vec![],
        timeout_ms: 10_000,
        initial_data_credit: 65_536,
        ..Default::default()
    };
    h.send_ctrl(&Frame::new(MsgType::ExecStart, FLAG_NONE, 1, 960, req.encode().unwrap()).unwrap());

    h.send_ctrl(&Frame::new(MsgType::Ping, FLAG_NONE, 1, 961, Ping { nonce: 7 }.encode()).unwrap());
    assert_eq!(
        h.recv_ctrl(Duration::from_secs(2)).header.msg_type,
        MsgType::Pong
    );

    let chunk = vec![0x42u8; 200 * 1024];
    for i in 0..6 {
        h.send_data(
            &Frame::new(
                MsgType::ExecStdin,
                if i == 5 { FLAG_EOF } else { FLAG_NONE },
                1,
                960,
                ExecStdin {
                    exec_id: 960,
                    data: chunk.clone(),
                    eof: i == 5,
                }
                .encode()
                .unwrap(),
            )
            .unwrap(),
        );
    }

    let err_frame = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(err_frame.header.msg_type, MsgType::Error);
    assert_eq!(err_frame.header.req_id, 960);
    let err = ErrorPayload::decode(&err_frame.payload).unwrap();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);

    h.send_ctrl(
        &Frame::new(
            MsgType::ExecCancel,
            FLAG_NONE,
            1,
            960,
            ExecCancel {
                signal: libc::SIGKILL,
                reason: CancelReason::UserCancelled,
            }
            .encode(),
        )
        .unwrap(),
    );
    let exit = h.recv_ctrl(Duration::from_secs(2));
    assert_eq!(exit.header.msg_type, MsgType::ExecExit);
}

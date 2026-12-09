#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_daemon::baseline::{CheckpointRecord, now_unix_ms};
use pumice_daemon::config::{CliArgs, DaemonConfig, resolve_assets_dir, resolve_vmm_bin};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::doctor::{check_kvm_available, verify_assets};
use pumice_daemon::proxy_manager::{
    DEFAULT_MITM_CA_GUEST_PATH, DEFAULT_PROXY_BIND_ADDR, MITM_CA_ENV_KEYS, ProxyManager,
};
use pumice_daemon::sandbox::SandboxManager;
use pumice_daemon::server::DaemonServer;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CloneDiskRequest, ClosePtySessionRequest, CreateCheckpointRequest, CreateDiskRequest,
    CreateSandboxRequest, DeleteDiskRequest, ForkSandboxRequest, GetCapabilitiesRequest,
    GetDiskRequest, GetSandboxRequest, ListDisksRequest, ListPtySessionsRequest, NetworkConfig,
    PersistentDiskConfig, ProxyUpstreamTlsMode, PtyConfig, PtyResizeRequest, PtySessionState,
    RemoveCheckpointRequest, RemoveSandboxRequest, RollbackDiskRequest, RollbackSandboxRequest,
    RunCommandRequest, RunInteractiveRequest, SandboxState, SecretPlaceholderConfig,
    SnapshotDiskRequest, run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    ExecExit, ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame, MsgType, PtyResize,
};
use pumice_proxy::{
    PrivateIpPolicy, ProxyLimits, RootTrustPolicy, StaticResolver, UpstreamTlsConfig,
};
use tempfile::{NamedTempFile, TempDir};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

async fn connect_channel(sock: &Path) -> Channel {
    let sock_path = sock.to_path_buf();
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let p = sock_path.clone();
            async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
        }))
        .await
        .unwrap()
}

fn make_config(tmp: &TempDir) -> DaemonConfig {
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--state-dir",
        state.to_str().unwrap(),
        "--assets-dir",
        assets.to_str().unwrap(),
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ]);
    DaemonConfig::from_cli(cli)
}

fn binary_supports_pumice_apis(bin: &Path) -> bool {
    let Ok(bytes) = fs::read(bin) else {
        return false;
    };
    bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
}

fn require_kvm_prereqs(test_name: &str) -> Option<(PathBuf, PathBuf)> {
    if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
        eprintln!("skipping {test_name}: /dev/kvm unavailable ({err})");
        return None;
    }
    let assets_dir = resolve_assets_dir(None);
    if let Err(err) = verify_assets(&assets_dir) {
        eprintln!("skipping {test_name}: assets unavailable ({err})");
        return None;
    }
    let Some(fc_bin) = resolve_vmm_bin(None) else {
        eprintln!("skipping {test_name}: firecracker binary unavailable");
        return None;
    };
    if !binary_supports_pumice_apis(&fc_bin) {
        eprintln!("skipping {test_name}: firecracker binary lacks pumice APIs");
        return None;
    }
    Some((assets_dir, fc_bin))
}

async fn run_command_collect(
    client: &mut SandboxServiceClient<Channel>,
    req: RunCommandRequest,
) -> (String, String, i32) {
    let mut stream = client.run_command(req).await.unwrap().into_inner();
    let mut stdout = String::new();
    let mut stderr = String::new();
    let mut exit_code = None;
    while let Some(ev) = stream.next().await {
        match ev.unwrap().event {
            Some(run_command_event::Event::Stdout(b)) => {
                stdout.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Stderr(b)) => {
                stderr.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                exit_code = Some(ex.exit_code);
            }
            None => {}
        }
    }
    (stdout, stderr, exit_code.expect("missing CommandExit"))
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn generate_test_ca_and_leaf(dir: &Path, hostname: &str) -> (String, PathBuf, PathBuf) {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let leaf_key = dir.join("leaf.key");
    let leaf_csr = dir.join("leaf.csr");
    let leaf_crt = dir.join("leaf.crt");
    let ext_cfg = dir.join("leaf_ext.cnf");

    let run_openssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl invocation failed");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=Pumice Test Upstream CA",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
    ]);

    fs::write(
        &ext_cfg,
        format!(
            concat!(
                "basicConstraints=CA:FALSE\n",
                "keyUsage=digitalSignature,keyEncipherment\n",
                "extendedKeyUsage=serverAuth\n",
                "subjectAltName=DNS:{}\n",
            ),
            hostname
        ),
    )
    .unwrap();

    run_openssl(&[
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        &format!("/CN={hostname}"),
        "-keyout",
        leaf_key.to_str().unwrap(),
        "-out",
        leaf_csr.to_str().unwrap(),
    ]);

    run_openssl(&[
        "x509",
        "-req",
        "-in",
        leaf_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        leaf_crt.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext_cfg.to_str().unwrap(),
    ]);

    let ca_pem = fs::read_to_string(&ca_crt).unwrap();
    (ca_pem, leaf_crt, leaf_key)
}

fn spawn_loopback_tls_server(
    leaf_crt: &Path,
    leaf_key: &Path,
    log_path: &Path,
) -> (u16, ChildGuard) {
    let script = r#"
import http.server, ssl, sys, json

cert_file, key_file, log_file = sys.argv[1], sys.argv[2], sys.argv[3]

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        auth = self.headers.get("Authorization", "")
        with open(log_file, "a") as f:
            f.write(json.dumps({"path": self.path, "auth": auth}) + "\n")
            f.flush()
        if self.path.startswith("/repo.git/info/refs"):
            payload = b"001e# service=git-upload-pack\n00000000"
            self.send_response(200)
            self.send_header("Content-Type", "application/x-git-upload-pack-advertisement")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        else:
            body = f"tls_echo_auth={auth}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
print(httpd.server_address[1], flush=True)
httpd.serve_forever()
"#;

    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(leaf_crt)
        .arg(leaf_key)
        .arg(log_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn python3 loopback TLS server");

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let port: u16 = line.trim().parse().expect("expected python TLS port");
    (port, ChildGuard(child))
}

#[tokio::test]
async fn grpc_disk_lifecycle_validation_and_rollback_guard() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();
    let mgr = SandboxManager::new(cfg).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock_path).await);

    let caps = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await
        .unwrap()
        .into_inner()
        .capabilities
        .unwrap();
    assert!(caps.interactive_pty);

    assert_eq!(
        client
            .create_disk(CreateDiskRequest {
                id: "../bad".into(),
                size_bytes: 8 * 1024 * 1024,
                label: String::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .create_disk(CreateDiskRequest {
                id: "good-id".into(),
                size_bytes: 0,
                label: String::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .get_disk(GetDiskRequest {
                disk_id: "missing".into(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    let d1 = client
        .create_disk(CreateDiskRequest {
            id: "disk-alpha".into(),
            size_bytes: 16 * 1024 * 1024,
            label: "alpha".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .disk
        .unwrap();
    assert_eq!(d1.id, "disk-alpha");
    assert_eq!(d1.label, "alpha");
    assert_eq!(d1.logical_bytes, 16 * 1024 * 1024);
    assert!(d1.attached_sandbox_id.is_empty());

    let snap = client
        .snapshot_disk(SnapshotDiskRequest {
            disk_id: "disk-alpha".into(),
            snapshot_id: "s1".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(snap.snapshot_id, "s1");

    let got = client
        .get_disk(GetDiskRequest {
            disk_id: "disk-alpha".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .disk
        .unwrap();
    assert_eq!(got.snapshots, vec!["s1"]);

    let cloned_from_snap = client
        .clone_disk(CloneDiskRequest {
            source_disk_id: "disk-alpha".into(),
            source_snapshot_id: "s1".into(),
            new_disk_id: "disk-beta".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .disk
        .unwrap();
    assert_eq!(cloned_from_snap.id, "disk-beta");

    let listed = client
        .list_disks(ListDisksRequest {})
        .await
        .unwrap()
        .into_inner()
        .disks;
    let listed_ids: Vec<&str> = listed.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(listed_ids, vec!["disk-alpha", "disk-beta"]);

    let rolled = client
        .rollback_disk(RollbackDiskRequest {
            disk_id: "disk-alpha".into(),
            snapshot_id: "s1".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .disk
        .unwrap();
    assert_eq!(rolled.id, "disk-alpha");

    let (snap_p, mem_p) = mgr
        .checkpoints()
        .prepare_checkpoint_paths("cp-disk-test")
        .unwrap();
    fs::write(&snap_p, b"s").unwrap();
    fs::write(&mem_p, b"m").unwrap();
    mgr.checkpoints()
        .insert(CheckpointRecord {
            id: "cp-disk-test".into(),
            name: "disk-test".into(),
            source_sandbox_id: "sb-src".into(),
            parent_checkpoint_id: String::new(),
            depth: 0,
            vcpu_count: 1,
            mem_size_mib: 256,
            memory_file_bytes: 1,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::new(),
            asset_version: "v1".into(),
            manifest_digest: "d".into(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: false,
            has_data_drive: false,
            data_drive_read_only: false,
            warm_spec_hash: None,
            snapshot_path: snap_p,
            mem_file_path: mem_p,
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        })
        .unwrap();

    let fork_err = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: "cp-disk-test".into(),
            disk: Some(PersistentDiskConfig {
                disk_id: "disk-alpha".into(),
                mount_path: "/data".into(),
                read_only: false,
                cache_key: String::new(),
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(fork_err.code(), Code::FailedPrecondition);

    client
        .delete_disk(DeleteDiskRequest {
            disk_id: "disk-alpha".into(),
        })
        .await
        .unwrap();
    client
        .delete_disk(DeleteDiskRequest {
            disk_id: "disk-beta".into(),
        })
        .await
        .unwrap();
    assert!(
        client
            .list_disks(ListDisksRequest {})
            .await
            .unwrap()
            .into_inner()
            .disks
            .is_empty()
    );

    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn grpc_run_interactive_validation_pty_env_and_disconnect_abort() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tmp = TempDir::new().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();
    let mgr = SandboxManager::new(cfg).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock_path).await);

    let ctrl_sock = tmp.path().join("ctrl.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();

    let (got_start_tx, got_start_rx) = tokio::sync::oneshot::channel::<ExecStart>();
    let (got_resize_tx, got_resize_rx) = tokio::sync::oneshot::channel::<PtyResize>();
    let (got_stdin_tx, got_stdin_rx) = tokio::sync::oneshot::channel::<ExecStdin>();
    let (got_cancel_tx, got_cancel_rx) = tokio::sync::oneshot::channel::<u64>();

    let mock_agent = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp_buf = [0u8; 4096];
        let mut start_tx = Some(got_start_tx);
        let mut resize_tx = Some(got_resize_tx);
        let mut stdin_tx = Some(got_stdin_tx);
        let mut cancel_tx = Some(got_cancel_tx);

        loop {
            while let Some((frame, consumed)) = Frame::decode_stream(&buf).unwrap() {
                buf.drain(..consumed);
                match frame.header.msg_type {
                    MsgType::ExecStart => {
                        let start = ExecStart::decode(&frame.payload).unwrap();
                        if let Some(tx) = start_tx.take() {
                            let _ = tx.send(start);
                        }
                        let out = Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            0,
                            frame.header.req_id,
                            b"ready\n".to_vec(),
                        )
                        .unwrap()
                        .encode()
                        .unwrap();
                        let _ = stream.write_all(&out).await;
                    }
                    MsgType::PtyResize => {
                        let r = PtyResize::decode(&frame.payload).unwrap();
                        if let Some(tx) = resize_tx.take() {
                            let _ = tx.send(r);
                        }
                    }
                    MsgType::ExecStdin => {
                        let s = ExecStdin::decode(&frame.payload).unwrap();
                        if let Some(tx) = stdin_tx.take() {
                            let _ = tx.send(s);
                        }
                    }
                    MsgType::ExecCancel => {
                        if let Some(tx) = cancel_tx.take() {
                            let _ = tx.send(frame.header.req_id);
                        }
                        let out_eof = Frame::new(
                            MsgType::ExecStdout,
                            FLAG_EOF,
                            0,
                            frame.header.req_id,
                            Vec::new(),
                        )
                        .unwrap()
                        .encode()
                        .unwrap();
                        let err_eof = Frame::new(
                            MsgType::ExecStderr,
                            FLAG_EOF,
                            0,
                            frame.header.req_id,
                            Vec::new(),
                        )
                        .unwrap()
                        .encode()
                        .unwrap();
                        let exit = Frame::new(
                            MsgType::ExecExit,
                            FLAG_NONE,
                            0,
                            frame.header.req_id,
                            ExecExit {
                                exit_code: -1,
                                signal: 9,
                                status: ExecExitStatus::Cancelled,
                                duration_ms: 1,
                                error_message: String::new(),
                            }
                            .encode()
                            .unwrap(),
                        )
                        .unwrap()
                        .encode()
                        .unwrap();
                        let _ = stream.write_all(&out_eof).await;
                        let _ = stream.write_all(&err_eof).await;
                        let _ = stream.write_all(&exit).await;
                        return;
                    }
                    _ => {}
                }
            }
            let n = stream.read(&mut tmp_buf).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp_buf[..n]);
        }
    });

    let client_stream = UnixStream::connect(&ctrl_sock).await.unwrap();
    let console = Arc::new(ConsoleClient::from_stream(client_stream, 0));
    mgr.register_managed_sandbox("sb-pty-mock".into(), String::new(), None, Some(console))
        .unwrap();

    let err_empty = client
        .run_interactive(tokio_stream::empty::<RunInteractiveRequest>())
        .await
        .unwrap_err();
    assert_eq!(err_empty.code(), Code::InvalidArgument);

    let err_non_start = client
        .run_interactive(tokio_stream::once(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Stdin(b"hi".to_vec())),
        }))
        .await
        .unwrap_err();
    assert_eq!(err_non_start.code(), Code::InvalidArgument);

    let (tx, rx) = mpsc::channel::<RunInteractiveRequest>(16);
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: "sb-pty-mock".into(),
            argv: vec!["/bin/sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                cols: 120,
                rows: 40,
                term: "vt100".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let mut out_stream = client
        .run_interactive(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    let start_seen = got_start_rx.await.unwrap();
    assert!(start_seen.tty);
    assert_eq!(start_seen.cols, 120);
    assert_eq!(start_seen.rows, 40);
    assert!(
        start_seen
            .env
            .iter()
            .any(|(k, v)| k == "TERM" && v == "vt100"),
        "expected TERM=vt100 in {:?}",
        start_seen.env
    );

    let first_ev = out_stream.next().await.unwrap().unwrap();
    assert!(matches!(
        first_ev.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"ready\n"
    ));

    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
            cols: 132,
            rows: 43,
        })),
    })
    .await
    .unwrap();
    let resize_seen = got_resize_rx.await.unwrap();
    assert_eq!(resize_seen.cols, 132);
    assert_eq!(resize_seen.rows, 43);

    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(b"hello\n".to_vec())),
    })
    .await
    .unwrap();
    let stdin_seen = got_stdin_rx.await.unwrap();
    assert_eq!(stdin_seen.data, b"hello\n");
    assert!(!stdin_seen.eof);

    drop(out_stream);
    drop(tx);
    let cancelled_req = tokio::time::timeout(Duration::from_secs(3), got_cancel_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cancelled_req, 1);

    mock_agent.await.unwrap();
    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn live_kvm_e2e_tls_mode1_and_mode2_mitm() {
    let Some((assets_dir, fc_bin)) = require_kvm_prereqs("live_kvm_e2e_tls_mode1_and_mode2_mitm")
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let (test_ca_pem, leaf_crt, leaf_key) = generate_test_ca_and_leaf(tmp.path(), "tls.local.test");
    let log_path = tmp.path().join("upstream_requests.jsonl");
    let (upstream_port, _upstream_guard) =
        spawn_loopback_tls_server(&leaf_crt, &leaf_key, &log_path);

    let mut tls_builder = UpstreamTlsConfig::builder();
    tls_builder
        .root_policy(RootTrustPolicy::CustomOnly)
        .add_custom_ca_pem(test_ca_pem.as_bytes())
        .unwrap();
    let upstream_tls = tls_builder.build().unwrap();

    let mut static_resolver = StaticResolver::new();
    static_resolver.insert("tls.local.test", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let resolver = Arc::new(static_resolver);

    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--vmm-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let proxies = Arc::new(
        ProxyManager::with_options(
            DEFAULT_PROXY_BIND_ADDR,
            None,
            PrivateIpPolicy::AllowLoopbackOnly,
            ProxyLimits::default(),
            resolver,
        )
        .with_upstream_tls(upstream_tls),
    );
    let mgr = SandboxManager::with_proxy_manager(DaemonConfig::from_cli(cli), proxies).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

    let real_secret = "sk-live-tls-mitm-secret-998877";
    let mut secret_file = NamedTempFile::new().unwrap();
    writeln!(secret_file, "{real_secret}").unwrap();

    let sb_mode1 = client
        .create_sandbox(CreateSandboxRequest {
            name: "tls-mode1".into(),
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec![
                    format!("tls.local.test:{upstream_port}"),
                    "tls.local.test:80".into(),
                ],
                upstream_tls_mode: ProxyUpstreamTlsMode::MatchedHosts as i32,
                upstream_tls_hosts: vec![format!("tls.local.test:{upstream_port}")],
                secrets: vec![SecretPlaceholderConfig {
                    name: "OPENAI_API_KEY".into(),
                    allowed_hosts: vec!["tls.local.test".into()],
                    host_file_path: secret_file.path().to_string_lossy().into_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let net1 = sb_mode1.network.unwrap();
    assert!(!net1.mitm_enabled);
    assert!(net1.mitm_ca_cert_pem.is_empty());
    let placeholder1 = net1.secret_placeholders["OPENAI_API_KEY"].clone();

    let (out1, err1, code1) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb_mode1.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'GET http://tls.local.test/v1/chat HTTP/1.1\\r\\nHost: \
                 tls.local.test\\r\\nAuthorization: Bearer %s\\r\\nConnection: close\\r\\n\\r\\n' \
                 \"$OPENAI_API_KEY\" | nc 127.0.0.1 3128"
                    .into(),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code1, 0, "mode1 out={out1} err={err1}");
    assert!(out1.contains("HTTP/1.1 200"), "mode1 out={out1}");
    assert!(out1.contains(&placeholder1), "mode1 out={out1}");
    assert!(!out1.contains(real_secret), "real secret leaked to guest!");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_mode1.id,
            force: false,
        })
        .await
        .unwrap();

    let custom_ca_path = "/etc/pumice/custom-mitm-ca.pem";
    let sb_mode2 = client
        .create_sandbox(CreateSandboxRequest {
            name: "tls-mode2-mitm".into(),
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec![format!("tls.local.test:{upstream_port}")],
                enable_mitm: true,
                mitm_hosts: vec![format!("tls.local.test:{upstream_port}")],
                mitm_ca_guest_path: custom_ca_path.into(),
                secrets: vec![SecretPlaceholderConfig {
                    name: "OPENAI_API_KEY".into(),
                    allowed_hosts: vec!["tls.local.test".into()],
                    host_file_path: secret_file.path().to_string_lossy().into_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let net2 = sb_mode2.network.unwrap();
    assert!(net2.mitm_enabled);
    assert_eq!(net2.mitm_ca_guest_path, custom_ca_path);
    assert_eq!(
        net2.mitm_hosts,
        vec![format!("tls.local.test:{upstream_port}")]
    );
    assert!(net2.mitm_ca_cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(!net2.mitm_ca_cert_pem.contains("PRIVATE KEY"));
    let placeholder2 = net2.secret_placeholders["OPENAI_API_KEY"].clone();

    let mitm_script = format!(
        "set -eu\n\
         echo SSL=$SSL_CERT_FILE\n\
         echo REQ=$REQUESTS_CA_BUNDLE\n\
         echo NODE=$NODE_EXTRA_CA_CERTS\n\
         echo CURL=$CURL_CA_BUNDLE\n\
         echo GIT_CA=$GIT_SSL_CAINFO\n\
         echo KEY=$OPENAI_API_KEY\n\
         cat {custom_ca_path}\n\
         git -c http.extraHeader=\"Authorization: Bearer $OPENAI_API_KEY\" ls-remote https://tls.local.test:{upstream_port}/repo.git\n\
         echo GIT_OK=1\n"
    );
    let (out2, err2, code2) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb_mode2.id.clone(),
            argv: vec!["/bin/sh".into(), "-c".into(), mitm_script],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code2, 0, "mode2 out={out2}\nerr={err2}");
    assert!(out2.contains(&format!("SSL={custom_ca_path}")));
    assert!(out2.contains(&format!("REQ={custom_ca_path}")));
    assert!(out2.contains(&format!("NODE={custom_ca_path}")));
    assert!(out2.contains(&format!("CURL={custom_ca_path}")));
    assert!(out2.contains(&format!("GIT_CA={custom_ca_path}")));
    assert!(out2.contains(&format!("KEY={placeholder2}")));
    assert!(out2.contains(net2.mitm_ca_cert_pem.trim()));
    assert!(out2.contains("GIT_OK=1"));
    assert!(!out2.contains(real_secret), "real secret leaked to guest!");

    let upstream_logs = fs::read_to_string(&log_path).unwrap();
    assert!(
        upstream_logs.contains(&format!("Bearer {real_secret}")),
        "upstream never received injected real secret: {upstream_logs}"
    );
    assert!(
        upstream_logs.contains("/repo.git/info/refs?service=git-upload-pack"),
        "upstream never received MITM HTTPS git request: {upstream_logs}"
    );

    let cp = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb_mode2.id.clone(),
            name: "cp-mitm".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    let rec = mgr.checkpoints().get(&cp.id).unwrap();
    for stripped in MITM_CA_ENV_KEYS
        .iter()
        .chain(["HTTP_PROXY", "HTTPS_PROXY", "OPENAI_API_KEY"].iter())
    {
        assert!(
            !rec.default_env.contains_key(*stripped),
            "checkpoint leaked {stripped}"
        );
    }

    let sb_fork_mitm = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: cp.id.clone(),
            name: "fork-mitm-default".into(),
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec![format!("tls.local.test:{upstream_port}")],
                enable_mitm: true,
                mitm_hosts: vec![format!("tls.local.test:{upstream_port}")],
                secrets: vec![SecretPlaceholderConfig {
                    name: "OPENAI_API_KEY".into(),
                    allowed_hosts: vec!["tls.local.test".into()],
                    host_file_path: secret_file.path().to_string_lossy().into_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    let fork_net = sb_fork_mitm.network.unwrap();
    assert_eq!(fork_net.mitm_ca_guest_path, DEFAULT_MITM_CA_GUEST_PATH);
    assert_ne!(fork_net.mitm_ca_cert_pem, net2.mitm_ca_cert_pem);

    let fork_script = format!(
        "set -eu\n\
         test \"$SSL_CERT_FILE\" = '{DEFAULT_MITM_CA_GUEST_PATH}'\n\
         test \"$GIT_SSL_CAINFO\" = '{DEFAULT_MITM_CA_GUEST_PATH}'\n\
         git -c http.extraHeader=\"Authorization: Bearer $OPENAI_API_KEY\" ls-remote https://tls.local.test:{upstream_port}/repo.git\n\
         echo FORK_MITM_OK=1\n"
    );
    let (out_fm, err_fm, code_fm) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb_fork_mitm.id.clone(),
            argv: vec!["/bin/sh".into(), "-c".into(), fork_script],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code_fm, 0, "fork_mitm out={out_fm}\nerr={err_fm}");
    assert!(out_fm.contains("FORK_MITM_OK=1"), "out_fm={out_fm}");
    assert!(!out_fm.contains(real_secret), "real secret leaked on fork!");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_fork_mitm.id,
            force: false,
        })
        .await
        .unwrap();
    let _ = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_mode2.id,
            force: false,
        })
        .await
        .unwrap();
    let _ = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp.id,
            force: false,
            recursive: false,
        })
        .await
        .unwrap();

    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn live_kvm_e2e_cow_persistent_disk() {
    let Some((assets_dir, fc_bin)) = require_kvm_prereqs("live_kvm_e2e_cow_persistent_disk") else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--vmm-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let mgr = SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

    client
        .create_disk(CreateDiskRequest {
            id: "persist-1".into(),
            size_bytes: 16 * 1024 * 1024,
            label: "pdata".into(),
        })
        .await
        .unwrap();

    let sb1 = client
        .create_sandbox(CreateSandboxRequest {
            name: "disk-sb1".into(),
            disk: Some(PersistentDiskConfig {
                disk_id: "persist-1".into(),
                mount_path: "/data".into(),
                read_only: false,
                cache_key: String::new(),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    let dinfo = sb1.disk.unwrap();
    assert_eq!(dinfo.disk_id, "persist-1");
    assert_eq!(dinfo.mount_path, "/data");
    assert_eq!(dinfo.device_path, "/dev/vda");
    assert!(!dinfo.read_only);

    assert_eq!(
        client
            .delete_disk(DeleteDiskRequest {
                disk_id: "persist-1".into(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    let (out1, err1, code1) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb1.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "grep -q ' /data ext4 ' /proc/mounts && echo 'persisted-wave3-v1' > \
                 /data/state.txt && cat /data/state.txt"
                    .into(),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code1, 0, "out={out1} err={err1}");
    assert_eq!(out1.trim(), "persisted-wave3-v1");

    let cp_disk = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb1.id.clone(),
            name: "cp-with-disk".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        mgr.spare_pool()
            .acquire_standby(&cp_disk.id)
            .await
            .is_none(),
        "disk-backed checkpoint must not be preloaded in standby pool without drive_overrides"
    );

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb1.id,
            force: false,
        })
        .await
        .unwrap();

    client
        .snapshot_disk(SnapshotDiskRequest {
            disk_id: "persist-1".into(),
            snapshot_id: "snap-v1".into(),
        })
        .await
        .unwrap();

    let sb2 = client
        .create_sandbox(CreateSandboxRequest {
            name: "disk-sb2".into(),
            disk: Some(PersistentDiskConfig {
                disk_id: "persist-1".into(),
                mount_path: "/data".into(),
                read_only: false,
                cache_key: String::new(),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (out2, err2, code2) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb2.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat /data/state.txt && echo 'mutated-v2' > /data/state.txt".into(),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code2, 0, "out={out2} err={err2}");
    assert_eq!(out2.trim(), "persisted-wave3-v1");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb2.id,
            force: false,
        })
        .await
        .unwrap();

    client
        .rollback_disk(RollbackDiskRequest {
            disk_id: "persist-1".into(),
            snapshot_id: "snap-v1".into(),
        })
        .await
        .unwrap();

    client
        .clone_disk(CloneDiskRequest {
            source_disk_id: "persist-1".into(),
            source_snapshot_id: "snap-v1".into(),
            new_disk_id: "persist-fork".into(),
        })
        .await
        .unwrap();
    let sb_fork = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: cp_disk.id.clone(),
            disk: Some(PersistentDiskConfig {
                disk_id: "persist-fork".into(),
                mount_path: "/data".into(),
                read_only: false,
                cache_key: String::new(),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (out_f, err_f, code_f) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb_fork.id.clone(),
            argv: vec!["/bin/cat".into(), "/data/state.txt".into()],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code_f, 0, "out={out_f} err={err_f}");
    assert_eq!(out_f.trim(), "persisted-wave3-v1");

    let rb_err = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: sb_fork.id.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(rb_err.code(), Code::FailedPrecondition);

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_fork.id,
            force: false,
        })
        .await
        .unwrap();

    let sb3 = client
        .create_sandbox(CreateSandboxRequest {
            name: "disk-sb3-ro".into(),
            disk: Some(PersistentDiskConfig {
                disk_id: "persist-1".into(),
                mount_path: "/mnt/ro".into(),
                read_only: true,
                cache_key: String::new(),
            }),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (out3, err3, code3) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb3.id.clone(),
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat /mnt/ro/state.txt; if echo fail > /mnt/ro/w 2>/dev/null; then echo WRITABLE; \
                 else echo READONLY_OK; fi"
                    .into(),
            ],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(code3, 0, "out={out3} err={err3}");
    assert!(out3.contains("persisted-wave3-v1"), "out={out3}");
    assert!(out3.contains("READONLY_OK"), "out={out3}");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb3.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp_disk.id,
            force: false,
            recursive: false,
        })
        .await
        .unwrap();
    client
        .delete_disk(DeleteDiskRequest {
            disk_id: "persist-1".into(),
        })
        .await
        .unwrap();
    client
        .delete_disk(DeleteDiskRequest {
            disk_id: "persist-fork".into(),
        })
        .await
        .unwrap();

    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn live_kvm_e2e_interactive_pty() {
    let Some((assets_dir, fc_bin)) = require_kvm_prereqs("live_kvm_e2e_interactive_pty") else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--vmm-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let mgr = SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

    let sb = client
        .create_sandbox(CreateSandboxRequest {
            name: "pty-e2e".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (tx, rx) = mpsc::channel::<RunInteractiveRequest>(32);
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sb.id.clone(),
            argv: vec!["/bin/sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let mut events = client
        .run_interactive(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"tty; [ -t 0 ] && echo IS_TTY=1; echo TERM=$TERM; stty size; echo MARKER'_'1\n"
                .to_vec(),
        )),
    })
    .await
    .unwrap();

    let mut out1 = String::new();
    while !out1.contains("MARKER_1") {
        let ev = tokio::time::timeout(Duration::from_secs(5), events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            out1.push_str(&String::from_utf8_lossy(&b));
        }
    }
    assert!(out1.contains("/dev/pts/"), "out1={out1}");
    assert!(out1.contains("IS_TTY=1"), "out1={out1}");
    assert!(out1.contains("TERM=xterm-256color"), "out1={out1}");
    assert!(out1.contains("24 80"), "out1={out1}");

    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
            cols: 132,
            rows: 43,
        })),
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"stty size; exit 0\n".to_vec(),
        )),
    })
    .await
    .unwrap();
    tx.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::StdinEof(true)),
    })
    .await
    .unwrap();

    let mut out2 = String::new();
    let mut exit_code = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), events.next())
        .await
        .unwrap()
    {
        match ev.unwrap().event {
            Some(run_command_event::Event::Stdout(b)) => {
                out2.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                exit_code = Some(ex.exit_code);
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0), "out2={out2}");
    assert!(out2.contains("43 132"), "expected 43 132 in out2={out2}");

    let (tx_raw, rx_raw) = mpsc::channel::<RunInteractiveRequest>(16);
    tx_raw
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "stty raw -echo && echo RAW_READY && dd bs=1 count=5 2>/dev/null | od -An \
                     -tx1 | tr -d ' \\n' && printf ':DONE\\n'"
                        .into(),
                ],
                pty: Some(PtyConfig {
                    enabled: true,
                    cols: 80,
                    rows: 24,
                    term: String::new(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();

    let mut raw_events = client
        .run_interactive(ReceiverStream::new(rx_raw))
        .await
        .unwrap()
        .into_inner();

    let mut raw_buf = String::new();
    while !raw_buf.contains("RAW_READY") {
        let ev = tokio::time::timeout(Duration::from_secs(5), raw_events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            raw_buf.push_str(&String::from_utf8_lossy(&b));
        }
    }

    tx_raw
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Stdin(
                b"a\x03b\x04c".to_vec(),
            )),
        })
        .await
        .unwrap();

    let mut raw_exit = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), raw_events.next())
        .await
        .unwrap()
    {
        match ev.unwrap().event {
            Some(run_command_event::Event::Stdout(b)) => {
                raw_buf.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                raw_exit = Some(ex.exit_code);
            }
            _ => {}
        }
    }
    assert_eq!(raw_exit, Some(0), "raw_buf={raw_buf}");
    assert!(
        raw_buf.contains("6103620463:DONE"),
        "expected hex 6103620463:DONE in raw_buf={raw_buf}"
    );

    let cp_pty = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb.id.clone(),
            name: "cp-pty".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();

    let sb_fork = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: cp_pty.id.clone(),
            name: "pty-rollback-fork".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (tx_rb, rx_rb) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_rb
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec!["/bin/sh".into(), "-c".into(), "echo READY_RB && cat".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    cols: 80,
                    rows: 24,
                    term: String::new(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut rb_events = client
        .run_interactive(ReceiverStream::new(rx_rb))
        .await
        .unwrap()
        .into_inner();
    let mut rb_buf = String::new();
    while !rb_buf.contains("READY_RB") {
        let ev = tokio::time::timeout(Duration::from_secs(5), rb_events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            rb_buf.push_str(&String::from_utf8_lossy(&b));
        }
    }

    let rb_resp = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: sb_fork.id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rb_resp.epoch_id > sb_fork.epoch_id);

    let mut saw_aborted = false;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(5), rb_events.next())
        .await
        .unwrap()
    {
        if let Err(status) = item {
            assert_eq!(status.code(), Code::Aborted);
            saw_aborted = true;
            break;
        }
    }
    assert!(
        saw_aborted,
        "RunInteractive should receive Aborted on RollbackSandbox"
    );

    let (tx_after, rx_after) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_after
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec!["/bin/sh".into(), "-c".into(), "echo AFTER_RB_OK".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    cols: 80,
                    rows: 24,
                    term: String::new(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    drop(tx_after);
    let mut after_events = client
        .run_interactive(ReceiverStream::new(rx_after))
        .await
        .unwrap()
        .into_inner();
    let mut after_buf = String::new();
    let mut after_exit = None;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(5), after_events.next())
        .await
        .unwrap()
    {
        match item.unwrap().event {
            Some(run_command_event::Event::Stdout(b)) => {
                after_buf.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => after_exit = Some(ex.exit_code),
            _ => {}
        }
    }
    assert_eq!(after_exit, Some(0));
    assert!(after_buf.contains("AFTER_RB_OK"), "after_buf={after_buf}");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_fork.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp_pty.id,
            force: false,
            recursive: false,
        })
        .await
        .unwrap();

    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn grpc_named_pty_session_validation_detach_reattach_and_close() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_config(&tmp);
    let sock = cfg.socket_path.clone();
    let spawned = DaemonServer::spawn_with_shutdown(cfg).unwrap();
    let mgr = Arc::clone(&spawned.manager);
    let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

    let console_sock = tmp.path().join("mock-named-pty.sock");
    let listener = UnixListener::bind(&console_sock).unwrap();

    let (got_stdin_tx, mut got_stdin_rx) = mpsc::channel::<Vec<u8>>(16);
    let (got_cancel_tx, got_cancel_rx) = tokio::sync::oneshot::channel::<u64>();
    let mock_agent = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp_buf = [0u8; 4096];
        let mut req_id_opt = None;
        let mut epoch_opt = None;
        let mut cancel_tx = Some(got_cancel_tx);

        loop {
            while let Some((frame, consumed)) = Frame::decode_stream(&buf).unwrap() {
                buf.drain(..consumed);
                match frame.header.msg_type {
                    MsgType::ExecStart => {
                        let start = ExecStart::decode(&frame.payload).unwrap();
                        assert!(start.tty);
                        assert_eq!(start.timeout_ms, 0);
                        req_id_opt = Some(frame.header.req_id);
                        epoch_opt = Some(frame.header.epoch_id);
                        let out = Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            frame.header.epoch_id,
                            frame.header.req_id,
                            b"BEFORE_DETACH\n".to_vec(),
                        )
                        .unwrap()
                        .encode()
                        .unwrap();
                        tokio::io::AsyncWriteExt::write_all(&mut stream, &out)
                            .await
                            .unwrap();
                    }
                    MsgType::ExecStdin => {
                        let stdin = ExecStdin::decode(&frame.payload).unwrap();
                        let _ = got_stdin_tx.send(stdin.data.clone()).await;
                        if let (Some(req_id), Some(epoch_id)) = (req_id_opt, epoch_opt) {
                            let echo = Frame::new(
                                MsgType::ExecStdout,
                                FLAG_NONE,
                                epoch_id,
                                req_id,
                                stdin.data,
                            )
                            .unwrap()
                            .encode()
                            .unwrap();
                            tokio::io::AsyncWriteExt::write_all(&mut stream, &echo)
                                .await
                                .unwrap();
                        }
                    }
                    MsgType::ExecCancel => {
                        if let Some(tx) = cancel_tx.take() {
                            let _ = tx.send(frame.header.req_id);
                        }
                        if let (Some(req_id), Some(epoch_id)) = (req_id_opt, epoch_opt) {
                            let eof_out = Frame::new(
                                MsgType::ExecStdout,
                                FLAG_EOF,
                                epoch_id,
                                req_id,
                                Vec::new(),
                            )
                            .unwrap()
                            .encode()
                            .unwrap();
                            let eof_err = Frame::new(
                                MsgType::ExecStderr,
                                FLAG_EOF,
                                epoch_id,
                                req_id,
                                Vec::new(),
                            )
                            .unwrap()
                            .encode()
                            .unwrap();
                            let exit = Frame::new(
                                MsgType::ExecExit,
                                FLAG_NONE,
                                epoch_id,
                                req_id,
                                ExecExit {
                                    exit_code: -1,
                                    signal: libc::SIGKILL,
                                    status: ExecExitStatus::Cancelled,
                                    duration_ms: 5,
                                    error_message: String::new(),
                                }
                                .encode()
                                .unwrap(),
                            )
                            .unwrap()
                            .encode()
                            .unwrap();
                            let _ = tokio::io::AsyncWriteExt::write_all(
                                &mut stream,
                                &[eof_out, eof_err, exit].concat(),
                            )
                            .await;
                        }
                    }
                    _ => {}
                }
            }
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut tmp_buf)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp_buf[..n]);
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&console_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox(
        "sb-named-pty".into(),
        String::new(),
        None,
        Some(Arc::clone(&console)),
    )
    .unwrap();

    for bad_id in ["../evil", "bad space", "a/b", &"x".repeat(65)] {
        let err = client
            .run_interactive(tokio_stream::once(RunInteractiveRequest {
                input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                    sandbox_id: "sb-named-pty".into(),
                    argv: vec!["/bin/sh".into()],
                    pty: Some(PtyConfig {
                        enabled: true,
                        session_id: bad_id.into(),
                        detach_on_disconnect: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument, "bad_id={bad_id}");
    }

    let err_no_sid = client
        .run_interactive(tokio_stream::once(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-named-pty".into(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }))
        .await
        .unwrap_err();
    assert_eq!(err_no_sid.code(), Code::InvalidArgument);

    let err_non_interactive = client
        .run_command(RunCommandRequest {
            sandbox_id: "sb-named-pty".into(),
            argv: vec!["/bin/sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                session_id: "dev".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err_non_interactive.code(), Code::InvalidArgument);

    let err_missing = client
        .run_interactive(tokio_stream::once(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-named-pty".into(),
                argv: Vec::new(),
                pty: Some(PtyConfig {
                    enabled: true,
                    session_id: "missing".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })),
        }))
        .await
        .unwrap_err();
    assert_eq!(err_missing.code(), Code::NotFound);

    let (tx1, rx1) = mpsc::channel::<RunInteractiveRequest>(8);
    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: "sb-named-pty".into(),
            argv: vec!["/bin/sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                session_id: "dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 0,
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut ev1 = client
        .run_interactive(ReceiverStream::new(rx1))
        .await
        .unwrap()
        .into_inner();
    let first = ev1.next().await.unwrap().unwrap();
    assert!(matches!(
        first.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"BEFORE_DETACH\n"
    ));

    drop(ev1);
    drop(tx1);

    let mut detached_ok = false;
    for _ in 0..40 {
        let sess = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: "sb-named-pty".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions;
        if sess.len() == 1 && sess[0].state == PtySessionState::Detached as i32 {
            detached_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(detached_ok, "session never transitioned to Detached");
    assert_eq!(
        client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: "sb-named-pty".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap()
            .state,
        SandboxState::Ready as i32
    );

    let (tx2, rx2) = mpsc::channel::<RunInteractiveRequest>(8);
    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: "sb-named-pty".into(),
            argv: Vec::new(),
            pty: Some(PtyConfig {
                enabled: true,
                session_id: "dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 6,
                ..Default::default()
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut ev2 = client
        .run_interactive(ReceiverStream::new(rx2))
        .await
        .unwrap()
        .into_inner();
    let replay_ev = ev2.next().await.unwrap().unwrap();
    assert!(matches!(
        replay_ev.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"ETACH\n"
    ));

    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(b"LIVE_OK\n".to_vec())),
    })
    .await
    .unwrap();
    assert_eq!(got_stdin_rx.recv().await.unwrap(), b"LIVE_OK\n");
    let live_ev = ev2.next().await.unwrap().unwrap();
    assert!(matches!(
        live_ev.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"LIVE_OK\n"
    ));

    let (tx3, rx3) = mpsc::channel::<RunInteractiveRequest>(8);
    tx3.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: "sb-named-pty".into(),
            argv: Vec::new(),
            pty: Some(PtyConfig {
                enabled: true,
                cols: 132,
                rows: 0,
                session_id: "dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 8,
                ..Default::default()
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut ev3 = client
        .run_interactive(ReceiverStream::new(rx3))
        .await
        .unwrap()
        .into_inner();
    let ev2_aborted = loop {
        match tokio::time::timeout(Duration::from_secs(2), ev2.next())
            .await
            .unwrap()
        {
            Some(Err(status)) => break status,
            Some(Ok(_)) => continue,
            None => panic!("ev2 closed without Aborted status on handoff"),
        }
    };
    assert_eq!(ev2_aborted.code(), Code::Aborted);
    drop(ev2);
    drop(tx2);

    let replay3 = ev3.next().await.unwrap().unwrap();
    assert!(matches!(
        replay3.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"LIVE_OK\n"
    ));
    assert_eq!(
        client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: "sb-named-pty".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap()
            .state,
        SandboxState::Running as i32
    );
    let sess_handoff = client
        .list_pty_sessions(ListPtySessionsRequest {
            sandbox_id: "sb-named-pty".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert_eq!(sess_handoff[0].cols, 132);
    assert_eq!(sess_handoff[0].rows, 24);

    tx3.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"HANDOFF_OK\n".to_vec(),
        )),
    })
    .await
    .unwrap();
    assert_eq!(got_stdin_rx.recv().await.unwrap(), b"HANDOFF_OK\n");
    let live3 = ev3.next().await.unwrap().unwrap();
    assert!(matches!(
        live3.event,
        Some(run_command_event::Event::Stdout(b)) if b == b"HANDOFF_OK\n"
    ));

    let close_resp = client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: "sb-named-pty".into(),
            session_id: "dev".into(),
            signal: 0,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(close_resp.closed);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), got_cancel_rx)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert!(
        client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: "sb-named-pty".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions
            .is_empty()
    );
    let close_again = client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: "sb-named-pty".into(),
            session_id: "dev".into(),
            signal: 0,
        })
        .await
        .unwrap_err();
    assert_eq!(close_again.code(), Code::NotFound);

    drop(ev3);
    drop(tx3);

    let (tx_nd, rx_nd) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_nd
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-named-pty".into(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    session_id: "ephem-named".into(),
                    detach_on_disconnect: false,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut ev_nd = client
        .run_interactive(ReceiverStream::new(rx_nd))
        .await
        .unwrap()
        .into_inner();
    let _ = ev_nd.next().await.unwrap().unwrap();
    tx_nd
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
                cols: 0,
                rows: 24,
            })),
        })
        .await
        .unwrap();
    let err_nd = tokio::time::timeout(Duration::from_secs(2), ev_nd.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(err_nd.code(), Code::InvalidArgument);
    drop(ev_nd);
    drop(tx_nd);
    let mut cleaned_nd = false;
    for _ in 0..40 {
        if client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: "sb-named-pty".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions
            .is_empty()
        {
            cleaned_nd = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        cleaned_nd,
        "non-detachable session leaked after error disconnect"
    );

    mgr.remove_sandbox("sb-named-pty", true).await.unwrap();
    drop(console);
    mock_agent.await.unwrap();
    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

#[tokio::test]
async fn live_kvm_e2e_named_persistent_pty_session() {
    let Some((assets_dir, fc_bin)) =
        require_kvm_prereqs("live_kvm_e2e_named_persistent_pty_session")
    else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let cli = CliArgs::parse_from([
        "pumiced",
        "--socket",
        sock.to_str().unwrap(),
        "--assets-dir",
        assets_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--vmm-bin",
        fc_bin.to_str().unwrap(),
        "--spare-pool-size",
        "1",
        "--disable-prewarm",
    ]);
    let mgr = SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap();
    let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

    let sb = client
        .create_sandbox(CreateSandboxRequest {
            name: "named-pty-e2e".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (tx1, rx1) = mpsc::channel::<RunInteractiveRequest>(16);
    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sb.id.clone(),
            argv: vec!["/bin/sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
                session_id: "dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 0,
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let mut events1 = client
        .run_interactive(ReceiverStream::new(rx1))
        .await
        .unwrap()
        .into_inner();

    tx1.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"export MY_VAR=persisted42; echo BEFORE'_'DETACH\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let mut out1 = String::new();
    while !out1.contains("BEFORE_DETACH") {
        let ev = tokio::time::timeout(Duration::from_secs(5), events1.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            out1.push_str(&String::from_utf8_lossy(&b));
        }
    }

    drop(events1);
    drop(tx1);

    let mut detached_session = None;
    for _ in 0..50 {
        let sessions = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sb.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions;
        if sessions.len() == 1 && sessions[0].state == PtySessionState::Detached as i32 {
            detached_session = Some(sessions[0].clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let detached = detached_session.expect("named PTY session did not transition to Detached");
    assert_eq!(detached.session_id, "dev");
    assert!(detached.buffered_bytes > 0);
    assert!(detached.detach_on_disconnect);

    let (ready_out, _, ready_code) = run_command_collect(
        &mut client,
        RunCommandRequest {
            sandbox_id: sb.id.clone(),
            argv: vec!["/bin/sh".into(), "-c".into(), "echo STILL_READY".into()],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(ready_code, 0);
    assert!(ready_out.contains("STILL_READY"), "ready_out={ready_out}");

    let (tx2, rx2) = mpsc::channel::<RunInteractiveRequest>(16);
    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Start(RunCommandRequest {
            sandbox_id: sb.id.clone(),
            argv: Vec::new(),
            pty: Some(PtyConfig {
                enabled: true,
                session_id: "dev".into(),
                detach_on_disconnect: true,
                replay_bytes: 0,
                ..Default::default()
            }),
            ..Default::default()
        })),
    })
    .await
    .unwrap();

    let mut events2 = client
        .run_interactive(ReceiverStream::new(rx2))
        .await
        .unwrap()
        .into_inner();

    let mut replayed = String::new();
    while !replayed.contains("BEFORE_DETACH") {
        let ev = tokio::time::timeout(Duration::from_secs(5), events2.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            replayed.push_str(&String::from_utf8_lossy(&b));
        }
    }

    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Resize(PtyResizeRequest {
            cols: 132,
            rows: 43,
        })),
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    tx2.send(RunInteractiveRequest {
        input: Some(run_interactive_request::Input::Stdin(
            b"echo VAR=$MY_VAR; stty size; exit 0\n".to_vec(),
        )),
    })
    .await
    .unwrap();

    let mut out2 = String::new();
    let mut exit_code = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), events2.next())
        .await
        .unwrap()
    {
        match ev.unwrap().event {
            Some(run_command_event::Event::Stdout(b)) => {
                out2.push_str(&String::from_utf8_lossy(&b));
            }
            Some(run_command_event::Event::Exit(ex)) => {
                exit_code = Some(ex.exit_code);
            }
            _ => {}
        }
    }
    assert_eq!(exit_code, Some(0), "out2={out2}");
    assert!(out2.contains("VAR=persisted42"), "out2={out2}");
    assert!(out2.contains("43 132"), "out2={out2}");

    drop(events2);
    drop(tx2);

    let (tx_wrap, rx_wrap) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_wrap
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb.id.clone(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    session_id: "wrap".into(),
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut ev_wrap = client
        .run_interactive(ReceiverStream::new(rx_wrap))
        .await
        .unwrap()
        .into_inner();
    tx_wrap
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Stdin(
                b"i=0; while [ $i -lt 5500 ]; do echo \"WRAP_LINE_${i}_0123456789ABCDEF0123456789ABCDEF0123456789\"; i=$((i+1)); done; echo WRAP_TAIL'_'DONE\n".to_vec(),
            )),
        })
        .await
        .unwrap();
    let mut wrap_out = String::new();
    while !wrap_out.contains("WRAP_TAIL_DONE") {
        let ev = tokio::time::timeout(Duration::from_secs(15), ev_wrap.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            wrap_out.push_str(&String::from_utf8_lossy(&b));
        }
    }
    drop(ev_wrap);
    drop(tx_wrap);

    let mut wrap_detached = None;
    for _ in 0..50 {
        let sessions = client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sb.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions;
        if let Some(s) = sessions.into_iter().find(|s| s.session_id == "wrap")
            && s.state == PtySessionState::Detached as i32
        {
            wrap_detached = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let wrap_detached = wrap_detached.expect("wrap session did not detach");
    assert_eq!(wrap_detached.buffered_bytes, 256 * 1024);

    let (tx_wrap2, rx_wrap2) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_wrap2
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb.id.clone(),
                argv: Vec::new(),
                pty: Some(PtyConfig {
                    enabled: true,
                    session_id: "wrap".into(),
                    detach_on_disconnect: true,
                    replay_bytes: 512,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut ev_wrap2 = client
        .run_interactive(ReceiverStream::new(rx_wrap2))
        .await
        .unwrap()
        .into_inner();
    let mut tail_replay = Vec::new();
    while !String::from_utf8_lossy(&tail_replay).contains("WRAP_TAIL_DONE") {
        let ev = tokio::time::timeout(Duration::from_secs(5), ev_wrap2.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            tail_replay.extend_from_slice(&b);
        }
    }
    assert!(
        tail_replay.len() <= 512,
        "expected <= 512 replayed bytes, got {}",
        tail_replay.len()
    );
    drop(ev_wrap2);
    drop(tx_wrap2);
    client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: sb.id.clone(),
            session_id: "wrap".into(),
            signal: 0,
        })
        .await
        .unwrap();

    let close_resp = client
        .close_pty_session(ClosePtySessionRequest {
            sandbox_id: sb.id.clone(),
            session_id: "dev".into(),
            signal: 0,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(close_resp.closed);
    assert!(
        client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sb.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions
            .is_empty()
    );

    let cp = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sb.id.clone(),
            name: "cp-named-pty".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoint
        .unwrap();
    let sb_fork = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: cp.id.clone(),
            name: "named-pty-fork".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();

    let (tx_rb, rx_rb) = mpsc::channel::<RunInteractiveRequest>(8);
    tx_rb
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    session_id: "rb-dev".into(),
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut ev_rb = client
        .run_interactive(ReceiverStream::new(rx_rb))
        .await
        .unwrap()
        .into_inner();
    tx_rb
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Stdin(
                b"echo RB_READY\n".to_vec(),
            )),
        })
        .await
        .unwrap();
    let mut rb_buf = String::new();
    while !rb_buf.contains("RB_READY") {
        let ev = tokio::time::timeout(Duration::from_secs(5), ev_rb.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(run_command_event::Event::Stdout(b)) = ev.event {
            rb_buf.push_str(&String::from_utf8_lossy(&b));
        }
    }
    drop(ev_rb);
    drop(tx_rb);

    client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: sb_fork.id.clone(),
        })
        .await
        .unwrap();
    assert!(
        client
            .list_pty_sessions(ListPtySessionsRequest {
                sandbox_id: sb_fork.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sessions
            .is_empty()
    );

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb_fork.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id,
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: cp.id,
            force: false,
            recursive: false,
        })
        .await
        .unwrap();

    let _ = spawned.shutdown_tx.send(());
    let _ = spawned.task.await;
}

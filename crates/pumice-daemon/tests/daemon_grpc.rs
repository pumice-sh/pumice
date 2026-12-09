#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use flate2::Compression;
use flate2::write::GzEncoder;
use hyper_util::rt::TokioIo;
use pumice_daemon::baseline::{CheckpointRecord, now_unix_ms};
use pumice_daemon::config::{CliArgs, DaemonConfig, pid_file_for_socket};
use pumice_daemon::console_client::ConsoleClient;
use pumice_daemon::server::DaemonServer;
use pumice_daemon::vmm_proc::VmmProcess;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CopyFormat, CopyFromSandboxRequest, CopyToSandboxHeader, CopyToSandboxRequest,
    CreateSandboxRequest, GetCapabilitiesRequest, GetSandboxRequest, ListCheckpointsRequest,
    ListSandboxesRequest, NetworkConfig, PtyConfig, RemoveCheckpointRequest, RemoveSandboxRequest,
    RollbackSandboxRequest, RunCommandRequest, SandboxState, WorkspaceConfig,
    copy_from_sandbox_response, copy_to_sandbox_request, run_command_event,
};
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyFormat as WireCopyFormat, CopyStart, ErrorCode,
    ErrorPayload, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use tar::{Builder, EntryType, Header};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::StreamExt;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tonic_reflection::pb::v1::ServerReflectionRequest;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
use tonic_reflection::pb::v1::server_reflection_response::MessageResponse;
use tower::service_fn;

async fn connect_channel(sock: &Path) -> Channel {
    let sock = sock.to_path_buf();
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .unwrap()
}

fn make_config(tmp: &tempfile::TempDir) -> DaemonConfig {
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

async fn read_wire_frame(conn: &mut UnixStream, buf: &mut Vec<u8>) -> Option<Frame> {
    let mut tmp = [0u8; 8192];
    loop {
        if let Some((f, n)) = Frame::decode_stream(buf).unwrap() {
            buf.drain(..n);
            return Some(f);
        }
        let n = conn.read(&mut tmp).await.unwrap();
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_wire_frame(conn: &mut UnixStream, frame: Frame) {
    conn.write_all(&frame.encode().unwrap()).await.unwrap();
}

#[tokio::test]
async fn daemon_permissions_flock_reflection_capabilities_and_shutdown() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();
    let pid_path = pid_file_for_socket(&sock_path);

    let spawned = DaemonServer::spawn_with_shutdown(cfg.clone()).unwrap();
    let shutdown_tx = spawned.shutdown_tx;
    let server_task = spawned.task;

    let dir_mode = fs::metadata(sock_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);
    assert!(pid_path.exists());

    let err = DaemonServer::bind(cfg).unwrap_err();
    assert!(
        err.to_string().contains("already running"),
        "expected flock rejection, got {err}"
    );

    let channel = connect_channel(&sock_path).await;
    let mut client = SandboxServiceClient::new(channel.clone());
    let caps = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(caps.wire_protocol_version, 1);
    assert_eq!(caps.api_version, "pumice.v1");
    let flags = caps.capabilities.unwrap();
    assert!(flags.warm_base_fork);
    assert!(flags.in_place_rollback);
    assert!(flags.virtio_console_shm);
    assert!(flags.pure_ram_overlay);
    assert!(flags.file_copy);
    assert!(flags.user_space_network);
    assert!(flags.workspace_cow);
    assert!(flags.interactive_pty);

    let mut refl = ServerReflectionClient::new(channel);
    let req_stream = tokio_stream::once(ServerReflectionRequest {
        host: String::new(),
        message_request: Some(MessageRequest::ListServices(String::new())),
    });
    let mut resp_stream = refl
        .server_reflection_info(req_stream)
        .await
        .unwrap()
        .into_inner();
    let resp = resp_stream.next().await.unwrap().unwrap();
    let services: Vec<String> = match resp.message_response {
        Some(MessageResponse::ListServicesResponse(list)) => {
            list.service.into_iter().map(|s| s.name).collect()
        }
        other => panic!("unexpected reflection response: {other:?}"),
    };
    assert!(
        services.iter().any(|s| s == "pumice.v1.SandboxService"),
        "reflection services missing SandboxService: {services:?}"
    );

    let net_err = client
        .create_sandbox(CreateSandboxRequest {
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["*".into()],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(net_err.code(), Code::InvalidArgument);

    let ws_err = client
        .create_sandbox(CreateSandboxRequest {
            workspace: Some(WorkspaceConfig {
                host_repo_path: "/nonexistent/pumice/repo".into(),
                mount_path: "/workspace".into(),
                read_only_anchor: true,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(ws_err.code(), Code::InvalidArgument);

    let pty_err = client
        .run_command(RunCommandRequest {
            sandbox_id: "sb-1".into(),
            argv: vec!["sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                rows: 24,
                cols: 80,
                term: "xterm".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(pty_err.code(), Code::NotFound);

    let bad_pty_err = client
        .run_command(RunCommandRequest {
            sandbox_id: "sb-1".into(),
            argv: vec!["sh".into()],
            pty: Some(PtyConfig {
                enabled: true,
                rows: 24,
                cols: u32::from(u16::MAX) + 1,
                term: "xterm".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(bad_pty_err.code(), Code::InvalidArgument);

    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!sock_path.exists());
    assert!(!pid_path.exists());
}

#[tokio::test]
async fn grpc_copy_validation_rollback_abort_refcount_and_vmm_crash() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();

    let spawned = DaemonServer::spawn_with_shutdown(cfg).unwrap();
    let mgr = spawned.manager;
    let shutdown_tx = spawned.shutdown_tx;
    let server_task = spawned.task;

    let (snap, mem) = mgr.checkpoints().prepare_checkpoint_paths("cp-1").unwrap();
    fs::write(&snap, b"snap").unwrap();
    fs::write(&mem, b"mem").unwrap();
    mgr.checkpoints()
        .insert(CheckpointRecord {
            id: "cp-1".into(),
            name: "baseline".into(),
            source_sandbox_id: "sb-0".into(),
            parent_checkpoint_id: String::new(),
            depth: 0,
            vcpu_count: 2,
            mem_size_mib: 512,
            memory_file_bytes: 3,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::new(),
            asset_version: "v1".into(),
            manifest_digest: "digest".into(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: false,
            has_data_drive: false,
            data_drive_read_only: false,
            warm_spec_hash: None,
            snapshot_path: snap,
            mem_file_path: mem,
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        })
        .unwrap();

    mgr.register_managed_sandbox("sb-cold".into(), String::new(), None, None)
        .unwrap();

    let crash_vmm = Arc::new(
        VmmProcess::spawn_supervised(
            Path::new("/bin/sh"),
            &["-c", "echo 'kernel-oops-marker' >&2; sleep 30"],
            tmp.path().join("crash-vm"),
        )
        .await
        .unwrap(),
    );
    let crash_pid = crash_vmm.pid();
    mgr.register_managed_sandbox("sb-crash".into(), String::new(), Some(crash_vmm), None)
        .unwrap();

    let ctrl_sock = tmp.path().join("mock-ctrl.sock");
    let listener = UnixListener::bind(&ctrl_sock).unwrap();

    let valid_tar_gz = {
        let mut tb = Builder::new(Vec::new());
        let mut hdr = Header::new_gnu();
        hdr.set_size(5);
        hdr.set_mode(0o644);
        hdr.set_entry_type(EntryType::Regular);
        tb.append_data(&mut hdr, "hello.txt", &b"world"[..])
            .unwrap();
        let raw_tar = tb.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        std::io::Write::write_all(&mut gz, &raw_tar).unwrap();
        gz.finish().unwrap()
    };
    let evil_tar_gz = {
        let mut tb = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        tb.append_link(&mut h1, "d", ".").unwrap();
        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        tb.append_link(&mut h2, "d/pwn", "../escaped.txt").unwrap();
        let raw_tar = tb.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        std::io::Write::write_all(&mut gz, &raw_tar).unwrap();
        gz.finish().unwrap()
    };

    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut rx_buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut rx_buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::CopyStart => {
                    let start = CopyStart::decode(&frame.payload).unwrap();
                    match start.direction {
                        CopyDirection::HostToGuest => {
                            let ack = CopyAck {
                                initial_credit: 65_536,
                                accepted_size: start.total_bytes,
                                mode: start.mode,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                            let mut total = 0u64;
                            while let Some(chunk) = read_wire_frame(&mut conn, &mut rx_buf).await {
                                total += u64::try_from(chunk.payload.len()).unwrap();
                                if chunk.header.is_eof() {
                                    break;
                                }
                            }
                            let done = CopyDone {
                                bytes_transferred: total,
                                files_transferred: 1,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                        CopyDirection::GuestToHost => {
                            if start.guest_path == "/dir"
                                && start.format == WireCopyFormat::SingleFile
                            {
                                let err = ErrorPayload {
                                    code: ErrorCode::InvalidArgument,
                                    message: "guest_path is not a regular file".into(),
                                };
                                write_wire_frame(
                                    &mut conn,
                                    Frame::new(
                                        MsgType::Error,
                                        FLAG_NONE,
                                        ep,
                                        req_id,
                                        err.encode().unwrap(),
                                    )
                                    .unwrap(),
                                )
                                .await;
                                continue;
                            }
                            let bytes = if start.guest_path == "/evil" {
                                evil_tar_gz.clone()
                            } else {
                                valid_tar_gz.clone()
                            };
                            let ack = CopyAck {
                                initial_credit: 0,
                                accepted_size: u64::try_from(bytes.len()).unwrap(),
                                mode: 0o755,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode())
                                    .unwrap(),
                            )
                            .await;
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyChunk, FLAG_EOF, ep, req_id, bytes.clone())
                                    .unwrap(),
                            )
                            .await;
                            let done = CopyDone {
                                bytes_transferred: u64::try_from(bytes.len()).unwrap(),
                                files_transferred: 1,
                            };
                            write_wire_frame(
                                &mut conn,
                                Frame::new(MsgType::CopyDone, FLAG_NONE, ep, req_id, done.encode())
                                    .unwrap(),
                            )
                            .await;
                        }
                    }
                }
                MsgType::ExecStart => {
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"running".to_vec(),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                MsgType::ExecCancel => {}
                _ => {}
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    console.advance_epoch(1).await;
    mgr.register_managed_sandbox("sb-fork".into(), "cp-1".into(), None, Some(console))
        .unwrap();

    let channel = connect_channel(&sock_path).await;
    let mut client = SandboxServiceClient::new(channel);

    let rb_err = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: "sb-cold".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(rb_err.code(), Code::FailedPrecondition);

    let rm_cp_err = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: "cp-1".into(),
            force: true,
            recursive: false,
        })
        .await
        .unwrap_err();
    assert_eq!(rm_cp_err.code(), Code::FailedPrecondition);

    let upload_stream = tokio_stream::iter(vec![
        CopyToSandboxRequest {
            payload: Some(copy_to_sandbox_request::Payload::Header(
                CopyToSandboxHeader {
                    sandbox_id: "sb-fork".into(),
                    guest_path: "/tmp/a.txt".into(),
                    format: CopyFormat::SingleFile as i32,
                    mode: 0o644,
                    total_bytes: 5,
                },
            )),
        },
        CopyToSandboxRequest {
            payload: Some(copy_to_sandbox_request::Payload::Chunk(b"abcde".to_vec())),
        },
    ]);
    let up_resp = client
        .copy_to_sandbox(upload_stream)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(up_resp.bytes_transferred, 5);

    let mut dl_stream = client
        .copy_from_sandbox(CopyFromSandboxRequest {
            sandbox_id: "sb-fork".into(),
            guest_path: "/dir".into(),
            format: CopyFormat::Unspecified as i32,
            max_bytes: 1024 * 1024,
            max_files: 100,
        })
        .await
        .unwrap()
        .into_inner();
    let hdr = match dl_stream.next().await.unwrap().unwrap().payload {
        Some(copy_from_sandbox_response::Payload::Header(h)) => h,
        other => panic!("expected header, got {other:?}"),
    };
    assert_eq!(hdr.format, CopyFormat::TarGz as i32);

    let evil_err = client
        .copy_from_sandbox(CopyFromSandboxRequest {
            sandbox_id: "sb-fork".into(),
            guest_path: "/evil".into(),
            format: CopyFormat::TarGz as i32,
            max_bytes: 1024 * 1024,
            max_files: 100,
        })
        .await
        .unwrap_err();
    assert_eq!(evil_err.code(), Code::InvalidArgument);
    assert!(evil_err.message().contains("symlink"));

    let mut exec_stream = client
        .run_command(RunCommandRequest {
            sandbox_id: "sb-fork".into(),
            argv: vec!["sleep".into(), "60".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let first_ev = exec_stream.next().await.unwrap().unwrap();
    assert!(matches!(
        first_ev.event,
        Some(run_command_event::Event::Stdout(_))
    ));

    let rb_resp = client
        .rollback_sandbox(RollbackSandboxRequest {
            sandbox_id: "sb-fork".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(rb_resp.epoch_id, 2);
    assert_eq!(rb_resp.sandbox.unwrap().state, SandboxState::Ready as i32);
    let stream_err = exec_stream.next().await.unwrap().unwrap_err();
    assert_eq!(stream_err.code(), Code::Aborted);

    tokio::time::sleep(Duration::from_millis(100)).await;
    // SAFETY: `crash_pid` is the positive PID of our test child process.
    let rc = unsafe { libc::kill(i32::try_from(crash_pid).unwrap(), libc::SIGKILL) };
    assert_eq!(rc, 0);

    let mut crashed_info = None;
    for _ in 0..40 {
        let info = client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: "sb-crash".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        if info.state == SandboxState::Failed as i32 {
            crashed_info = Some(info);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let crashed = crashed_info.expect("sb-crash did not transition to FAILED after SIGKILL");
    assert!(crashed.exit_reason.contains("signal 9"));
    assert!(crashed.serial_log_tail.contains("kernel-oops-marker"));

    let listed = client
        .list_sandboxes(ListSandboxesRequest {
            states: vec![SandboxState::Failed as i32],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(listed.sandboxes.len(), 1);
    assert_eq!(listed.sandboxes[0].id, "sb-crash");

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: "sb-fork".into(),
            force: false,
        })
        .await
        .unwrap();
    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: "cp-1".into(),
            force: false,
            recursive: false,
        })
        .await
        .unwrap();

    drop(client);
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    mock_guest.abort();
}

#[tokio::test]
async fn create_sandbox_fails_fast_when_kvm_missing_and_leaves_zero_sandboxes() {
    let tmp = tempfile::tempdir().unwrap();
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
        "--kvm-path",
        "/nonexistent/kvm",
        "--spare-pool-size",
        "0",
        "--disable-prewarm",
    ]);
    let spawned = DaemonServer::spawn_with_shutdown(DaemonConfig::from_cli(cli)).unwrap();

    let channel = connect_channel(&sock).await;
    let mut client = SandboxServiceClient::new(channel);

    let err = client
        .create_sandbox(CreateSandboxRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(
        err.message().contains("/dev/kvm"),
        "expected error mentioning /dev/kvm, got: {}",
        err.message()
    );

    let listed = client
        .list_sandboxes(ListSandboxesRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(
        listed.sandboxes.is_empty(),
        "expected 0 sandboxes, got: {:?}",
        listed.sandboxes
    );

    drop(client);
    let _ = spawned.shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), spawned.task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn grpc_multilevel_checkpoint_tree_filters_refcounts_and_recursive_gc() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();

    let spawned = DaemonServer::spawn_with_shutdown(cfg).unwrap();
    let mgr = spawned.manager;
    let shutdown_tx = spawned.shutdown_tx;
    let server_task = spawned.task;

    let seed_cp = |id: &str, parent: &str| {
        let (snap, mem) = mgr.checkpoints().prepare_checkpoint_paths(id).unwrap();
        fs::write(&snap, b"snap").unwrap();
        fs::write(&mem, b"mem").unwrap();
        mgr.checkpoints()
            .insert(CheckpointRecord {
                id: id.into(),
                name: id.into(),
                source_sandbox_id: "sb-seed".into(),
                parent_checkpoint_id: parent.into(),
                depth: 0,
                vcpu_count: 2,
                mem_size_mib: 512,
                memory_file_bytes: 3,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::new(),
                asset_version: "v1".into(),
                manifest_digest: "digest".into(),
                epoch_id: 0,
                default_env: HashMap::new(),
                default_cwd: String::new(),
                is_default_baseline: false,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: snap,
                mem_file_path: mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            })
            .unwrap()
    };

    seed_cp("cp-c0", "");
    seed_cp("cp-c1", "cp-c0");
    seed_cp("cp-c2", "cp-c1");

    mgr.register_managed_sandbox("sb-leaf".into(), "cp-c2".into(), None, None)
        .unwrap();

    let channel = connect_channel(&sock_path).await;
    let mut client = SandboxServiceClient::new(channel);

    let all = client
        .list_checkpoints(ListCheckpointsRequest::default())
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, "cp-c0");
    assert_eq!(all[0].depth, 0);
    assert_eq!(all[0].child_count, 1);
    assert_eq!(all[0].ref_count, 0);
    assert_eq!(all[0].descendant_ref_count, 1);
    assert_eq!(all[1].id, "cp-c1");
    assert_eq!(all[1].parent_checkpoint_id, "cp-c0");
    assert_eq!(all[1].depth, 1);
    assert_eq!(all[1].child_count, 1);
    assert_eq!(all[1].descendant_ref_count, 1);
    assert_eq!(all[2].id, "cp-c2");
    assert_eq!(all[2].parent_checkpoint_id, "cp-c1");
    assert_eq!(all[2].depth, 2);
    assert_eq!(all[2].ref_count, 1);

    let c0_children = client
        .list_checkpoints(ListCheckpointsRequest {
            label_selector: HashMap::new(),
            parent_checkpoint_id: "cp-c0".into(),
            ancestor_checkpoint_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(
        c0_children
            .iter()
            .map(|c| c.id.as_str())
            .collect::<Vec<_>>(),
        vec!["cp-c1"]
    );

    let c1_subtree = client
        .list_checkpoints(ListCheckpointsRequest {
            label_selector: HashMap::new(),
            parent_checkpoint_id: String::new(),
            ancestor_checkpoint_id: "cp-c1".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .checkpoints;
    assert_eq!(
        c1_subtree.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        vec!["cp-c1", "cp-c2"]
    );

    let err_non_rec = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: "cp-c0".into(),
            force: true,
            recursive: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err_non_rec.code(), Code::FailedPrecondition);

    let err_rec_busy = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: "cp-c0".into(),
            force: true,
            recursive: true,
        })
        .await
        .unwrap_err();
    assert_eq!(err_rec_busy.code(), Code::FailedPrecondition);

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: "sb-leaf".into(),
            force: false,
        })
        .await
        .unwrap();
    let rm_resp = client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: "cp-c0".into(),
            force: false,
            recursive: true,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        rm_resp.removed_checkpoint_ids,
        vec!["cp-c2", "cp-c1", "cp-c0"]
    );

    drop(client);
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

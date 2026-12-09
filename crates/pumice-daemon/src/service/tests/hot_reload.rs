use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    GetSandboxRequest, ListPtySessionsRequest, NetworkConfig, PtyConfig, PtySessionState,
    ReloadSecretsRequest, RunCommandRequest, RunInteractiveRequest, SecretPlaceholderConfig,
    UpdateSandboxNetworkRequest, run_command_event, run_interactive_request,
};
use pumice_proto::wire::{
    ExecExit, ExecExitStatus, ExecStart, ExecStdin, FLAG_EOF, FLAG_NONE, Frame, MsgType,
};
use pumice_proxy::{PrivateIpPolicy, ProxyLimits, SystemResolver};
use tempfile::{NamedTempFile, TempDir};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Code;

use super::{connect_channel, make_config, read_http_response, read_wire_frame, write_wire_frame};
use crate::console_client::ConsoleClient;
use crate::proxy_manager::{DEFAULT_PROXY_BIND_ADDR, ProxyManager};
use crate::sandbox::SandboxManager;
use crate::server::DaemonServer;

#[tokio::test]
async fn grpc_update_sandbox_network_and_reload_secrets_preserve_active_pty_session() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_config(&tmp);
    let sock_path = cfg.socket_path.clone();

    let proxies = Arc::new(ProxyManager::with_options(
        DEFAULT_PROXY_BIND_ADDR,
        None,
        PrivateIpPolicy::AllowLoopbackOnly,
        ProxyLimits::default(),
        Arc::new(SystemResolver::default()),
    ));
    let mgr = SandboxManager::with_proxy_manager(cfg.clone(), proxies).unwrap();
    let spawned = DaemonServer::spawn_with_manager(&cfg, Arc::clone(&mgr)).unwrap();
    let mut client = SandboxServiceClient::new(connect_channel(&sock_path).await);

    let mut secret_file = NamedTempFile::new().unwrap();
    writeln!(secret_file, "sk-grpc-v1-secret").unwrap();
    let secret_path = secret_file.path().to_string_lossy().into_owned();

    let upstream_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = upstream_a.local_addr().unwrap().port();
    let task_a = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_a.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let body = format!("a:{}", String::from_utf8_lossy(&buf[..n]));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let upstream_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_b = upstream_b.local_addr().unwrap().port();
    let received_b = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let received_b_bg = Arc::clone(&received_b);
    let task_b = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_b.accept().await else {
                break;
            };
            let rec = Arc::clone(&received_b_bg);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                rec.lock().await.push(req.clone());
                let body = format!("b:{req}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let ctrl_sock = tmp.path().join("ctrl-pty.sock");
    let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = console_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut active_ep = 0u64;
        let mut active_req = 0u64;
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            match frame.header.msg_type {
                MsgType::ExecStart => {
                    let _start = ExecStart::decode(&frame.payload).unwrap();
                    active_ep = ep;
                    active_req = req_id;
                    write_wire_frame(
                        &mut conn,
                        Frame::new(
                            MsgType::ExecStdout,
                            FLAG_NONE,
                            ep,
                            req_id,
                            b"pty-ready\n".to_vec(),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                MsgType::ExecStdin => {
                    let stdin = ExecStdin::decode(&frame.payload).unwrap();
                    if !stdin.data.is_empty() {
                        let mut echoed = b"echo:".to_vec();
                        echoed.extend_from_slice(&stdin.data);
                        write_wire_frame(
                            &mut conn,
                            Frame::new(MsgType::ExecStdout, FLAG_NONE, ep, req_id, echoed).unwrap(),
                        )
                        .await;
                    }
                    if stdin.eof {
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecStdout,
                                FLAG_EOF,
                                active_ep,
                                active_req,
                                vec![],
                            )
                            .unwrap(),
                        )
                        .await;
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecStderr,
                                FLAG_EOF,
                                active_ep,
                                active_req,
                                vec![],
                            )
                            .unwrap(),
                        )
                        .await;
                        let exit = ExecExit {
                            exit_code: 0,
                            signal: 0,
                            status: ExecExitStatus::Exited,
                            duration_ms: 1,
                            error_message: String::new(),
                        };
                        write_wire_frame(
                            &mut conn,
                            Frame::new(
                                MsgType::ExecExit,
                                FLAG_NONE,
                                active_ep,
                                active_req,
                                exit.encode().unwrap(),
                            )
                            .unwrap(),
                        )
                        .await;
                    }
                }
                _ => {}
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-hot-grpc".into(), String::new(), None, Some(console))
        .unwrap();
    {
        let mut guard = mgr.sandboxes.write().unwrap();
        guard
            .get_mut("sb-hot-grpc")
            .unwrap()
            .default_env
            .insert("USER_FIXED_KEY".to_string(), "keep-me".to_string());
    }

    let init_net = NetworkConfig {
        enabled: true,
        allowed_hosts: vec![format!("127.0.0.1:{port_a}")],
        ..Default::default()
    };
    let init_spec = mgr
        .proxies()
        .validate_config(&init_net, None)
        .unwrap()
        .unwrap();
    let init_reg = mgr
        .proxies()
        .register("sb-hot-grpc", init_spec)
        .await
        .unwrap();
    mgr.attach_proxy_registration("sb-hot-grpc", init_reg)
        .unwrap();

    let (in_tx, in_rx) = mpsc::channel(16);
    in_tx
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Start(RunCommandRequest {
                sandbox_id: "sb-hot-grpc".into(),
                argv: vec!["/bin/sh".into()],
                pty: Some(PtyConfig {
                    enabled: true,
                    rows: 24,
                    cols: 80,
                    session_id: "dev".into(),
                    detach_on_disconnect: true,
                    ..Default::default()
                }),
                ..Default::default()
            })),
        })
        .await
        .unwrap();
    let mut pty_out = client
        .run_interactive(ReceiverStream::new(in_rx))
        .await
        .unwrap()
        .into_inner();
    let first_ev = pty_out.next().await.unwrap().unwrap();
    assert!(matches!(
        first_ev.event,
        Some(run_command_event::Event::Stdout(ref b)) if b == b"pty-ready\n"
    ));

    let update_resp = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-hot-grpc".into(),
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec![format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")],
                secrets: vec![SecretPlaceholderConfig {
                    name: "API_KEY".into(),
                    allowed_hosts: vec!["127.0.0.1".into()],
                    host_file_path: secret_path.clone(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let net_info = update_resp.network.unwrap();
    let placeholder = net_info.secret_placeholders.get("API_KEY").unwrap().clone();
    assert!(placeholder.starts_with("pumice_secret_"));
    assert_ne!(placeholder, "sk-grpc-v1-secret");
    let proxy_addr: SocketAddr = net_info
        .proxy_url
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();

    let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
    c1.write_all(
        format!(
            "GET http://127.0.0.1:{port_b}/v1 HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let r1 = read_http_response(&mut c1).await;
    assert!(r1.starts_with("HTTP/1.1 200"), "got: {r1}");
    assert!(!r1.contains("sk-grpc-v1-secret"));
    assert!(r1.contains(&placeholder));

    std::fs::write(secret_file.path(), "sk-grpc-v2-rotated\n").unwrap();
    let reload_resp = client
        .reload_secrets(ReloadSecretsRequest {
            sandbox_id: "sb-hot-grpc".into(),
            secrets: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        reload_resp.reloaded_secret_names,
        vec!["API_KEY".to_string()]
    );
    assert_eq!(
        reload_resp
            .network
            .as_ref()
            .unwrap()
            .secret_placeholders
            .get("API_KEY"),
        Some(&placeholder)
    );

    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(
        format!(
            "GET http://127.0.0.1:{port_b}/v2 HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let r2 = read_http_response(&mut c2).await;
    assert!(r2.starts_with("HTTP/1.1 200"), "got: {r2}");
    assert!(!r2.contains("sk-grpc-v2-rotated"));
    assert!(r2.contains(&placeholder));
    {
        let recs = received_b.lock().await;
        assert!(recs[0].contains("sk-grpc-v1-secret"));
        assert!(recs[1].contains("sk-grpc-v2-rotated"));
    }

    let err_bad = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-hot-grpc".into(),
            network: Some(NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["*".into()],
                ..Default::default()
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(err_bad.code(), Code::InvalidArgument);

    let err_collision = client
        .reload_secrets(ReloadSecretsRequest {
            sandbox_id: "sb-hot-grpc".into(),
            secrets: vec![SecretPlaceholderConfig {
                name: "USER_FIXED_KEY".into(),
                allowed_hosts: vec!["127.0.0.1".into()],
                host_file_path: secret_path.clone(),
                ..Default::default()
            }],
        })
        .await
        .unwrap_err();
    assert_eq!(err_collision.code(), Code::InvalidArgument);

    let sessions = client
        .list_pty_sessions(ListPtySessionsRequest {
            sandbox_id: "sb-hot-grpc".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].state, PtySessionState::Attached as i32);

    in_tx
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::Stdin(b"ping\n".to_vec())),
        })
        .await
        .unwrap();
    let echo_ev = pty_out.next().await.unwrap().unwrap();
    assert!(matches!(
        echo_ev.event,
        Some(run_command_event::Event::Stdout(ref b)) if b == b"echo:ping\n"
    ));

    let disabled_resp = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-hot-grpc".into(),
            network: Some(NetworkConfig {
                enabled: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(disabled_resp.network.is_none());
    let sb_after = client
        .get_sandbox(GetSandboxRequest {
            sandbox_id: "sb-hot-grpc".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    assert!(sb_after.network.is_none());

    let reload_after_disable = client
        .reload_secrets(ReloadSecretsRequest {
            sandbox_id: "sb-hot-grpc".into(),
            secrets: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(reload_after_disable.code(), Code::FailedPrecondition);

    in_tx
        .send(RunInteractiveRequest {
            input: Some(run_interactive_request::Input::StdinEof(true)),
        })
        .await
        .unwrap();
    let mut saw_exit = false;
    while let Some(ev) = pty_out.next().await {
        if let Some(run_command_event::Event::Exit(exit)) = ev.unwrap().event {
            assert_eq!(exit.exit_code, 0);
            saw_exit = true;
            break;
        }
    }
    assert!(saw_exit, "PTY session should exit cleanly after EOF");

    assert_eq!(
        client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: String::new(),
                network: Some(NetworkConfig::default()),
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-hot-grpc".into(),
                network: None,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        client
            .update_sandbox_network(UpdateSandboxNetworkRequest {
                sandbox_id: "sb-missing".into(),
                network: Some(NetworkConfig::default()),
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        client
            .reload_secrets(ReloadSecretsRequest {
                sandbox_id: "sb-missing".into(),
                secrets: vec![],
            })
            .await
            .unwrap_err()
            .code(),
        Code::NotFound
    );

    mock_guest.abort();
    task_a.abort();
    task_b.abort();
    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

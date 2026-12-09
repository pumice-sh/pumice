use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{GetSandboxRequest, NetworkConfig, UpdateSandboxNetworkRequest};
use pumice_proto::wire::{
    CopyAck, CopyDirection, CopyDone, CopyStart, ErrorCode, ErrorPayload, FLAG_NONE, Frame, MsgType,
};
use pumice_proxy::{PrivateIpPolicy, ProxyLimits, SystemResolver};
use tempfile::TempDir;
use tokio::net::UnixListener;
use tonic::Code;

use super::{connect_channel, make_config, read_wire_frame, write_wire_frame};
use crate::console_client::ConsoleClient;
use crate::proxy_manager::{DEFAULT_PROXY_BIND_ADDR, ProxyManager};
use crate::sandbox::SandboxManager;
use crate::server::DaemonServer;

#[tokio::test]
async fn grpc_update_sandbox_network_mitm_toggle_and_ca_install_failure_rollback() {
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

    let fail_ca_copy = Arc::new(AtomicBool::new(false));
    let fail_flag = Arc::clone(&fail_ca_copy);
    let installed_cas = Arc::new(tokio::sync::Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let installed_bg = Arc::clone(&installed_cas);

    let ctrl_sock = tmp.path().join("ctrl-mitm.sock");
    let console_listener = UnixListener::bind(&ctrl_sock).unwrap();
    let mock_guest = tokio::spawn(async move {
        let (mut conn, _) = console_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        while let Some(frame) = read_wire_frame(&mut conn, &mut buf).await {
            let ep = frame.header.epoch_id;
            let req_id = frame.header.req_id;
            if frame.header.msg_type == MsgType::CopyStart {
                let start = CopyStart::decode(&frame.payload).unwrap();
                if start.direction == CopyDirection::HostToGuest {
                    if fail_flag.load(Ordering::SeqCst) {
                        let err = ErrorPayload {
                            code: ErrorCode::IoError,
                            message: "simulated guest disk full".into(),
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
                    let ack = CopyAck {
                        initial_credit: 65_536,
                        accepted_size: start.total_bytes,
                        mode: start.mode,
                    };
                    write_wire_frame(
                        &mut conn,
                        Frame::new(MsgType::CopyAck, FLAG_NONE, ep, req_id, ack.encode()).unwrap(),
                    )
                    .await;
                    let mut data = Vec::new();
                    while let Some(chunk) = read_wire_frame(&mut conn, &mut buf).await {
                        data.extend_from_slice(&chunk.payload);
                        if chunk.header.is_eof() {
                            break;
                        }
                    }
                    let total = u64::try_from(data.len()).unwrap();
                    installed_bg.lock().await.push((start.guest_path, data));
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
            }
        }
    });

    let console = Arc::new(
        ConsoleClient::connect_with_retry(&ctrl_sock, Duration::from_secs(2))
            .await
            .unwrap(),
    );
    mgr.register_managed_sandbox("sb-mitm-grpc".into(), String::new(), None, Some(console))
        .unwrap();

    fail_ca_copy.store(true, Ordering::SeqCst);
    let mitm_req = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["api.openai.com:443".into()],
        enable_mitm: true,
        mitm_hosts: vec!["api.openai.com:443".into()],
        ..Default::default()
    };
    let err_fail = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-mitm-grpc".into(),
            network: Some(mitm_req.clone()),
        })
        .await
        .unwrap_err();
    assert_ne!(err_fail.code(), Code::Ok);
    assert_eq!(mgr.proxies().active_count(), 0);
    assert!(!mgr.proxies().is_registered("sb-mitm-grpc"));

    fail_ca_copy.store(false, Ordering::SeqCst);
    let resp1 = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-mitm-grpc".into(),
            network: Some(mitm_req.clone()),
        })
        .await
        .unwrap()
        .into_inner();
    let net1 = resp1.network.unwrap();
    assert!(net1.mitm_enabled);
    assert!(
        net1.mitm_ca_cert_pem
            .contains("-----BEGIN CERTIFICATE-----")
    );
    {
        let guard = mgr.sandboxes.read().unwrap();
        let entry = guard.get("sb-mitm-grpc").unwrap();
        assert_eq!(
            entry.default_env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/etc/pumice/mitm-ca.pem")
        );
    }

    let non_mitm_req = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["api.openai.com:443".into()],
        ..Default::default()
    };
    let resp2 = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-mitm-grpc".into(),
            network: Some(non_mitm_req),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!resp2.network.unwrap().mitm_enabled);
    {
        let guard = mgr.sandboxes.read().unwrap();
        let entry = guard.get("sb-mitm-grpc").unwrap();
        assert!(!entry.default_env.contains_key("SSL_CERT_FILE"));
    }

    let resp3 = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-mitm-grpc".into(),
            network: Some(mitm_req),
        })
        .await
        .unwrap()
        .into_inner();
    let net3 = resp3.network.unwrap();
    assert!(net3.mitm_enabled);
    assert_eq!(net3.mitm_ca_cert_pem, net1.mitm_ca_cert_pem);

    {
        let cas = installed_cas.lock().await;
        assert_eq!(cas.len(), 2);
        assert_eq!(cas[0].0, "/etc/pumice/mitm-ca.pem");
        assert_eq!(cas[1].0, "/etc/pumice/mitm-ca.pem");
        assert_eq!(cas[0].1, net1.mitm_ca_cert_pem.as_bytes());
        assert_eq!(cas[1].1, net1.mitm_ca_cert_pem.as_bytes());
    }

    fail_ca_copy.store(true, Ordering::SeqCst);
    let custom_path_req = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["example.com:443".into()],
        enable_mitm: true,
        mitm_hosts: vec!["example.com:443".into()],
        mitm_ca_guest_path: "/etc/ssl/custom-pumice-ca.pem".into(),
        ..Default::default()
    };
    let _err_rollback = client
        .update_sandbox_network(UpdateSandboxNetworkRequest {
            sandbox_id: "sb-mitm-grpc".into(),
            network: Some(custom_path_req),
        })
        .await
        .unwrap_err();
    let sb_after = client
        .get_sandbox(GetSandboxRequest {
            sandbox_id: "sb-mitm-grpc".into(),
        })
        .await
        .unwrap()
        .into_inner()
        .sandbox
        .unwrap();
    let net_after = sb_after.network.unwrap();
    assert_eq!(
        net_after.allowed_hosts,
        vec!["api.openai.com:443".to_string()]
    );
    assert_eq!(net_after.mitm_ca_guest_path, "/etc/pumice/mitm-ca.pem");
    assert_eq!(
        mgr.proxies()
            .get_info("sb-mitm-grpc")
            .unwrap()
            .allowed_hosts,
        vec!["api.openai.com:443".to_string()]
    );

    mock_guest.abort();
    let _ = spawned.shutdown_tx.send(());
    spawned.task.await.unwrap().unwrap();
}

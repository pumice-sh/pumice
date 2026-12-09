use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use pumice_proto::v1::{NetworkConfig, ProxyUpstreamTlsMode, SecretPlaceholderConfig};
use pumice_proxy::{PrivateIpPolicy, ProxyLimits, SystemResolver};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::sandbox_state::SandboxError;

async fn read_http_response(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

async fn assert_proxy_closed(proxy_addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
    loop {
        match TcpStream::connect(proxy_addr).await {
            Err(_) => return,
            Ok(mut stream) => {
                let _ = stream
                    .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
                    .await;
                let mut buf = [0u8; 64];
                if let Ok(Ok(n)) = tokio::time::timeout(
                    std::time::Duration::from_millis(50),
                    stream.read(&mut buf),
                )
                .await
                {
                    assert_eq!(
                        n,
                        0,
                        "revoked proxy unexpectedly responded: {}",
                        String::from_utf8_lossy(&buf[..n])
                    );
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "proxy listener at {proxy_addr} remained connectable after unregister"
                );
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    }
}

#[test]
fn rejects_orphaned_network_fields_when_disabled() {
    let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);
    let cfg = NetworkConfig {
        enabled: false,
        allowed_hosts: vec!["api.openai.com".to_string()],
        ..Default::default()
    };
    let err = mgr.validate_config(&cfg, None).unwrap_err();
    assert!(matches!(err, SandboxError::InvalidArgument(_)));
}

#[test]
fn rejects_wildcard_and_caller_env_secret_collision() {
    let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);
    let bad_host = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["*".to_string()],
        ..Default::default()
    };
    assert!(matches!(
        mgr.validate_config(&bad_host, None).unwrap_err(),
        SandboxError::InvalidArgument(_)
    ));

    let mut secret_file = NamedTempFile::new().unwrap();
    writeln!(secret_file, "sk-super-secret-value-12345").unwrap();
    let mut caller_env = HashMap::new();
    caller_env.insert("API_KEY".to_string(), "should-not-collide".to_string());

    let cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["api.example.com".to_string()],
        secrets: vec![SecretPlaceholderConfig {
            name: "API_KEY".to_string(),
            allowed_hosts: vec!["api.example.com".to_string()],
            host_file_path: secret_file.path().to_string_lossy().into_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = mgr.validate_config(&cfg, Some(&caller_env)).unwrap_err();
    assert!(matches!(err, SandboxError::InvalidArgument(_)));

    let reserved_cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["api.example.com".to_string()],
        secrets: vec![SecretPlaceholderConfig {
            name: "http_proxy".to_string(),
            allowed_hosts: vec!["api.example.com".to_string()],
            host_file_path: secret_file.path().to_string_lossy().into_owned(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = mgr.validate_config(&reserved_cfg, None).unwrap_err();
    assert!(matches!(err, SandboxError::InvalidArgument(_)));
}

#[tokio::test]
async fn registers_injects_secret_on_allowed_host_denies_unlisted_and_revokes() {
    let real_secret = "sk-live-host-only-credential-99999";
    let mut secret_file = NamedTempFile::new().unwrap();
    writeln!(secret_file, "{real_secret}").unwrap();

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut req_buf = vec![0u8; 4096];
        let n = sock.read(&mut req_buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
        let body = format!("seen_request={req_text}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        req_text
    });

    let mgr = ProxyManager::with_options(
        DEFAULT_PROXY_BIND_ADDR,
        None,
        PrivateIpPolicy::AllowLoopbackOnly,
        ProxyLimits::default(),
        Arc::new(SystemResolver::default()),
    );

    let cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec![format!("127.0.0.1:{}", upstream_addr.port())],
        secrets: vec![SecretPlaceholderConfig {
            name: "OPENAI_API_KEY".to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            host_file_path: secret_file.path().to_string_lossy().into_owned(),
            ..Default::default()
        }],
        deny_connect: false,
        ..Default::default()
    };

    let spec = mgr.validate_config(&cfg, None).unwrap().unwrap();
    let reg = mgr.register("sb-proxy-test", spec).await.unwrap();

    let placeholder = reg.guest_env.get("OPENAI_API_KEY").unwrap().clone();
    assert!(placeholder.starts_with("pumice_secret_"));
    assert_ne!(placeholder, real_secret);
    for val in reg.guest_env.values() {
        assert!(
            !val.contains(real_secret),
            "real secret leaked into guest_env"
        );
    }
    assert!(reg.info.proxy_url.starts_with("http://127.0.0.1:"));

    let proxy_addr: SocketAddr = reg
        .info
        .proxy_url
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();

    let mut denied_stream = TcpStream::connect(proxy_addr).await.unwrap();
    denied_stream
        .write_all(
            format!(
                "GET http://evil.example.com/steal HTTP/1.1\r\nHost: \
                 evil.example.com\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
                 close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let denied_resp = read_http_response(&mut denied_stream).await;
    assert!(
        denied_resp.starts_with("HTTP/1.1 403"),
        "got: {denied_resp}"
    );
    assert!(!denied_resp.contains(real_secret));

    let mut ok_stream = TcpStream::connect(proxy_addr).await.unwrap();
    ok_stream
        .write_all(
            format!(
                "GET http://{upstream_addr}/v1/chat HTTP/1.1\r\nHost: \
                 {upstream_addr}\r\nAuthorization: Bearer {placeholder}\r\nConnection: \
                 close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let ok_resp = read_http_response(&mut ok_stream).await;
    assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
    assert!(
        !ok_resp.contains(real_secret),
        "echoed secret was not scrubbed: {ok_resp}"
    );
    assert!(
        ok_resp.contains(&placeholder),
        "scrubbed response should contain placeholder"
    );

    let upstream_seen = upstream_task.await.unwrap();
    assert!(
        upstream_seen.contains(real_secret),
        "upstream did not receive injected real secret: {upstream_seen}"
    );

    mgr.unregister("sb-proxy-test").await;
    assert!(!mgr.is_registered("sb-proxy-test"));
    assert_eq!(mgr.active_count(), 0);
    assert_proxy_closed(proxy_addr).await;
}

#[tokio::test]
async fn validates_tls_and_mitm_modes_and_never_leaks_private_ca_key() {
    let mgr = ProxyManager::new(DEFAULT_PROXY_BIND_ADDR, None);

    for mode in [
        ProxyUpstreamTlsMode::Unspecified,
        ProxyUpstreamTlsMode::AllAllowlisted,
    ] {
        let err = mgr
            .validate_config(
                &NetworkConfig {
                    enabled: true,
                    allowed_hosts: vec!["api.example.com".into()],
                    upstream_tls_mode: mode as i32,
                    upstream_tls_hosts: vec!["api.example.com".into()],
                    ..Default::default()
                },
                None,
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::InvalidArgument(_)));
    }

    assert!(matches!(
        mgr.validate_config(
            &NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["api.example.com".into()],
                upstream_tls_mode: ProxyUpstreamTlsMode::MatchedHosts as i32,
                ..Default::default()
            },
            None,
        )
        .unwrap_err(),
        SandboxError::InvalidArgument(_)
    ));

    assert!(matches!(
        mgr.validate_config(
            &NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["api.example.com:443".into()],
                mitm_hosts: vec!["api.example.com:443".into()],
                ..Default::default()
            },
            None,
        )
        .unwrap_err(),
        SandboxError::InvalidArgument(_)
    ));
    assert!(matches!(
        mgr.validate_config(
            &NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["api.example.com:443".into()],
                mitm_ca_guest_path: "/etc/pumice/ca.pem".into(),
                ..Default::default()
            },
            None,
        )
        .unwrap_err(),
        SandboxError::InvalidArgument(_)
    ));

    for bad_path in [
        "relative/ca.pem",
        "/etc/../ca.pem",
        "/etc/./ca.pem",
        "/etc//ca.pem",
        "/etc/pumice/",
        "/",
    ] {
        assert!(
            matches!(
                mgr.validate_config(
                    &NetworkConfig {
                        enabled: true,
                        allowed_hosts: vec!["api.example.com:443".into()],
                        enable_mitm: true,
                        mitm_hosts: vec!["api.example.com:443".into()],
                        mitm_ca_guest_path: bad_path.into(),
                        ..Default::default()
                    },
                    None,
                )
                .unwrap_err(),
                SandboxError::InvalidArgument(_)
            ),
            "expected InvalidArgument for {bad_path:?}"
        );
    }

    let spec = mgr
        .validate_config(
            &NetworkConfig {
                enabled: true,
                allowed_hosts: vec!["api.example.com:443".into()],
                upstream_tls_mode: ProxyUpstreamTlsMode::MatchedHosts as i32,
                upstream_tls_hosts: vec!["api.example.com:8443".into()],
                enable_mitm: true,
                mitm_hosts: vec!["api.example.com:443".into()],
                ..Default::default()
            },
            None,
        )
        .unwrap()
        .unwrap();
    let reg = mgr.register("sb-mitm-meta", spec).await.unwrap();
    assert!(reg.info.mitm_enabled);
    assert_eq!(reg.info.mitm_ca_guest_path, DEFAULT_MITM_CA_GUEST_PATH);
    assert_eq!(reg.info.mitm_hosts, vec!["api.example.com:443"]);
    assert_eq!(
        reg.info.upstream_tls_mode,
        ProxyUpstreamTlsMode::MatchedHosts as i32
    );
    assert!(
        reg.info
            .mitm_ca_cert_pem
            .contains("-----BEGIN CERTIFICATE-----")
    );
    assert!(!reg.info.mitm_ca_cert_pem.contains("PRIVATE KEY"));
    for key in MITM_CA_ENV_KEYS {
        assert_eq!(reg.ca_env[key], DEFAULT_MITM_CA_GUEST_PATH);
    }
    mgr.unregister("sb-mitm-meta").await;
}

#[tokio::test]
async fn update_network_and_reload_secrets_hot_swap_without_restarting_listener() {
    let mut secret_file = NamedTempFile::new().unwrap();
    writeln!(secret_file, "sk-secret-v1-alpha").unwrap();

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
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = format!("upstream_a:{req}");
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
    let task_b = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = upstream_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = format!("upstream_b:{req}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mgr = ProxyManager::with_options(
        DEFAULT_PROXY_BIND_ADDR,
        None,
        PrivateIpPolicy::AllowLoopbackOnly,
        ProxyLimits::default(),
        Arc::new(SystemResolver::default()),
    );

    let secret_path = secret_file.path().to_string_lossy().into_owned();
    let initial_cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec![format!("127.0.0.1:{port_a}")],
        secrets: vec![SecretPlaceholderConfig {
            name: "API_KEY".to_string(),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            host_file_path: secret_path.clone(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let spec = mgr.validate_config(&initial_cfg, None).unwrap().unwrap();
    let reg1 = mgr.register("sb-hot", spec).await.unwrap();
    let orig_proxy_url = reg1.info.proxy_url.clone();
    let orig_placeholder = reg1.guest_env.get("API_KEY").unwrap().clone();
    let proxy_addr: SocketAddr = orig_proxy_url
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();

    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(
        format!(
            "GET http://127.0.0.1:{port_b}/check HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let resp = read_http_response(&mut s).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");

    let updated_cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec![format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")],
        secrets: initial_cfg.secrets.clone(),
        ..Default::default()
    };
    let outcome = mgr
        .update_network("sb-hot", &updated_cfg, None)
        .await
        .unwrap();
    assert!(!outcome.needs_mitm_ca_install);
    let reg2 = outcome.registration.unwrap();
    assert_eq!(reg2.info.proxy_url, orig_proxy_url);
    assert_eq!(reg2.guest_env.get("API_KEY"), Some(&orig_placeholder));

    let mut s2 = TcpStream::connect(proxy_addr).await.unwrap();
    s2.write_all(
        format!(
            "GET http://127.0.0.1:{port_b}/check HTTP/1.1\r\nHost: 127.0.0.1:{port_b}\r\nAuthorization: Bearer {orig_placeholder}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let resp2 = read_http_response(&mut s2).await;
    assert!(resp2.starts_with("HTTP/1.1 200"), "got: {resp2}");
    assert!(!resp2.contains("sk-secret-v1-alpha"));
    assert!(resp2.contains(&orig_placeholder));

    std::fs::write(secret_file.path(), "sk-secret-v2-beta\n").unwrap();
    let (reg3, reloaded) = mgr.reload_secrets("sb-hot", &[], None).await.unwrap();
    assert_eq!(reloaded, vec!["API_KEY".to_string()]);
    assert_eq!(reg3.info.proxy_url, orig_proxy_url);
    assert_eq!(reg3.guest_env.get("API_KEY"), Some(&orig_placeholder));

    let bad_secret_err = mgr
        .reload_secrets(
            "sb-hot",
            &[SecretPlaceholderConfig {
                name: "API_KEY".to_string(),
                allowed_hosts: vec!["127.0.0.1".to_string()],
                host_file_path: "/nonexistent/path/secret.txt".to_string(),
                ..Default::default()
            }],
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_secret_err, SandboxError::InvalidArgument(_)));

    let unreg_err = mgr
        .reload_secrets("sb-missing", &[], None)
        .await
        .unwrap_err();
    assert!(matches!(unreg_err, SandboxError::FailedPrecondition(_)));

    let disabled = mgr
        .update_network(
            "sb-hot",
            &NetworkConfig {
                enabled: false,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(disabled.registration.is_none());
    assert!(!mgr.is_registered("sb-hot"));
    assert_proxy_closed(proxy_addr).await;

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn update_network_mitm_toggle_preserves_ca_pem_and_rollback_restores_state() {
    let mgr = ProxyManager::with_options(
        DEFAULT_PROXY_BIND_ADDR,
        None,
        PrivateIpPolicy::AllowLoopbackOnly,
        ProxyLimits::default(),
        Arc::new(SystemResolver::default()),
    );

    assert!(mgr.snapshot_network("sb-mitm").unwrap().is_none());
    let mitm_cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["api.openai.com:443".to_string()],
        enable_mitm: true,
        mitm_hosts: vec!["api.openai.com:443".to_string()],
        ..Default::default()
    };
    let out_first = mgr
        .update_network("sb-mitm", &mitm_cfg, None)
        .await
        .unwrap();
    assert!(out_first.needs_mitm_ca_install);
    assert!(mgr.is_registered("sb-mitm"));
    let restored_none = mgr.restore_network("sb-mitm", None).await.unwrap();
    assert!(restored_none.is_none());
    assert!(!mgr.is_registered("sb-mitm"));
    assert_eq!(mgr.active_count(), 0);

    let non_mitm_cfg = NetworkConfig {
        enabled: true,
        allowed_hosts: vec!["example.com:443".to_string()],
        ..Default::default()
    };
    let spec0 = mgr.validate_config(&non_mitm_cfg, None).unwrap().unwrap();
    let reg0 = mgr.register("sb-mitm", spec0).await.unwrap();
    let snap_non_mitm = mgr.snapshot_network("sb-mitm").unwrap();
    assert!(snap_non_mitm.is_some());

    let out_en = mgr
        .update_network("sb-mitm", &mitm_cfg, None)
        .await
        .unwrap();
    assert!(out_en.needs_mitm_ca_install);
    let reg_en = out_en.registration.unwrap();
    assert_ne!(reg_en.info.proxy_url, reg0.info.proxy_url);
    assert!(
        reg_en
            .info
            .mitm_ca_cert_pem
            .contains("-----BEGIN CERTIFICATE-----")
    );

    let restored_non_mitm = mgr
        .restore_network("sb-mitm", snap_non_mitm)
        .await
        .unwrap()
        .expect("listener re-bound on non-MITM rollback");
    assert!(!restored_non_mitm.info.mitm_enabled);
    assert_eq!(
        restored_non_mitm.info.allowed_hosts,
        vec!["example.com:443".to_string()]
    );

    let out_on1 = mgr
        .update_network("sb-mitm", &mitm_cfg, None)
        .await
        .unwrap();
    assert!(out_on1.needs_mitm_ca_install);
    let reg_on1 = out_on1.registration.unwrap();
    let pem1 = reg_on1.info.mitm_ca_cert_pem.clone();
    let mitm_proxy_url = reg_on1.info.proxy_url.clone();
    assert!(pem1.contains("-----BEGIN CERTIFICATE-----"));

    let out_off = mgr
        .update_network("sb-mitm", &non_mitm_cfg, None)
        .await
        .unwrap();
    assert!(!out_off.needs_mitm_ca_install);
    let reg_off = out_off.registration.unwrap();
    assert_eq!(reg_off.info.proxy_url, mitm_proxy_url);
    assert!(!reg_off.info.mitm_enabled);
    assert!(reg_off.info.mitm_ca_cert_pem.is_empty());

    let out_on2 = mgr
        .update_network("sb-mitm", &mitm_cfg, None)
        .await
        .unwrap();
    assert!(
        out_on2.needs_mitm_ca_install,
        "re-enabling MITM after disable must request guest CA re-install"
    );
    let reg_on2 = out_on2.registration.unwrap();
    assert_eq!(reg_on2.info.proxy_url, mitm_proxy_url);
    assert!(reg_on2.info.mitm_enabled);
    assert_eq!(
        reg_on2.info.mitm_ca_cert_pem, pem1,
        "re-enabling MITM must preserve the listener's non-empty CA PEM"
    );

    mgr.unregister("sb-mitm").await;
}

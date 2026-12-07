#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! End-to-end tests for native `pumice-hub` TLS/WSS, optional mTLS client cert
//! enforcement, admin `/v1/fleet/metrics`, loopback Prometheus `/metrics`, and
//! `artifact_store_configured` visibility.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use clap::Parser;
use http::header::{
    AUTHORIZATION, CONNECTION, HOST, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_KEY,
    SEC_WEBSOCKET_VERSION, UPGRADE,
};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use pumice_hub::HubServer;
use pumice_hub::config::{HubArgs, HubConfig};
use pumice_tunnel::{
    MAX_TUNNEL_BODY_BYTES, TunnelMessage, TunnelRequestMeta, TunnelResponseMeta, WsOpcode,
    compute_ws_accept, decode_message, encode_message, generate_ws_key, read_ws_frame,
    write_ws_frame,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

const ADMIN_TOK: &str = "pumice-hub-admin-token-0123456789abcdef";
const HOST_OP_TOK: &str = "host-tls-tunnel-secret-0123456789abc";

struct TestPki {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
}

fn generate_test_pki() -> TestPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Pumice Test Hub CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut cli_params = CertificateParams::new(vec!["hub-client".to_owned()]).unwrap();
    cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

    TestPki {
        ca_pem: ca_cert.pem(),
        server_cert_pem: srv_cert.pem(),
        server_key_pem: srv_key.serialize_pem(),
        client_cert_pem: cli_cert.pem(),
        client_key_pem: cli_key.serialize_pem(),
    }
}

fn build_tls_connector(ca_pem: &str, client_pem: Option<(&str, &str)>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(item.unwrap()).unwrap();
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);

    let cfg = match client_pem {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .map(|r| r.unwrap())
                    .collect();
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(cfg))
}

async fn https_text(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> anyhow::Result<(u16, String)> {
    let stream = TcpStream::connect(addr).await?;
    let sni = ServerName::IpAddress(addr.ip().into());
    let tls_stream = connector.connect(sni, stream).await?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls_stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let body_bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, addr.to_string());
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if !body_bytes.is_empty() {
        builder = builder.header(http::header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(Bytes::from(body_bytes)))?;
    let resp = sender.send_request(req).await?;
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

async fn https_json(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let (status, text) = https_text(addr, connector, method, path, bearer, body)
        .await
        .expect("HTTPS request failed");
    let val = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, val)
}

async fn http_plain_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&raw[..sep]).unwrap();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = String::from_utf8_lossy(&raw[sep + 4..]).into_owned();
    (status, body)
}

async fn connect_wss_tunnel(
    addr: SocketAddr,
    connector: &TlsConnector,
    host_id: &str,
    bearer: &str,
) -> hyper::upgrade::Upgraded {
    let stream = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::IpAddress(addr.ip().into());
    let tls_stream = connector.connect(sni, stream).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls_stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let ws_key = generate_ws_key().unwrap();
    let expected_accept = compute_ws_accept(&ws_key);
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!("/v1/fleet/hosts/{host_id}/tunnel"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(&addr.to_string()).unwrap());
    req.headers_mut().insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bearer}")).unwrap(),
    );
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    req.headers_mut()
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_VERSION, HeaderValue::from_static("13"));
    req.headers_mut()
        .insert(SEC_WEBSOCKET_KEY, HeaderValue::from_str(&ws_key).unwrap());

    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp.headers()
            .get(SEC_WEBSOCKET_ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        expected_accept
    );
    hyper::upgrade::on(resp).await.unwrap()
}

#[derive(Clone)]
struct MiniTunnelHost {
    node_id: String,
    sandboxes: Arc<Mutex<HashMap<String, String>>>,
    seq: Arc<AtomicUsize>,
}

impl MiniTunnelHost {
    fn new(node_id: &str) -> Self {
        Self {
            node_id: node_id.to_owned(),
            sandboxes: Arc::new(Mutex::new(HashMap::new())),
            seq: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn handle(&self, meta: &TunnelRequestMeta) -> (u16, Value) {
        match (meta.method.as_str(), meta.path_and_query.as_str()) {
            ("GET", "/v1/node/status") => (
                200,
                json!({
                    "node_id": self.node_id,
                    "daemon_version": "0.7.0",
                    "arch": std::env::consts::ARCH,
                    "labels": { "tier": "untrusted-pr" },
                    "kvm_available": true,
                    "assets_valid": true,
                    "rootfs_fs_mode": "ext4",
                    "ficlone_supported": true,
                    "mem_total_mib": 16_384,
                    "mem_available_mib": 12_288,
                    "mem_reserve_mib": 1024,
                    "active_sandboxes": self.sandboxes.lock().unwrap().len(),
                    "max_sandboxes": 16,
                    "spare_pool_warm": 1,
                    "artifact_store_configured": true,
                    "warm_checkpoints": [],
                    "cache_keys": [],
                }),
            ),
            ("POST", "/v1/sandboxes") => {
                let id = format!("sb-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
                self.sandboxes
                    .lock()
                    .unwrap()
                    .insert(id.clone(), "running".to_owned());
                (201, json!({ "sandbox": { "id": id } }))
            }
            ("POST", "/v1/lease-tokens") => {
                let tid = format!("lstok-{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
                (
                    201,
                    json!({ "token_id": tid, "token": format!("pm_ls_{tid}") }),
                )
            }
            ("DELETE", path)
                if path.starts_with("/v1/lease-tokens/") || path.starts_with("/v1/sandboxes/") =>
            {
                (200, json!({ "deleted": true }))
            }
            (m, p) => (404, json!({ "error": format!("unhandled {m} {p}") })),
        }
    }
}

#[tokio::test]
async fn https_wss_tunnel_metrics_and_admin_auth() {
    let pki = generate_test_pki();
    let tmp = TempDir::new().unwrap();
    let srv_cert = tmp.path().join("server.crt");
    let srv_key = tmp.path().join("server.key");
    let tok_path = tmp.path().join("host-op.tok");
    let db_path = tmp.path().join("hub.db");
    fs::write(&srv_cert, &pki.server_cert_pem).unwrap();
    fs::write(&srv_key, &pki.server_key_pem).unwrap();
    fs::write(&tok_path, HOST_OP_TOK).unwrap();

    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--allow-remote",
        "--db-path",
        db_path.to_str().unwrap(),
        "--bootstrap-admin-token",
        ADMIN_TOK,
        "--heartbeat-interval-secs",
        "300",
        "--reaper-interval-secs",
        "300",
        "--tls-cert",
        srv_cert.to_str().unwrap(),
        "--tls-key",
        srv_key.to_str().unwrap(),
        "--metrics-bind",
        "127.0.0.1:0",
    ]);
    let server = HubServer::bind(HubConfig::from_cli(args)).await.unwrap();
    assert!(server.tls_enabled());
    let hub_addr = server.local_addr();
    let metrics_addr = server.metrics_addr().expect("metrics listener bound");
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await
            .unwrap();
    });

    let tls = build_tls_connector(&pki.ca_pem, None);

    // Non-admin token must get 403 on `/v1/fleet/metrics`.
    let (st, dev_tok_resp) = https_json(
        hub_addr,
        &tls,
        "POST",
        "/v1/fleet/api-tokens",
        Some(ADMIN_TOK),
        Some(json!({ "name": "dev-ro", "role": "DEVELOPER" })),
    )
    .await;
    assert_eq!(st, 201, "mint dev token failed: {dev_tok_resp}");
    let dev_tok = dev_tok_resp["token"].as_str().unwrap().to_owned();
    let (st, _) = https_text(
        hub_addr,
        &tls,
        "GET",
        "/v1/fleet/metrics",
        Some(&dev_tok),
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, 403);

    // Enroll tunneled host and connect WSS reverse tunnel over TLS.
    let (st, enroll) = https_json(
        hub_addr,
        &tls,
        "POST",
        "/v1/fleet/hosts",
        Some(ADMIN_TOK),
        Some(json!({
            "host_id": "host-tls-1",
            "endpoint_url": "tunnel://host-tls-1",
            "auth_token_ref": format!("file:{}", tok_path.display()),
        })),
    )
    .await;
    assert_eq!(st, 201, "enroll={enroll}");

    let upgraded = connect_wss_tunnel(hub_addr, &tls, "host-tls-1", HOST_OP_TOK).await;
    let host = MiniTunnelHost::new("host-tls-1");
    let (stop_host_tx, mut stop_host_rx) = oneshot::channel::<()>();
    let host_task = tokio::spawn(async move {
        let mut io = TokioIo::new(upgraded);
        loop {
            let frame = tokio::select! {
                _ = &mut stop_host_rx => break,
                res = read_ws_frame(&mut io, false, MAX_TUNNEL_BODY_BYTES + 512 * 1024) => {
                    match res {
                        Ok(Some(f)) => f,
                        _ => break,
                    }
                }
            };
            if frame.opcode == WsOpcode::Binary
                && let Ok(TunnelMessage::Request {
                    request_id, meta, ..
                }) = decode_message(frame.payload)
            {
                let (status, val) = host.handle(&meta);
                let encoded = encode_message(&TunnelMessage::Response {
                    request_id,
                    meta: TunnelResponseMeta {
                        status,
                        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    },
                    body: Bytes::from(serde_json::to_vec(&val).unwrap()),
                })
                .unwrap();
                let _ = write_ws_frame(&mut io, WsOpcode::Binary, &encoded, true).await;
            }
        }
    });

    // Wait for initial WSS poll to populate READY + artifact_store_configured=true.
    let mut ready = false;
    for _ in 0..40 {
        let (st, list) = https_json(
            hub_addr,
            &tls,
            "GET",
            "/v1/fleet/hosts",
            Some(ADMIN_TOK),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let h = &list["hosts"][0];
        if h["state"] == "READY"
            && h["tunnel_connected"] == true
            && h["artifact_store_configured"] == true
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready,
        "WSS host failed to report READY + artifact_store_configured"
    );

    // Exercise no_host (DIRECT) and ok + release (PROXY) lease counters.
    let (st, _) = https_json(
        hub_addr,
        &tls,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "tls-direct-skip",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "DIRECT",
        })),
    )
    .await;
    assert_eq!(st, 503);

    let (st, lease_resp) = https_json(
        hub_addr,
        &tls,
        "POST",
        "/v1/fleet/leases",
        Some(ADMIN_TOK),
        Some(json!({
            "idempotency_key": "tls-proxy-ok",
            "labels": { "tier": "untrusted-pr" },
            "workspace_branch": "pr/1",
            "access_mode": "PROXY",
        })),
    )
    .await;
    assert_eq!(st, 201, "lease_resp={lease_resp}");
    let lease_id = lease_resp["lease"]["lease_id"].as_str().unwrap();

    let (st, _) = https_json(
        hub_addr,
        &tls,
        "DELETE",
        &format!("/v1/fleet/leases/{lease_id}"),
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Verify both authenticated HTTPS `/v1/fleet/metrics` and loopback `/metrics`.
    let (admin_m_st, admin_metrics) = https_text(
        hub_addr,
        &tls,
        "GET",
        "/v1/fleet/metrics",
        Some(ADMIN_TOK),
        None,
    )
    .await
    .unwrap();
    assert_eq!(admin_m_st, 200);

    let (loop_m_st, loop_metrics) = http_plain_get(metrics_addr, "/metrics").await;
    assert_eq!(loop_m_st, 200);
    assert_eq!(admin_metrics, loop_metrics);

    for expected in [
        "pumice_hub_hosts_tunnel_connected 1",
        "pumice_hub_hosts_artifact_store_configured 1",
        "pumice_hub_tunnels_events_total{result=\"connected\"} 1",
        "pumice_hub_leases_created_total{result=\"ok\"} 1",
        "pumice_hub_leases_created_total{result=\"no_host\"} 1",
        "pumice_hub_leases_released_total 1",
    ] {
        assert!(
            loop_metrics.contains(expected),
            "missing metric `{expected}` in:\n{loop_metrics}"
        );
    }

    let _ = stop_host_tx.send(());
    let _ = host_task.await;
    let _ = hub_tx.send(());
    let _ = hub_task.await;
}

#[tokio::test]
async fn mtls_requires_valid_client_certificate() {
    let pki = generate_test_pki();
    let tmp = TempDir::new().unwrap();
    let ca_cert = tmp.path().join("ca.pem");
    let srv_cert = tmp.path().join("server.crt");
    let srv_key = tmp.path().join("server.key");
    let db_path = tmp.path().join("hub.db");
    fs::write(&ca_cert, &pki.ca_pem).unwrap();
    fs::write(&srv_cert, &pki.server_cert_pem).unwrap();
    fs::write(&srv_key, &pki.server_key_pem).unwrap();

    let args = HubArgs::parse_from([
        "pumice-hub",
        "--bind",
        "127.0.0.1:0",
        "--db-path",
        db_path.to_str().unwrap(),
        "--bootstrap-admin-token",
        ADMIN_TOK,
        "--heartbeat-interval-secs",
        "300",
        "--reaper-interval-secs",
        "300",
        "--tls-cert",
        srv_cert.to_str().unwrap(),
        "--tls-key",
        srv_key.to_str().unwrap(),
        "--tls-client-ca",
        ca_cert.to_str().unwrap(),
    ]);
    let server = HubServer::bind(HubConfig::from_cli(args)).await.unwrap();
    let hub_addr = server.local_addr();
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await
            .unwrap();
    });

    let no_cert_tls = build_tls_connector(&pki.ca_pem, None);
    let no_cert_res = https_text(
        hub_addr,
        &no_cert_tls,
        "GET",
        "/v1/fleet/status",
        Some(ADMIN_TOK),
        None,
    )
    .await;
    assert!(
        no_cert_res.is_err(),
        "expected mTLS rejection without client certificate, got {no_cert_res:?}"
    );

    let with_cert_tls = build_tls_connector(
        &pki.ca_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    );
    let (status, body) = https_text(
        hub_addr,
        &with_cert_tls,
        "GET",
        "/v1/fleet/status",
        Some(ADMIN_TOK),
        None,
    )
    .await
    .expect("mTLS client with valid cert should succeed");
    assert_eq!(status, 200, "unexpected body: {body}");

    let _ = hub_tx.send(());
    let _ = hub_task.await;
}

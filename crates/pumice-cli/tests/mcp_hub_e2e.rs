#![cfg(target_os = "linux")]
#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! End-to-end tests for `pumice mcp --hub` fleet-leased MCP bridging and cleanup.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1 as hyper_client;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use pumice_cli::mcp_hub::{HubMcpOptions, serve_hub_mcp_io};
use pumice_hub::HubServer;
use pumice_hub::config::HubConfig;
use pumice_hub::poller::poll_once;
use pumice_hub::state::LeaseState;
use pumice_hub::store::FleetStore;
use pumice_hub::store::sqlite::SqliteFleetStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const ADMIN_TOKEN: &str = "pumice-hub-mcp-e2e-admin-token-0123456789abcdef";
const HOST_TOKEN: &str = "host-mcp-e2e-operator-secret-token";
const LEASE_TOKEN: &str = "pm_ls_mcp_e2e_mock";

#[derive(Default)]
struct MockHostState {
    seq: AtomicUsize,
    allow_mcp_minted: AtomicBool,
    mcp_calls: AtomicUsize,
    sandboxes: Mutex<Vec<String>>,
}

async fn spawn_mock_mcp_host() -> (String, Arc<MockHostState>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockHostState::default());
    let state_srv = Arc::clone(&state);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let st = Arc::clone(&state_srv);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                            let st = Arc::clone(&st);
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_owned();
                                let auth = req.headers()
                                    .get(AUTHORIZATION)
                                    .and_then(|v| v.to_str().ok())
                                    .map(ToOwned::to_owned);
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default();

                                let (status, val) = match (method.as_str(), path.as_str()) {
                                    ("GET", "/v1/node/status") => (200, json!({
                                        "node_id": "mcp-host-1",
                                        "daemon_version": "0.7.0",
                                        "arch": std::env::consts::ARCH,
                                        "labels": { "tier": "dev" },
                                        "kvm_available": true,
                                        "assets_valid": true,
                                        "rootfs_fs_mode": "ext4",
                                        "ficlone_supported": true,
                                        "mem_total_mib": 16_384,
                                        "mem_available_mib": 12_288,
                                        "mem_reserve_mib": 1024,
                                        "active_sandboxes": 0,
                                        "max_sandboxes": 16,
                                        "spare_pool_warm": 1,
                                        "artifact_store_configured": false,
                                        "warm_checkpoints": [],
                                        "cache_keys": [],
                                    })),
                                    ("POST", "/v1/sandboxes") => {
                                        let n = st.seq.fetch_add(1, Ordering::Relaxed) + 1;
                                        let id = format!("sb-mcp-{n}");
                                        st.sandboxes.lock().unwrap().push(id.clone());
                                        (201, json!({ "sandbox": { "id": id } }))
                                    }
                                    ("POST", "/v1/lease-tokens") => {
                                        let req_json: Value = serde_json::from_slice(&body_bytes).unwrap();
                                        if req_json["allow_mcp"].as_bool() == Some(true) {
                                            st.allow_mcp_minted.store(true, Ordering::Relaxed);
                                        }
                                        let n = st.seq.fetch_add(1, Ordering::Relaxed) + 1;
                                        (201, json!({ "token_id": format!("lt-{n}"), "token": LEASE_TOKEN }))
                                    }
                                    ("DELETE", p) if p.starts_with("/v1/lease-tokens/") || p.starts_with("/v1/sandboxes/") => {
                                        (200, json!({ "deleted": true }))
                                    }
                                    ("POST", "/mcp") => {
                                        if auth.as_deref() != Some(&format!("Bearer {LEASE_TOKEN}")) {
                                            (403, json!({ "error": "invalid lease token" }))
                                        } else {
                                            st.mcp_calls.fetch_add(1, Ordering::Relaxed);
                                            let rpc: Value = serde_json::from_slice(&body_bytes).unwrap();
                                            let id = rpc["id"].clone();
                                            let res = match rpc["method"].as_str() {
                                                Some("initialize") => json!({ "protocolVersion": "2024-11-05", "serverInfo": { "name": "pumice-mock" } }),
                                                Some("tools/list") => json!({ "tools": [{ "name": "sandbox_exec" }] }),
                                                _ => json!({ "ok": true }),
                                            };
                                            (200, json!({ "jsonrpc": "2.0", "id": id, "result": res }))
                                        }
                                    }
                                    _ => (404, json!({ "error": "not found" })),
                                };
                                let resp = http::Response::builder()
                                    .status(status)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(http_body_util::Full::new(Bytes::from(serde_json::to_vec(&val).unwrap())))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });

    (format!("http://{addr}"), state, stop_tx)
}

async fn setup_hub_with_host(
    host_url: &str,
) -> (String, Arc<SqliteFleetStore>, oneshot::Sender<()>, TempDir) {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(SqliteFleetStore::open_in_memory().unwrap());
    let store_dyn: Arc<dyn FleetStore> = store.clone();
    let cfg = HubConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        allow_remote: false,
        db_path: tmp.path().join("hub.db"),
        bootstrap_admin_token: Some(ADMIN_TOKEN.to_owned()),
        heartbeat_interval_secs: 60,
        heartbeat_timeout_secs: 180,
        reaper_interval_secs: 60,
        oidc_jwks_url: "http://127.0.0.1:9/unused-jwks".to_owned(),
        oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
        oidc_audience: "pumice-hub".to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 30,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let hub = HubServer::bind_with_store(cfg, store_dyn).await.unwrap();
    let hub_addr = hub.local_addr();
    let hub_state = hub.state().clone();
    let (stop_hub, rx_hub) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = hub
            .serve_with_shutdown(async move {
                let _ = rx_hub.await;
            })
            .await;
    });

    // Enroll host via HTTP API.
    let tcp = TcpStream::connect(hub_addr).await.unwrap();
    let (mut sender, conn) = hyper_client::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/fleet/hosts")
        .header(HOST, hub_addr.to_string())
        .header(AUTHORIZATION, format!("Bearer {ADMIN_TOKEN}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&json!({
                "host_id": "mcp-host-1",
                "endpoint_url": host_url,
                "auth_token_ref": HOST_TOKEN,
            }))
            .unwrap(),
        )))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let _ = poll_once(&hub_state).await;

    (format!("http://{hub_addr}"), store, stop_hub, tmp)
}

#[tokio::test]
async fn mcp_hub_acquires_ephemeral_lease_bridges_jsonrpc_and_releases_on_eof() {
    let (host_url, host_st, stop_host) = spawn_mock_mcp_host().await;
    let (hub_url, store, stop_hub, _tmp) = setup_hub_with_host(&host_url).await;

    let stdin_data = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
    );
    let reader = BufReader::new(stdin_data.as_bytes());
    let (writer_client, mut writer_host) = tokio::io::duplex(8192);
    let mut labels = BTreeMap::new();
    labels.insert("tier".to_owned(), "dev".to_owned());

    let opts = HubMcpOptions {
        hub_url: Some(hub_url),
        hub_token: Some(ADMIN_TOKEN.to_owned()),
        labels,
        ..Default::default()
    };
    let read_task = tokio::spawn(async move {
        let mut out = String::new();
        writer_host.read_to_string(&mut out).await.unwrap();
        out
    });

    serve_hub_mcp_io(opts, reader, writer_client).await.unwrap();
    let stdout = read_task.await.unwrap();

    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line on stdout"))
        .collect();
    assert_eq!(lines.len(), 2);
    assert!(
        lines
            .iter()
            .any(|v| v["id"] == 1 && v["result"]["serverInfo"]["name"] == "pumice-mock")
    );
    assert!(
        lines
            .iter()
            .any(|v| v["id"] == 2 && v["result"]["tools"][0]["name"] == "sandbox_exec")
    );
    assert!(host_st.allow_mcp_minted.load(Ordering::Relaxed));
    assert_eq!(host_st.mcp_calls.load(Ordering::Relaxed), 2);

    let leases = store.list_leases(None).unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].state, LeaseState::Completed);

    let _ = stop_hub.send(());
    let _ = stop_host.send(());
}

#[tokio::test]
async fn mcp_hub_attach_lease_id_does_not_release_on_eof() {
    let (host_url, host_st, stop_host) = spawn_mock_mcp_host().await;
    let (hub_url, store, stop_hub, _tmp) = setup_hub_with_host(&host_url).await;

    // Pre-create a RUNNING lease with allow_mcp=true via Hub API.
    let addr_str = hub_url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr_str).await.unwrap();
    let payload = serde_json::to_vec(&json!({
        "idempotency_key": "attach-mcp-lease",
        "labels": { "tier": "dev" },
        "access_mode": "PROXY",
        "allow_cas_sync": false,
        "allow_mcp": true,
    }))
    .unwrap();
    let req = format!(
        "POST /v1/fleet/leases HTTP/1.1\r\nHost: {addr_str}\r\nAuthorization: Bearer {ADMIN_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let created: Value = serde_json::from_slice(&raw[sep + 4..]).unwrap();
    let lease_id = created["lease"]["lease_id"].as_str().unwrap().to_owned();

    let reader =
        BufReader::new("{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}\n".as_bytes());
    let (writer_client, mut writer_host) = tokio::io::duplex(4096);
    let read_task = tokio::spawn(async move {
        let mut out = String::new();
        writer_host.read_to_string(&mut out).await.unwrap();
        out
    });

    let opts = HubMcpOptions {
        hub_url: Some(hub_url),
        hub_token: Some(ADMIN_TOKEN.to_owned()),
        lease_id: Some(lease_id.clone()),
        ..Default::default()
    };
    serve_hub_mcp_io(opts, reader, writer_client).await.unwrap();
    let stdout = read_task.await.unwrap();
    let resp: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(resp["id"], 9);
    assert_eq!(host_st.mcp_calls.load(Ordering::Relaxed), 1);

    let lease = store.get_lease(&lease_id).unwrap();
    assert_eq!(lease.state, LeaseState::Running);

    let _ = stop_hub.send(());
    let _ = stop_host.send(());
}

#[test]
fn mcp_config_hub_cli_emits_claude_and_codex_snippets() {
    let codex = Command::new(env!("CARGO_BIN_EXE_pumice"))
        .args([
            "mcp",
            "config",
            "--client",
            "codex",
            "--hub",
            "https://hub.example:8444",
            "--label",
            "tier=dev",
        ])
        .output()
        .unwrap();
    assert!(
        codex.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&codex.stderr)
    );
    let toml = String::from_utf8(codex.stdout).unwrap();
    assert!(toml.contains("[mcp_servers.pumice]"));
    assert!(toml.contains("\"--hub\", \"https://hub.example:8444\""));
    assert!(toml.contains("\"--label\", \"tier=dev\""));
    assert!(toml.contains("PUMICE_HUB_TOKEN = \"${PUMICE_HUB_TOKEN}\""));

    let claude = Command::new(env!("CARGO_BIN_EXE_pumice"))
        .args([
            "mcp",
            "config",
            "--client",
            "claude-code",
            "--hub",
            "https://hub.example:8444",
            "--lease-id",
            "ls_123",
        ])
        .output()
        .unwrap();
    assert!(claude.status.success());
    let cfg: Value = serde_json::from_slice(&claude.stdout).unwrap();
    assert_eq!(cfg["mcpServers"]["pumice"]["command"], "pumice");
    assert_eq!(
        cfg["mcpServers"]["pumice"]["env"]["PUMICE_HUB_TOKEN"],
        "${PUMICE_HUB_TOKEN}"
    );
}

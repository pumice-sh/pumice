#![cfg(target_os = "linux")]
#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

//! End-to-end CLI test driving the real `pumice` binary against an in-process `pumice-hub`
//! (`SqliteFleetStore`) and a mock `pumiced` host server.

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pumice_hub::HubServer;
use pumice_hub::config::HubConfig;
use pumice_hub::poller::poll_once;
use pumice_hub::state::{HostState, LeaseState};
use pumice_hub::store::FleetStore;
use pumice_hub::store::sqlite::SqliteFleetStore;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const ADMIN_TOKEN: &str = "pumice-hub-cli-e2e-admin-token-0123456789abcdef";
const HOST_TOKEN: &str = "host-cli-e2e-operator-secret-token";

#[derive(Default)]
struct MockDaemonState {
    next_seq: u64,
    sandboxes: BTreeSet<String>,
    lease_tokens: BTreeSet<String>,
    warm_checkpoints: Vec<(String, String)>,
    cache_keys: BTreeSet<String>,
    disks: BTreeSet<String>,
}

async fn spawn_mock_pumiced() -> (String, Arc<Mutex<MockDaemonState>>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockDaemonState::default()));
    let state_bg = Arc::clone(&state);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break };
                    let st = Arc::clone(&state_bg);
                    tokio::spawn(async move {
                        let mut raw = Vec::new();
                        let mut tmp_buf = [0_u8; 4096];
                        let header_end;
                        loop {
                            let Ok(n) = stream.read(&mut tmp_buf).await else { return };
                            if n == 0 {
                                return;
                            }
                            raw.extend_from_slice(&tmp_buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = pos + 4;
                                break;
                            }
                        }
                        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                        let content_len = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        while raw.len() < header_end + content_len {
                            let Ok(n) = stream.read(&mut tmp_buf).await else { return };
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&tmp_buf[..n]);
                        }
                        let body_slice = &raw[header_end..raw.len().min(header_end + content_len)];
                        let first_line = head.lines().next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");

                        let (status, body) = match (method, path) {
                            ("GET", "/v1/node/status") => {
                                let guard = st.lock().unwrap();
                                let active = guard.sandboxes.len();
                                let warm: Vec<Value> = guard
                                    .warm_checkpoints
                                    .iter()
                                    .map(|(cp, hash)| {
                                        json!({ "checkpoint_id": cp, "warm_spec_hash": hash })
                                    })
                                    .collect();
                                let caches: Vec<String> =
                                    guard.cache_keys.iter().cloned().collect();
                                (
                                    "200 OK",
                                    json!({
                                        "node_id": "cli-node-1",
                                        "daemon_version": "0.5.0",
                                        "arch": std::env::consts::ARCH,
                                        "labels": { "tier": "untrusted-pr" },
                                        "kvm_available": true,
                                        "assets_valid": true,
                                        "rootfs_fs_mode": "ext4",
                                        "ficlone_supported": true,
                                        "mem_total_mib": 16384,
                                        "mem_available_mib": 12000,
                                        "mem_reserve_mib": 1024,
                                        "active_sandboxes": active,
                                        "max_sandboxes": 32,
                                        "spare_pool_warm": 2,
                                        "warm_checkpoints": warm,
                                        "cache_keys": caches,
                                    }),
                                )
                            }
                            ("POST", "/v1/sandboxes") => {
                                let mut guard = st.lock().unwrap();
                                guard.next_seq += 1;
                                let id = format!("sb-cli-{}", guard.next_seq);
                                guard.sandboxes.insert(id.clone());
                                ("201 Created", json!({ "sandbox": { "id": id } }))
                            }
                            ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/run") => {
                                (
                                    "200 OK",
                                    json!({ "exit_code": 0, "timed_out": false, "stdout": "ok", "stderr": "" }),
                                )
                            }
                            ("POST", p) if p.starts_with("/v1/sandboxes/") && p.ends_with("/checkpoints") => {
                                let req: Value = serde_json::from_slice(body_slice).unwrap();
                                let mut guard = st.lock().unwrap();
                                guard.next_seq += 1;
                                let cp_id = format!("cp-cli-{}", guard.next_seq);
                                let hash = req["labels"]["pumice.warm_spec_hash"]
                                    .as_str()
                                    .unwrap()
                                    .to_owned();
                                guard.warm_checkpoints.push((cp_id.clone(), hash));
                                ("201 Created", json!({ "checkpoint": { "id": cp_id } }))
                            }
                            ("POST", "/v1/disks") => {
                                let req: Value = serde_json::from_slice(body_slice).unwrap();
                                let id = req["id"].as_str().unwrap().to_owned();
                                st.lock().unwrap().disks.insert(id.clone());
                                ("201 Created", json!({ "disk": { "id": id } }))
                            }
                            ("DELETE", p) if p.starts_with("/v1/disks/") => {
                                let did = p.trim_start_matches("/v1/disks/");
                                st.lock().unwrap().disks.remove(did);
                                ("200 OK", json!({ "deleted": true }))
                            }
                            ("POST", "/v1/caches") => {
                                let req: Value = serde_json::from_slice(body_slice).unwrap();
                                let key = req["cache_key"].as_str().unwrap().to_owned();
                                st.lock().unwrap().cache_keys.insert(key.clone());
                                ("201 Created", json!({ "cache": { "cache_key": key, "read_only": true } }))
                            }
                            ("DELETE", p) if p.starts_with("/v1/caches/") => {
                                let key = p.trim_start_matches("/v1/caches/");
                                st.lock().unwrap().cache_keys.remove(key);
                                ("200 OK", json!({ "cache_key": key, "deleted": true }))
                            }
                            ("POST", p) if p.starts_with("/v1/checkpoints/") && p.ends_with("/fork") => {
                                let mut guard = st.lock().unwrap();
                                guard.next_seq += 1;
                                let id = format!("sb-cli-{}", guard.next_seq);
                                guard.sandboxes.insert(id.clone());
                                ("201 Created", json!({ "sandbox": { "id": id } }))
                            }
                            ("POST", "/v1/lease-tokens") => {
                                let mut guard = st.lock().unwrap();
                                guard.next_seq += 1;
                                let tid = format!("lstok-cli-{}", guard.next_seq);
                                guard.lease_tokens.insert(tid.clone());
                                ("201 Created", json!({ "token_id": tid, "token": format!("pm_ls_{tid}") }))
                            }
                            ("DELETE", p) if p.starts_with("/v1/lease-tokens/") => {
                                let tid = p.trim_start_matches("/v1/lease-tokens/");
                                st.lock().unwrap().lease_tokens.remove(tid);
                                ("200 OK", json!({ "deleted": true }))
                            }
                            ("DELETE", p) if p.starts_with("/v1/sandboxes/") => {
                                let sid = p.trim_start_matches("/v1/sandboxes/");
                                st.lock().unwrap().sandboxes.remove(sid);
                                ("200 OK", json!({ "deleted": true }))
                            }
                            _ => ("404 Not Found", json!({ "error": "not found" })),
                        };

                        let payload = serde_json::to_vec(&body).unwrap();
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&payload).await;
                    });
                }
            }
        }
    });

    (format!("http://{addr}"), state, stop_tx)
}

async fn run_pumice_json(args: Vec<String>) -> Value {
    tokio::task::spawn_blocking(move || {
        let out = Command::new(env!("CARGO_BIN_EXE_pumice"))
            .args(&args)
            .output()
            .expect("failed running pumice binary");
        assert!(
            out.status.success(),
            "pumice {:?} failed ({}): stdout={}, stderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid JSON from pumice {:?}: {e}\nstdout={}",
                args,
                String::from_utf8_lossy(&out.stdout)
            )
        })
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn fleet_cli_round_trip_against_real_pumice_hub() {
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

    let (daemon_url, daemon_state, stop_daemon) = spawn_mock_pumiced().await;
    let hub = HubServer::bind_with_store(cfg, store_dyn).await.unwrap();
    let hub_url = format!("http://{}", hub.local_addr());
    let hub_state = hub.state().clone();
    let (stop_hub, rx_hub) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        hub.serve_with_shutdown(async move {
            let _ = rx_hub.await;
        })
        .await
    });

    // Give the listener a brief yield, then exercise the CLI end-to-end.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 1. Enroll host via CLI.
    let enrolled = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "host".to_owned(),
        "add".to_owned(),
        "node-cli-1".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--endpoint".to_owned(),
        daemon_url,
        "--auth-token-ref".to_owned(),
        HOST_TOKEN.to_owned(),
        "--arch".to_owned(),
        std::env::consts::ARCH.to_owned(),
        "--label".to_owned(),
        "tier=untrusted-pr".to_owned(),
        "--max-sandboxes".to_owned(),
        "32".to_owned(),
    ])
    .await;
    assert_eq!(enrolled["host_id"], "node-cli-1");
    assert_eq!(enrolled["state"], "ENROLLING");

    // Poll mock pumiced once so host transitions READY.
    assert_eq!(poll_once(&hub_state).await, 1);
    assert_eq!(
        store.get_host("node-cli-1").unwrap().state,
        HostState::Ready
    );

    let hosts_ls = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "host".to_owned(),
        "ls".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(hosts_ls["hosts"].as_array().unwrap().len(), 1);

    let status_json = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "status".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(status_json["ready_hosts"], 1);

    // 2. Drain -> inspect -> undrain via CLI.
    let drained = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "host".to_owned(),
        "drain".to_owned(),
        "node-cli-1".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(drained["state"], "DRAINING");
    assert_eq!(
        store.get_host("node-cli-1").unwrap().state,
        HostState::Draining
    );

    let undrained = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "host".to_owned(),
        "undrain".to_owned(),
        "node-cli-1".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(undrained["state"], "READY");

    // 3. OIDC policy add -> ls -> rm.
    let policy = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "oidc".to_owned(),
        "add".to_owned(),
        "pr-ro".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--repo-pattern".to_owned(),
        "pumice-sh/*".to_owned(),
        "--target-tier".to_owned(),
        "untrusted-pr".to_owned(),
        "--max-lease-ttl".to_owned(),
        "30m".to_owned(),
    ])
    .await;
    let policy_id = policy["policy_id"].as_str().unwrap().to_owned();
    let policies = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "oidc".to_owned(),
        "ls".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(policies["policies"].as_array().unwrap().len(), 1);
    let _ = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "oidc".to_owned(),
        "rm".to_owned(),
        policy_id,
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert!(store.list_oidc_policies(None).unwrap().is_empty());

    // 4. Hub API token mint -> ls -> revoke.
    let minted = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "token".to_owned(),
        "mint".to_owned(),
        "ci-runner".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--role".to_owned(),
        "ci-runner".to_owned(),
        "--allowed-tier".to_owned(),
        "untrusted-pr".to_owned(),
        "--ttl".to_owned(),
        "1h".to_owned(),
    ])
    .await;
    let hub_token_id = minted["token_id"].as_str().unwrap().to_owned();
    let hub_token_raw = minted["token"].as_str().unwrap().to_owned();
    assert!(hub_token_raw.starts_with("pm_hub_"));

    let tok_ls = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "token".to_owned(),
        "ls".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(tok_ls["tokens"].as_array().unwrap().len(), 1);

    let _ = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "token".to_owned(),
        "revoke".to_owned(),
        hub_token_id,
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;

    // 4b. Warm dry-run and live prewarm + CacheKey refresh via CLI.
    let dry_warm = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "warm".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--oci-image-digest".to_owned(),
        "sha256:rust-1.85".to_owned(),
        "--setup-script".to_owned(),
        "cargo fetch".to_owned(),
        "--arch".to_owned(),
        std::env::consts::ARCH.to_owned(),
        "--vcpu".to_owned(),
        "2".to_owned(),
        "--mem-mib".to_owned(),
        "512".to_owned(),
        "--label".to_owned(),
        "tier=untrusted-pr".to_owned(),
        "--dry-run".to_owned(),
    ])
    .await;
    assert_eq!(dry_warm["matched_hosts"], 1);
    assert_eq!(dry_warm["results"][0]["c0_status"], "DRY_RUN");

    let live_warm = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "warm".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--oci-image-digest".to_owned(),
        "sha256:rust-1.85".to_owned(),
        "--setup-script".to_owned(),
        "cargo fetch".to_owned(),
        "--arch".to_owned(),
        std::env::consts::ARCH.to_owned(),
        "--vcpu".to_owned(),
        "2".to_owned(),
        "--mem-mib".to_owned(),
        "512".to_owned(),
        "--label".to_owned(),
        "tier=untrusted-pr".to_owned(),
        "--cache-key".to_owned(),
        "cargo-main".to_owned(),
        "--cache-size-mib".to_owned(),
        "256".to_owned(),
        "--cache-refresh-script".to_owned(),
        "cargo fetch --locked".to_owned(),
    ])
    .await;
    assert_eq!(live_warm["warmed_hosts"], 1);
    assert_eq!(live_warm["failed_hosts"], 0);
    assert_eq!(live_warm["results"][0]["c0_status"], "WARMED");
    assert_eq!(live_warm["results"][0]["cache_status"], "WARMED");
    assert!(daemon_state.lock().unwrap().disks.is_empty());
    assert!(daemon_state.lock().unwrap().sandboxes.is_empty());
    assert!(
        daemon_state
            .lock()
            .unwrap()
            .cache_keys
            .contains("cargo-main")
    );

    // 5. Lease create -> ls -> inspect -> release.
    let created_lease = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "lease".to_owned(),
        "create".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
        "--repo".to_owned(),
        "pumice-sh/pumice".to_owned(),
        "--pr".to_owned(),
        "99".to_owned(),
        "--branch".to_owned(),
        "pr/99".to_owned(),
        "--label".to_owned(),
        "tier=untrusted-pr".to_owned(),
        "--ttl".to_owned(),
        "10m".to_owned(),
        "--allow-mcp".to_owned(),
    ])
    .await;
    let lease_id = created_lease["lease"]["lease_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created_lease["lease"]["state"], "RUNNING");
    assert_eq!(created_lease["lease"]["host_id"], "node-cli-1");
    assert!(created_lease["direct"]["lease_token"].as_str().is_some());
    assert_eq!(daemon_state.lock().unwrap().sandboxes.len(), 1);
    assert_eq!(daemon_state.lock().unwrap().lease_tokens.len(), 1);

    let leases_ls = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "lease".to_owned(),
        "ls".to_owned(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(leases_ls["leases"].as_array().unwrap().len(), 1);

    let inspected = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "lease".to_owned(),
        "inspect".to_owned(),
        lease_id.clone(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(inspected["lease_id"], lease_id);

    let released = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "lease".to_owned(),
        "release".to_owned(),
        lease_id.clone(),
        "--hub".to_owned(),
        hub_url.clone(),
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(released["released"], true);
    assert_eq!(released["state"], "COMPLETED");
    assert_eq!(
        store.get_lease(&lease_id).unwrap().state,
        LeaseState::Completed
    );
    assert!(daemon_state.lock().unwrap().sandboxes.is_empty());
    assert!(daemon_state.lock().unwrap().lease_tokens.is_empty());

    // 6. Remove host after lease is completed.
    let rm_host = run_pumice_json(vec![
        "--json".to_owned(),
        "fleet".to_owned(),
        "host".to_owned(),
        "rm".to_owned(),
        "node-cli-1".to_owned(),
        "--hub".to_owned(),
        hub_url,
        "--token".to_owned(),
        ADMIN_TOKEN.to_owned(),
    ])
    .await;
    assert_eq!(rm_host["deleted"], true);
    assert!(store.list_hosts(None).unwrap().is_empty());

    let _ = stop_hub.send(());
    let _ = stop_daemon.send(());
    let _ = hub_task.await;
}

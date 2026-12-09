#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_daemon::config::{
    CliArgs, DaemonConfig, resolve_assets_dir, resolve_vmm_bin, validate_http_addr,
};
use pumice_daemon::doctor::{check_kvm_available, verify_assets};
use pumice_daemon::http_gateway::{HttpGatewayServer, MAX_HTTP_BODY_BYTES};
use pumice_daemon::server::DaemonServer;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

fn make_test_config(tmp: &tempfile::TempDir) -> DaemonConfig {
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

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|err| {
            panic!(
                "response status={} is not valid JSON ({err}): {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = std::str::from_utf8(&data[..pos]).unwrap().trim();
        let len_hex = len_str.split(';').next().unwrap().trim();
        let size = usize::from_str_radix(len_hex, 16).unwrap();
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    out
}

async fn read_http_response(stream: &mut TcpStream) -> HttpResp {
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response missing header terminator");
    let head_str = std::str::from_utf8(&raw[..sep]).unwrap();
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_raw = &raw[sep + 4..];
    let decoded = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };

    HttpResp {
        status,
        headers,
        body: decoded,
    }
}

async fn send_http_with_content_type(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: &str,
    body: Option<&[u8]>,
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if body.is_some() {
        req.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        stream.write_all(payload).await.unwrap();
    }
    stream.flush().await.unwrap();

    read_http_response(&mut stream).await
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
) -> HttpResp {
    send_http_with_content_type(addr, method, path, bearer, "application/json", body).await
}

async fn send_binary(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&[u8]>,
) -> HttpResp {
    send_http_with_content_type(addr, method, path, bearer, "application/octet-stream", body).await
}

async fn send_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<Value>,
) -> HttpResp {
    let bytes = json_body.map(|v| serde_json::to_vec(&v).unwrap());
    send_http(addr, method, path, bearer, bytes.as_deref()).await
}

async fn spawn_gateway(
    cfg: DaemonConfig,
    auth_token: Option<String>,
) -> (
    SocketAddr,
    Arc<pumice_daemon::sandbox::SandboxManager>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server =
        HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&mgr), auth_token)
            .await
            .unwrap();
    let http_addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let (grpc_tx, grpc_rx) = oneshot::channel::<()>();

    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });
    let grpc_task = tokio::spawn(async move {
        bound
            .serve_with_shutdown(async {
                let _ = grpc_rx.await;
            })
            .await
            .unwrap();
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let _ = shutdown_rx.await;
        let _ = http_tx.send(());
        let _ = grpc_tx.send(());
        http_task.await.unwrap();
        grpc_task.await.unwrap();
    });

    (http_addr, mgr, shutdown_tx, join)
}

#[tokio::test]
async fn rejects_non_loopback_addr_and_empty_auth_token() {
    for bad in [
        "0.0.0.0:8080",
        "[::]:8080",
        "192.168.1.50:8080",
        "10.0.0.1:0",
    ] {
        let addr: SocketAddr = bad.parse().unwrap();
        let err = validate_http_addr(addr).unwrap_err();
        assert!(err.to_string().contains("loopback"), "bad={bad}, err={err}");
    }
    validate_http_addr("127.0.0.1:0".parse().unwrap()).unwrap();
    validate_http_addr("[::1]:0".parse().unwrap()).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let bound = DaemonServer::bind(make_test_config(&tmp)).unwrap();
    let mgr = Arc::clone(bound.manager());

    let bind_err = HttpGatewayServer::bind("0.0.0.0:0".parse().unwrap(), Arc::clone(&mgr), None)
        .await
        .unwrap_err();
    assert!(bind_err.to_string().contains("loopback"));

    let token_err = HttpGatewayServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(String::new()),
    )
    .await
    .unwrap_err();
    assert!(token_err.to_string().contains("empty"));

    let v6_srv = HttpGatewayServer::bind("[::1]:0".parse().unwrap(), mgr, None)
        .await
        .unwrap();
    assert!(v6_srv.local_addr().ip().is_loopback());
}

#[tokio::test]
async fn bearer_auth_exempts_healthz_and_protects_openapi_and_v1_routes() {
    let tmp = tempfile::tempdir().unwrap();
    let token = "pumice-test-bearer-token-987654";
    let (addr, _mgr, shutdown_tx, join) =
        spawn_gateway(make_test_config(&tmp), Some(token.to_string())).await;

    let health_no_auth = send_json(addr, "GET", "/v1/healthz", None, None).await;
    assert_eq!(health_no_auth.status, 200);
    assert_eq!(health_no_auth.json(), json!({"status": "ok"}));

    let health_bad_auth = send_json(addr, "GET", "/v1/healthz", Some("wrong"), None).await;
    assert_eq!(health_bad_auth.status, 200);
    assert_eq!(health_bad_auth.json(), json!({"status": "ok"}));

    for path in [
        "/openapi.json",
        "/v1/capabilities",
        "/v1/sandboxes",
        "/v1/disks",
    ] {
        let missing = send_json(addr, "GET", path, None, None).await;
        assert_eq!(missing.status, 401, "path={path}");
        assert_eq!(missing.json()["error"]["code"], "unauthenticated");

        let wrong = send_json(addr, "GET", path, Some("wrong-token"), None).await;
        assert_eq!(wrong.status, 401, "path={path}");
        assert_eq!(wrong.json()["error"]["code"], "unauthenticated");
    }

    for (method, path) in [
        ("POST", "/v1/sandboxes/sb-auth/run/stream"),
        ("PUT", "/v1/sandboxes/sb-auth/files?path=/tmp/a"),
        ("GET", "/v1/sandboxes/sb-auth/files?path=/tmp/a"),
    ] {
        let missing = send_json(addr, method, path, None, None).await;
        assert_eq!(missing.status, 401, "{method} {path}");
        assert_eq!(missing.json()["error"]["code"], "unauthenticated");
    }

    let caps = send_json(addr, "GET", "/v1/capabilities", Some(token), None).await;
    assert_eq!(caps.status, 200);
    let caps_json = caps.json();
    for key in [
        "kvm_available",
        "kvm_device_path",
        "vmm_bin",
        "assets_dir",
        "assets_valid",
        "daemon_version",
        "api_version",
        "capability_flags",
        "active_sandboxes",
        "stored_checkpoints",
        "spare_pool_warm",
        "rootfs_fs_mode",
        "host",
    ] {
        assert!(
            caps_json.get(key).is_some(),
            "missing key {key} in {caps_json}"
        );
    }

    let spec_resp = send_json(addr, "GET", "/openapi.json", Some(token), None).await;
    assert_eq!(spec_resp.status, 200);
    assert!(
        spec_resp
            .headers
            .get("content-type")
            .is_some_and(|v| v.contains("application/json"))
    );
    let spec = spec_resp.json();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(
        spec["components"]["securitySchemes"]["bearerAuth"]["scheme"],
        "bearer"
    );
    let paths = spec["paths"].as_object().unwrap();
    for expected_path in [
        "/v1/healthz",
        "/openapi.json",
        "/v1/capabilities",
        "/v1/sandboxes",
        "/v1/sandboxes/{id}",
        "/v1/sandboxes/{id}/run",
        "/v1/sandboxes/{id}/run/stream",
        "/v1/sandboxes/{id}/files",
        "/v1/sandboxes/{id}/rollback",
        "/v1/sandboxes/{id}/checkpoints",
        "/v1/sandboxes/{id}/network",
        "/v1/sandboxes/{id}/reload-secrets",
        "/v1/sandboxes/{id}/pty-sessions",
        "/v1/sandboxes/{id}/pty-sessions/{session_id}",
        "/v1/checkpoints",
        "/v1/checkpoints/{id}/fork",
        "/v1/checkpoints/{id}",
        "/v1/disks",
        "/v1/disks/{id}",
        "/v1/disks/{id}/snapshot",
        "/v1/disks/{id}/clone",
        "/v1/disks/{id}/rollback",
        "/v1/workspaces/branches",
        "/v1/workspaces/snapshot",
        "/v1/workspaces/fork",
        "/v1/workspaces/branches/{branch}",
        "/v1/workspaces/diff",
        "/v1/workspaces/sync-to",
        "/v1/workspaces/sync-from",
        "/v1/workspaces/merge-back",
    ] {
        assert!(
            paths.contains_key(expected_path),
            "missing OpenAPI path {expected_path}"
        );
    }

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

#[tokio::test]
async fn error_envelopes_body_limit_network_reload_disk_and_workspace_http_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let (addr, mgr, shutdown_tx, join) = spawn_gateway(make_test_config(&tmp), None).await;

    let oversized = vec![b' '; MAX_HTTP_BODY_BYTES + 64];
    let too_big = send_http(addr, "POST", "/v1/sandboxes", None, Some(&oversized)).await;
    assert_eq!(too_big.status, 413);
    assert_eq!(too_big.json()["error"]["code"], "invalid_argument");

    let stream_too_big = send_http(
        addr,
        "POST",
        "/v1/sandboxes/sb-1/run/stream",
        None,
        Some(&oversized),
    )
    .await;
    assert_eq!(stream_too_big.status, 413);
    assert_eq!(stream_too_big.json()["error"]["code"], "invalid_argument");

    let stream_missing_sb = send_json(
        addr,
        "POST",
        "/v1/sandboxes/sb-missing/run/stream",
        None,
        Some(json!({ "argv": ["/bin/echo", "hi"] })),
    )
    .await;
    assert_eq!(stream_missing_sb.status, 404);
    assert_eq!(stream_missing_sb.json()["error"]["code"], "not_found");

    let bad_json = send_http(
        addr,
        "POST",
        "/v1/sandboxes/sb-1/run",
        None,
        Some(b"{not-json"),
    )
    .await;
    assert_eq!(bad_json.status, 400);
    assert_eq!(bad_json.json()["error"]["code"], "invalid_argument");

    let bad_query = send_json(
        addr,
        "GET",
        "/v1/sandboxes?include_stopped=maybe",
        None,
        None,
    )
    .await;
    assert_eq!(bad_query.status, 400);
    assert_eq!(bad_query.json()["error"]["code"], "invalid_argument");

    let bad_sig = send_json(
        addr,
        "DELETE",
        "/v1/sandboxes/sb-1/pty-sessions/s-1?signal=abc",
        None,
        None,
    )
    .await;
    assert_eq!(bad_sig.status, 400);
    assert_eq!(bad_sig.json()["error"]["code"], "invalid_argument");

    let empty_argv = send_json(
        addr,
        "POST",
        "/v1/sandboxes/sb-1/run",
        None,
        Some(json!({ "argv": [] })),
    )
    .await;
    assert_eq!(empty_argv.status, 400);
    assert_eq!(empty_argv.json()["error"]["code"], "invalid_argument");

    let missing_pty = send_json(
        addr,
        "DELETE",
        "/v1/sandboxes/sb-1/pty-sessions/missing?signal=15",
        None,
        None,
    )
    .await;
    assert_eq!(missing_pty.status, 404);
    assert_eq!(missing_pty.json()["error"]["code"], "not_found");

    let missing_sb = send_json(addr, "GET", "/v1/sandboxes/sb-missing", None, None).await;
    assert_eq!(missing_sb.status, 404);
    assert_eq!(missing_sb.json()["error"]["code"], "not_found");

    let unknown_route = send_json(addr, "GET", "/v1/does-not-exist", None, None).await;
    assert_eq!(unknown_route.status, 404);
    assert_eq!(unknown_route.json()["error"]["code"], "not_found");

    let bad_method = send_json(addr, "PATCH", "/v1/healthz", None, None).await;
    assert_eq!(bad_method.status, 405);
    assert_eq!(bad_method.json()["error"]["code"], "invalid_argument");

    mgr.register_managed_sandbox("sb-http-reg".to_string(), String::new(), None, None)
        .unwrap();

    let cold_rb = send_json(
        addr,
        "POST",
        "/v1/sandboxes/sb-http-reg/rollback",
        None,
        None,
    )
    .await;
    assert_eq!(cold_rb.status, 412);
    assert_eq!(cold_rb.json()["error"]["code"], "failed_precondition");

    let missing_net = send_json(
        addr,
        "PUT",
        "/v1/sandboxes/sb-http-reg/network",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(missing_net.status, 400);
    assert_eq!(missing_net.json()["error"]["code"], "invalid_argument");

    let secret_file = tmp.path().join("api-key.txt");
    fs::write(&secret_file, "real-secret-v1\n").unwrap();

    let net_on = send_json(
        addr,
        "PUT",
        "/v1/sandboxes/sb-http-reg/network",
        None,
        Some(json!({
            "network": {
                "enabled": true,
                "allowed_hosts": ["api.example.com"],
                "secrets": [{
                    "name": "API_KEY",
                    "allowed_hosts": ["api.example.com"],
                    "host_file_path": secret_file.to_str().unwrap()
                }]
            }
        })),
    )
    .await;
    assert_eq!(
        net_on.status,
        200,
        "{}",
        String::from_utf8_lossy(&net_on.body)
    );
    let net_on_json = net_on.json();
    assert_eq!(net_on_json["network"]["enabled"], true);
    assert_eq!(net_on_json["network"]["secret_names"], json!(["API_KEY"]));

    fs::write(&secret_file, "real-secret-v2\n").unwrap();
    let reload = send_json(
        addr,
        "POST",
        "/v1/sandboxes/sb-http-reg/reload-secrets",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(reload.status, 200);
    assert_eq!(reload.json()["reloaded_secret_names"], json!(["API_KEY"]));

    let net_off = send_json(
        addr,
        "PUT",
        "/v1/sandboxes/sb-http-reg/network",
        None,
        Some(json!({ "network": null })),
    )
    .await;
    assert_eq!(net_off.status, 200);
    assert!(net_off.json()["network"].is_null());

    let del_sb = send_json(addr, "DELETE", "/v1/sandboxes/sb-http-reg", None, None).await;
    assert_eq!(del_sb.status, 200);
    assert_eq!(del_sb.json(), json!({"removed": true}));

    let create_disk = send_json(
        addr,
        "POST",
        "/v1/disks",
        None,
        Some(json!({
            "id": "disk-http-1",
            "size_bytes": 16 * 1024 * 1024,
            "label": "http-test"
        })),
    )
    .await;
    assert_eq!(
        create_disk.status,
        201,
        "{}",
        String::from_utf8_lossy(&create_disk.body)
    );
    assert_eq!(create_disk.json()["disk"]["id"], "disk-http-1");

    let dup_disk = send_json(
        addr,
        "POST",
        "/v1/disks",
        None,
        Some(json!({
            "id": "disk-http-1",
            "size_bytes": 16 * 1024 * 1024
        })),
    )
    .await;
    assert!(matches!(dup_disk.status, 409 | 412));

    let list_disks = send_json(addr, "GET", "/v1/disks", None, None).await;
    assert_eq!(list_disks.status, 200);
    assert_eq!(list_disks.json()["disks"].as_array().unwrap().len(), 1);

    let snap_disk = send_json(
        addr,
        "POST",
        "/v1/disks/disk-http-1/snapshot",
        None,
        Some(json!({ "snapshot_id": "snap-1" })),
    )
    .await;
    assert_eq!(snap_disk.status, 201);
    assert_eq!(snap_disk.json()["snapshot_id"], "snap-1");
    assert_eq!(snap_disk.json()["disk"]["snapshots"], json!(["snap-1"]));

    let clone_disk = send_json(
        addr,
        "POST",
        "/v1/disks/disk-http-1/clone",
        None,
        Some(json!({ "source_snapshot_id": "snap-1", "new_disk_id": "disk-http-2" })),
    )
    .await;
    assert_eq!(clone_disk.status, 201);
    assert_eq!(clone_disk.json()["disk"]["id"], "disk-http-2");

    let rb_disk = send_json(
        addr,
        "POST",
        "/v1/disks/disk-http-1/rollback",
        None,
        Some(json!({ "snapshot_id": "snap-1" })),
    )
    .await;
    assert_eq!(rb_disk.status, 200);

    for d_id in ["disk-http-2", "disk-http-1"] {
        let del = send_json(addr, "DELETE", &format!("/v1/disks/{d_id}"), None, None).await;
        assert_eq!(del.status, 200);
        assert_eq!(del.json(), json!({"deleted": true}));
    }

    let host_ws = tmp.path().join("host-ws");
    fs::create_dir_all(&host_ws).unwrap();
    fs::write(host_ws.join("README.md"), "hello http gateway\n").unwrap();

    let ws_snap = send_json(
        addr,
        "POST",
        "/v1/workspaces/snapshot",
        None,
        Some(json!({
            "host_path": host_ws.to_str().unwrap(),
            "branch": "main",
            "message": "initial"
        })),
    )
    .await;
    assert_eq!(
        ws_snap.status,
        201,
        "{}",
        String::from_utf8_lossy(&ws_snap.body)
    );
    assert_eq!(ws_snap.json()["branch"], "main");

    let ws_fork = send_json(
        addr,
        "POST",
        "/v1/workspaces/fork",
        None,
        Some(json!({
            "source_branch": "main",
            "new_branch": "feature/http-test"
        })),
    )
    .await;
    assert_eq!(ws_fork.status, 201);
    assert_eq!(ws_fork.json()["branch"]["name"], "feature/http-test");

    let ws_branches = send_json(addr, "GET", "/v1/workspaces/branches", None, None).await;
    assert_eq!(ws_branches.status, 200);
    assert_eq!(ws_branches.json()["branches"].as_array().unwrap().len(), 2);

    let ws_diff = send_json(
        addr,
        "POST",
        "/v1/workspaces/diff",
        None,
        Some(json!({
            "base_ref": "main",
            "target_ref": "feature/http-test",
            "include_patch": true
        })),
    )
    .await;
    assert_eq!(ws_diff.status, 200);

    let host_ws_v2 = tmp.path().join("host-ws-v2");
    fs::create_dir_all(&host_ws_v2).unwrap();
    fs::write(host_ws_v2.join("README.md"), "HELLO HTTP GATEWAY\n").unwrap();
    fs::write(host_ws_v2.join("ADDED.txt"), "new file\n").unwrap();
    let ws_snap_v2 = send_json(
        addr,
        "POST",
        "/v1/workspaces/snapshot",
        None,
        Some(json!({
            "host_path": host_ws_v2.to_str().unwrap(),
            "branch": "feature/digest-test",
            "message": "same-len edit + add"
        })),
    )
    .await;
    assert_eq!(ws_snap_v2.status, 201);

    let ws_diff_digests = send_json(
        addr,
        "POST",
        "/v1/workspaces/diff",
        None,
        Some(json!({
            "base_ref": "main",
            "target_ref": "feature/digest-test",
            "include_patch": false
        })),
    )
    .await;
    assert_eq!(ws_diff_digests.status, 200);
    let diff_json = ws_diff_digests.json();
    let diff_entries = diff_json["entries"].as_array().unwrap();
    let readme_entry = diff_entries
        .iter()
        .find(|e| e["path"] == "README.md")
        .unwrap();
    assert_eq!(readme_entry["kind"], "MODIFIED");
    assert_eq!(readme_entry["old_size"], readme_entry["new_size"]);
    let old_dig = readme_entry["old_digest"].as_str().unwrap();
    let new_dig = readme_entry["new_digest"].as_str().unwrap();
    assert_eq!(old_dig.len(), 64);
    assert_eq!(new_dig.len(), 64);
    assert_ne!(old_dig, new_dig);
    let added_entry = diff_entries
        .iter()
        .find(|e| e["path"] == "ADDED.txt")
        .unwrap();
    assert_eq!(added_entry["kind"], "ADDED");
    assert!(added_entry.get("old_digest").is_none());
    assert_eq!(added_entry["new_digest"].as_str().unwrap().len(), 64);

    let ws_del_dig = send_json(
        addr,
        "DELETE",
        "/v1/workspaces/branches/feature/digest-test",
        None,
        None,
    )
    .await;
    assert_eq!(ws_del_dig.status, 200);

    let ws_merge = send_json(
        addr,
        "POST",
        "/v1/workspaces/merge-back",
        None,
        Some(json!({
            "base_ref": "main",
            "target_ref": "feature/http-test",
            "host_dir": host_ws.to_str().unwrap(),
            "dry_run": true
        })),
    )
    .await;
    assert_eq!(ws_merge.status, 200);
    assert_eq!(ws_merge.json()["dry_run"], true);

    let ws_del = send_json(
        addr,
        "DELETE",
        "/v1/workspaces/branches/feature/http-test",
        None,
        None,
    )
    .await;
    assert_eq!(ws_del.status, 200);
    assert_eq!(ws_del.json(), json!({"deleted": true}));

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

fn binary_supports_pumice_apis(bin: &Path) -> bool {
    let Ok(bytes) = fs::read(bin) else {
        return false;
    };
    bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
}

#[tokio::test]
async fn kvm_e2e_http_gateway_full_lifecycle() {
    if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
        eprintln!("skipping kvm_e2e_http_gateway: /dev/kvm unavailable ({err})");
        return;
    }
    let assets_dir = resolve_assets_dir(None);
    if let Err(err) = verify_assets(&assets_dir) {
        eprintln!(
            "skipping kvm_e2e_http_gateway: offline assets not ready at {} ({err})",
            assets_dir.display()
        );
        return;
    }
    let Some(fc_bin): Option<PathBuf> = resolve_vmm_bin(None) else {
        eprintln!("skipping kvm_e2e_http_gateway: firecracker binary not found");
        return;
    };
    if !binary_supports_pumice_apis(&fc_bin) {
        eprintln!(
            "skipping kvm_e2e_http_gateway: firecracker binary {} lacks /console + /vm/rollback",
            fc_bin.display()
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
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
    let token = "kvm-e2e-http-token";
    let (addr, _mgr, shutdown_tx, join) =
        spawn_gateway(DaemonConfig::from_cli(cli), Some(token.to_string())).await;

    let caps = send_json(addr, "GET", "/v1/capabilities", Some(token), None).await;
    assert_eq!(caps.status, 200);
    assert_eq!(caps.json()["kvm_available"], true);
    assert_eq!(caps.json()["assets_valid"], true);

    let created = send_json(
        addr,
        "POST",
        "/v1/sandboxes",
        Some(token),
        Some(json!({
            "name": "http-kvm-cold",
            "vcpu_count": 1,
            "mem_size_mib": 256,
            "boot_timeout_ms": 15000
        })),
    )
    .await;
    assert_eq!(
        created.status,
        201,
        "{}",
        String::from_utf8_lossy(&created.body)
    );
    let sb_id = created.json()["sandbox"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(created.json()["sandbox"]["state"], "READY");

    let listed_sbs = send_json(addr, "GET", "/v1/sandboxes", Some(token), None).await;
    assert_eq!(listed_sbs.status, 200);
    assert!(
        listed_sbs.json()["sandboxes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == sb_id)
    );
    let got_sb = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(got_sb.status, 200);
    assert_eq!(got_sb.json()["sandbox"]["id"], sb_id);

    let run1 = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "echo http-kvm-ok"],
            "cwd": "/",
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(run1.status, 200, "{}", String::from_utf8_lossy(&run1.body));
    let run1_json = run1.json();
    assert_eq!(run1_json["exit_code"], 0);
    assert_eq!(run1_json["status"], "EXITED");
    assert!(
        run1_json["stdout"]
            .as_str()
            .unwrap()
            .contains("http-kvm-ok")
    );
    assert!(!run1_json["stdout_b64"].as_str().unwrap().is_empty());

    let run_bin_err = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "printf '\\377\\000\\376'; echo err-out >&2; exit 7"],
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(run_bin_err.status, 200);
    let rbe = run_bin_err.json();
    assert_eq!(rbe["exit_code"], 7);
    assert_eq!(rbe["stdout_b64"], "/wD+");
    assert!(rbe["stderr"].as_str().unwrap().contains("err-out"));
    assert!(!rbe["stderr_b64"].as_str().unwrap().is_empty());

    let run_to = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "sleep 5"],
            "timeout_ms": 200
        })),
    )
    .await;
    assert_eq!(run_to.status, 200);
    let rto = run_to.json();
    assert_eq!(rto["timed_out"], true);
    assert_eq!(rto["status"], "TIMED_OUT");

    let stream_resp = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/run/stream"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "printf 'stream-ok\\n'; echo stream-err >&2; exit 3"],
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(
        stream_resp.status,
        200,
        "{}",
        String::from_utf8_lossy(&stream_resp.body)
    );
    assert_eq!(
        stream_resp.headers.get("content-type").map(String::as_str),
        Some("application/x-ndjson; charset=utf-8")
    );
    assert_eq!(
        stream_resp.headers.get("cache-control").map(String::as_str),
        Some("no-cache")
    );
    let events: Vec<Value> = String::from_utf8(stream_resp.body)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "stdout" && e["data"].as_str().unwrap().contains("stream-ok")),
        "missing stdout event in {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["type"] == "stderr" && e["data"].as_str().unwrap().contains("stream-err")),
        "missing stderr event in {events:?}"
    );
    let exit_ev = events.last().expect("expected exit NDJSON line");
    assert_eq!(exit_ev["type"], "exit");
    assert_eq!(exit_ev["exit_code"], 3);
    assert_eq!(exit_ev["status"], "EXITED");

    let bin_payload: &[u8] = b"\xff\x00\xfe\x7f\x01live-binary-copy\x80";
    let expected_sha = format!("{:x}", Sha256::digest(bin_payload));
    let put_bin = send_binary(
        addr,
        "PUT",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_bin.dat&format=single_file&mode=493"),
        Some(token),
        Some(bin_payload),
    )
    .await;
    assert_eq!(
        put_bin.status,
        200,
        "{}",
        String::from_utf8_lossy(&put_bin.body)
    );
    let put_bin_json = put_bin.json();
    assert_eq!(put_bin_json["bytes_transferred"], bin_payload.len() as u64);
    assert_eq!(put_bin_json["files_transferred"], 1);
    assert_eq!(put_bin_json["bytes_written"], bin_payload.len() as u64);
    assert_eq!(put_bin_json["sha256"], expected_sha);

    let get_bin = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_bin.dat&format=single_file"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_bin.status, 200);
    assert_eq!(
        get_bin.headers.get("content-type").map(String::as_str),
        Some("application/octet-stream")
    );
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("SINGLE_FILE")
    );
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-file-mode")
            .map(String::as_str),
        Some("493")
    );
    let expected_len = bin_payload.len().to_string();
    assert_eq!(
        get_bin
            .headers
            .get("x-pumice-total-bytes")
            .map(String::as_str),
        Some(expected_len.as_str())
    );
    assert_eq!(get_bin.body.as_slice(), bin_payload);

    let missing_file = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/no-such-http-file"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(missing_file.status, 404);
    assert_eq!(missing_file.json()["error"]["code"], "not_found");

    let mut tar_gz_buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut tar_gz_buf, Compression::default());
        let mut builder = tar::Builder::new(enc);
        let mut hdr1 = tar::Header::new_gnu();
        let data1 = b"nested-tar-content\n";
        hdr1.set_size(data1.len() as u64);
        hdr1.set_mode(0o644);
        hdr1.set_cksum();
        builder
            .append_data(&mut hdr1, "sub/hello.txt", &data1[..])
            .unwrap();
        let mut hdr2 = tar::Header::new_gnu();
        let data2 = b"\x00\xff\x01";
        hdr2.set_size(data2.len() as u64);
        hdr2.set_mode(0o755);
        hdr2.set_cksum();
        builder
            .append_data(&mut hdr2, "raw.bin", &data2[..])
            .unwrap();
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap();
    }
    let put_tar = send_binary(
        addr,
        "PUT",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_tar_dir&format=tar_gz"),
        Some(token),
        Some(&tar_gz_buf),
    )
    .await;
    assert_eq!(
        put_tar.status,
        200,
        "{}",
        String::from_utf8_lossy(&put_tar.body)
    );
    assert_eq!(put_tar.json()["files_transferred"], 2);

    let get_tar = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_tar_dir&format=tar_gz"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_tar.status, 200);
    assert_eq!(
        get_tar.headers.get("content-type").map(String::as_str),
        Some("application/gzip")
    );
    assert_eq!(
        get_tar
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("TAR_GZ")
    );
    let mut unpacked = HashMap::new();
    let gz = GzDecoder::new(get_tar.body.as_slice());
    let mut archive = tar::Archive::new(gz);
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.header().entry_type().is_file() {
            let p = entry.path().unwrap().to_string_lossy().into_owned();
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents).unwrap();
            unpacked.insert(p, contents);
        }
    }
    assert_eq!(
        unpacked.get("sub/hello.txt").map(Vec::as_slice),
        Some(&b"nested-tar-content\n"[..])
    );
    assert_eq!(
        unpacked.get("raw.bin").map(Vec::as_slice),
        Some(&b"\x00\xff\x01"[..])
    );

    let mut raw_tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut raw_tar_buf);
        let mut hdr = tar::Header::new_gnu();
        let data = b"plain-tar-live\n";
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, "plain.txt", &data[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let put_plain_tar = send_binary(
        addr,
        "PUT",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_raw_tar&format=tar"),
        Some(token),
        Some(&raw_tar_buf),
    )
    .await;
    assert_eq!(put_plain_tar.status, 200);
    assert_eq!(put_plain_tar.json()["files_transferred"], 1);

    let get_plain_tar = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_raw_tar&format=tar"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_plain_tar.status, 200);
    assert_eq!(
        get_plain_tar
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/x-tar")
    );
    assert_eq!(
        get_plain_tar
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("TAR")
    );
    let mut plain_entries = HashMap::new();
    let mut plain_ar = tar::Archive::new(get_plain_tar.body.as_slice());
    for entry in plain_ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.header().entry_type().is_file() {
            let p = entry.path().unwrap().to_string_lossy().into_owned();
            let mut contents = Vec::new();
            entry.read_to_end(&mut contents).unwrap();
            plain_entries.insert(p, contents);
        }
    }
    assert_eq!(
        plain_entries.get("plain.txt").map(Vec::as_slice),
        Some(&b"plain-tar-live\n"[..])
    );

    let get_auto = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/http_raw_tar"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_auto.status, 200);
    assert_eq!(
        get_auto
            .headers
            .get("x-pumice-copy-format")
            .map(String::as_str),
        Some("TAR_GZ")
    );

    let get_missing_file = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=/tmp/no-such-file"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_missing_file.status, 404);
    assert_eq!(get_missing_file.json()["error"]["code"], "not_found");

    let get_bad_path = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{sb_id}/files?path=relative/bad"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(get_bad_path.status, 400);
    assert_eq!(get_bad_path.json()["error"]["code"], "invalid_argument");

    let mut oversized_cl = TcpStream::connect(addr).await.unwrap();
    let oversized_req = format!(
        "PUT /v1/sandboxes/{sb_id}/files?path=/tmp/too-big HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        pumice_daemon::http_gateway::MAX_FILE_COPY_UPLOAD_BYTES + 1
    );
    oversized_cl
        .write_all(oversized_req.as_bytes())
        .await
        .unwrap();
    oversized_cl.flush().await.unwrap();
    let oversized_resp = read_http_response(&mut oversized_cl).await;
    assert_eq!(oversized_resp.status, 413);
    assert_eq!(oversized_resp.json()["error"]["code"], "invalid_argument");

    let stream_timeout = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/run/stream"),
        Some(token),
        Some(json!({ "argv": ["/bin/sleep", "2"], "timeout_ms": 150 })),
    )
    .await;
    assert_eq!(stream_timeout.status, 200);
    let timeout_events: Vec<Value> = String::from_utf8(stream_timeout.body)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    let timeout_exit = timeout_events.last().expect("expected timeout exit event");
    assert_eq!(timeout_exit["type"], "exit");
    assert_eq!(timeout_exit["timed_out"], true);
    assert_eq!(timeout_exit["status"], "TIMED_OUT");

    let cp_resp = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{sb_id}/checkpoints"),
        Some(token),
        Some(json!({ "name": "http-kvm-c0" })),
    )
    .await;
    assert_eq!(
        cp_resp.status,
        201,
        "{}",
        String::from_utf8_lossy(&cp_resp.body)
    );
    let cp_id = cp_resp.json()["checkpoint"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let cps = send_json(
        addr,
        "GET",
        &format!("/v1/checkpoints?sandbox_id={sb_id}"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(cps.status, 200);
    assert_eq!(cps.json()["checkpoints"].as_array().unwrap().len(), 1);

    let forked = send_json(
        addr,
        "POST",
        &format!("/v1/checkpoints/{cp_id}/fork"),
        Some(token),
        Some(json!({ "name": "http-kvm-fork" })),
    )
    .await;
    assert_eq!(
        forked.status,
        201,
        "{}",
        String::from_utf8_lossy(&forked.body)
    );
    let fork_id = forked.json()["sandbox"]["id"].as_str().unwrap().to_string();

    let mutate = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{fork_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "echo dirty > /tmp/http_dirty && cat /tmp/http_dirty"],
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(mutate.status, 200);
    assert!(mutate.json()["stdout"].as_str().unwrap().contains("dirty"));

    let rb = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{fork_id}/rollback"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(rb.status, 200, "{}", String::from_utf8_lossy(&rb.body));
    assert!(rb.json()["epoch_id"].as_u64().unwrap() >= 1);

    let check_clean = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{fork_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "test ! -e /tmp/http_dirty && echo clean"],
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(check_clean.status, 200);
    assert!(
        check_clean.json()["stdout"]
            .as_str()
            .unwrap()
            .contains("clean")
    );

    let secret_file = tmp.path().join("live-secret.txt");
    fs::write(&secret_file, "live-tok-1\n").unwrap();
    let net_upd = send_json(
        addr,
        "PUT",
        &format!("/v1/sandboxes/{fork_id}/network"),
        Some(token),
        Some(json!({
            "network": {
                "enabled": true,
                "allowed_hosts": ["example.com"],
                "secrets": [{
                    "name": "LIVE_TOK",
                    "allowed_hosts": ["example.com"],
                    "host_file_path": secret_file.to_str().unwrap()
                }]
            }
        })),
    )
    .await;
    assert_eq!(
        net_upd.status,
        200,
        "{}",
        String::from_utf8_lossy(&net_upd.body)
    );
    assert_eq!(net_upd.json()["network"]["enabled"], true);

    fs::write(&secret_file, "live-tok-2\n").unwrap();
    let reload = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{fork_id}/reload-secrets"),
        Some(token),
        Some(json!({})),
    )
    .await;
    assert_eq!(reload.status, 200);
    assert_eq!(reload.json()["reloaded_secret_names"], json!(["LIVE_TOK"]));

    let ptys = send_json(
        addr,
        "GET",
        &format!("/v1/sandboxes/{fork_id}/pty-sessions"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(ptys.status, 200);
    assert!(ptys.json()["sessions"].is_array());

    let host_ws = tmp.path().join("kvm-ws");
    fs::create_dir_all(&host_ws).unwrap();
    fs::write(host_ws.join("input.txt"), "from-host\n").unwrap();

    let snap_ws = send_json(
        addr,
        "POST",
        "/v1/workspaces/snapshot",
        Some(token),
        Some(json!({
            "host_path": host_ws.to_str().unwrap(),
            "branch": "work",
            "message": "init"
        })),
    )
    .await;
    assert_eq!(snap_ws.status, 201);

    let sync_to = send_json(
        addr,
        "POST",
        "/v1/workspaces/sync-to",
        Some(token),
        Some(json!({
            "sandbox_id": fork_id,
            "branch": "work",
            "guest_path": "/tmp/ws"
        })),
    )
    .await;
    assert_eq!(
        sync_to.status,
        200,
        "{}",
        String::from_utf8_lossy(&sync_to.body)
    );

    let edit_in_vm = send_json(
        addr,
        "POST",
        &format!("/v1/sandboxes/{fork_id}/run"),
        Some(token),
        Some(json!({
            "argv": ["/bin/sh", "-c", "echo from-vm > /tmp/ws/output.txt"],
            "timeout_ms": 5000
        })),
    )
    .await;
    assert_eq!(edit_in_vm.status, 200);
    assert_eq!(edit_in_vm.json()["exit_code"], 0);

    let sync_from = send_json(
        addr,
        "POST",
        "/v1/workspaces/sync-from",
        Some(token),
        Some(json!({
            "sandbox_id": fork_id,
            "branch": "work",
            "guest_path": "/tmp/ws",
            "message": "vm update"
        })),
    )
    .await;
    assert_eq!(
        sync_from.status,
        200,
        "{}",
        String::from_utf8_lossy(&sync_from.body)
    );
    assert!(sync_from.json()["file_count"].as_u64().unwrap() >= 2);

    let create_disk = send_json(
        addr,
        "POST",
        "/v1/disks",
        Some(token),
        Some(json!({ "id": "kvm-http-disk", "size_bytes": 16 * 1024 * 1024 })),
    )
    .await;
    assert_eq!(create_disk.status, 201);
    let del_disk = send_json(addr, "DELETE", "/v1/disks/kvm-http-disk", Some(token), None).await;
    assert_eq!(del_disk.status, 200);

    assert_eq!(
        send_json(
            addr,
            "DELETE",
            &format!("/v1/sandboxes/{fork_id}"),
            Some(token),
            None
        )
        .await
        .status,
        200
    );
    assert_eq!(
        send_json(
            addr,
            "DELETE",
            &format!("/v1/sandboxes/{sb_id}"),
            Some(token),
            None
        )
        .await
        .status,
        200
    );
    let del_cp = send_json(
        addr,
        "DELETE",
        &format!("/v1/checkpoints/{cp_id}?force=true"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(del_cp.status, 200);
    assert_eq!(del_cp.json()["removed"], true);

    let _ = shutdown_tx.send(());
    join.await.unwrap();
}

fn free_loopback_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn pumiced_binary_wires_http_and_metrics_and_rejects_non_loopback() {
    let bin = env!("CARGO_BIN_EXE_pumiced");
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");

    let bad = std::process::Command::new(bin)
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--assets-dir",
            assets.to_str().unwrap(),
            "--http-addr",
            "0.0.0.0:8080",
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_stderr.contains("loopback"),
        "expected loopback error in stderr, got: {bad_stderr}"
    );

    let http_addr = free_loopback_port();
    let metrics_addr = free_loopback_port();
    let token = "binary-e2e-secret-token";
    let child = std::process::Command::new(bin)
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--assets-dir",
            assets.to_str().unwrap(),
            "--http-addr",
            &http_addr.to_string(),
            "--http-auth-token",
            token,
            "--metrics-addr",
            &metrics_addr.to_string(),
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let mut ready = false;
    for _ in 0..50 {
        if TcpStream::connect(http_addr).await.is_ok()
            && TcpStream::connect(metrics_addr).await.is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        ready,
        "pumiced HTTP and metrics listeners did not bind in time"
    );

    let health = send_json(http_addr, "GET", "/v1/healthz", None, None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json(), json!({"status": "ok"}));

    let unauth = send_json(http_addr, "GET", "/v1/capabilities", None, None).await;
    assert_eq!(unauth.status, 401);

    let caps = send_json(http_addr, "GET", "/v1/capabilities", Some(token), None).await;
    assert_eq!(caps.status, 200);

    let metrics_resp = send_http(metrics_addr, "GET", "/metrics", None, None).await;
    assert_eq!(metrics_resp.status, 200);
    assert!(
        String::from_utf8_lossy(&metrics_resp.body).contains("pumice_sandboxes_active"),
        "unexpected /metrics body"
    );

    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: sending SIGTERM to the child process we spawned above.
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let exit_status = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        exit_status.status.success(),
        "pumiced exited with {:?}: {}",
        exit_status.status,
        String::from_utf8_lossy(&exit_status.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&exit_status.stderr);
    assert!(
        !stderr_str.contains(token),
        "auth token leaked into stderr logs!"
    );
}

#[tokio::test]
async fn http_gateway_cache_base_crud_and_openapi_routes() {
    let tmp = tempfile::TempDir::new().unwrap();
    let cfg = make_test_config(&tmp);
    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());
    let server = HttpGatewayServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&mgr), None)
        .await
        .unwrap();
    let addr = server.local_addr();
    let (http_tx, http_rx) = oneshot::channel::<()>();
    let http_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = http_rx.await;
            })
            .await
            .unwrap();
    });

    mgr.disks()
        .create_disk("seed-http-cache", 8 * 1024 * 1024, "seed".into())
        .await
        .unwrap();

    let promoted = send_json(
        addr,
        "POST",
        "/v1/caches",
        None,
        Some(json!({
            "source_disk_id": "seed-http-cache",
            "cache_key": "node-deps"
        })),
    )
    .await;
    assert_eq!(
        promoted.status,
        201,
        "{}",
        String::from_utf8_lossy(&promoted.body)
    );
    assert_eq!(promoted.json()["cache"]["key"], "node-deps");

    let listed = send_json(addr, "GET", "/v1/caches", None, None).await;
    assert_eq!(listed.status, 200);
    assert_eq!(listed.json()["caches"].as_array().unwrap().len(), 1);
    assert_eq!(listed.json()["caches"][0]["key"], "node-deps");

    let spec = send_json(addr, "GET", "/openapi.json", None, None).await;
    assert_eq!(spec.status, 200);
    let spec_json = spec.json();
    assert!(spec_json["paths"]["/v1/caches"]["get"].is_object());
    assert!(spec_json["paths"]["/v1/caches"]["post"].is_object());
    assert!(spec_json["paths"]["/v1/caches/{key}"]["delete"].is_object());

    let deleted = send_json(addr, "DELETE", "/v1/caches/node-deps", None, None).await;
    assert_eq!(deleted.status, 200);
    assert_eq!(deleted.json()["cache_key"], "node-deps");
    assert_eq!(deleted.json()["deleted"], true);

    let listed_empty = send_json(addr, "GET", "/v1/caches", None, None).await;
    assert_eq!(listed_empty.status, 200);
    assert!(listed_empty.json()["caches"].as_array().unwrap().is_empty());

    let _ = http_tx.send(());
    http_task.await.unwrap();
}

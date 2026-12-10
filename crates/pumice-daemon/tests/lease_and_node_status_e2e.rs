#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use clap::Parser;
use pumice_cas::{BranchName, CommitOptions, EntryMode, FlatEntry, RelPath};
use pumice_daemon::baseline::{CheckpointRecord, LABEL_WARM_SPEC_HASH, now_unix_ms};
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::sandbox::SandboxManager;
use pumice_disk::{CacheKey, DiskId};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tower::ServiceExt;

const OP_TOKEN: &str = "pumice-operator-token-0123456789abcdef";

fn make_test_config(tmp: &TempDir, extra_args: &[&str]) -> DaemonConfig {
    let sock = tmp.path().join("run").join("pumiced.sock");
    let state = tmp.path().join("state");
    let assets = tmp.path().join("assets");
    let mut argv = vec![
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
    ];
    argv.extend_from_slice(extra_args);
    DaemonConfig::from_cli(CliArgs::parse_from(argv))
}

async fn send_router(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Vec<u8>>,
    content_type: Option<&str>,
) -> (StatusCode, Value, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header("content-type", ct);
    }
    let req = builder
        .body(Body::from(body.unwrap_or_default()))
        .expect("build test request");
    let resp = app
        .clone()
        .oneshot(req)
        .await
        .expect("execute router request");
    let status = resp.status();
    let raw = to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .expect("read response body")
        .to_vec();
    let parsed = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, parsed, raw)
}

async fn send_router_json(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    let bytes = payload.map(|v| serde_json::to_vec(&v).unwrap());
    let ct = bytes.as_ref().map(|_| "application/json");
    let (status, val, _) = send_router(app, method, uri, bearer, bytes, ct).await;
    (status, val)
}

async fn mint_lease(app: &Router, body: Value) -> (StatusCode, Value) {
    send_router_json(
        app,
        Method::POST,
        "/v1/lease-tokens",
        Some(OP_TOKEN),
        Some(body),
    )
    .await
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[tokio::test]
async fn node_status_reports_telemetry_labels_warm_c0_and_cache_keys_and_enforces_operator_auth() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(
        &tmp,
        &[
            "--node-id",
            "node-test-01",
            "--node-label",
            "tier=untrusted-pr",
            "--node-label",
            "zone=fsn1",
            "--max-sandboxes",
            "48",
            "--mem-reserve-mib",
            "2048",
        ],
    );
    let mgr = SandboxManager::new(cfg).unwrap();

    let (snap, mem) = mgr
        .checkpoints()
        .prepare_checkpoint_paths("cp-warm-1")
        .unwrap();
    fs::write(&snap, b"snap").unwrap();
    fs::write(&mem, b"mem").unwrap();
    mgr.checkpoints()
        .insert(CheckpointRecord {
            id: "cp-warm-1".to_owned(),
            name: "warm-c0".to_owned(),
            source_sandbox_id: "sb-seed".to_owned(),
            parent_checkpoint_id: String::new(),
            depth: 0,
            vcpu_count: 2,
            mem_size_mib: 512,
            memory_file_bytes: 3,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::from([(
                LABEL_WARM_SPEC_HASH.to_owned(),
                "sha256:warm-abc".to_owned(),
            )]),
            asset_version: "v1".to_owned(),
            manifest_digest: "d".to_owned(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: true,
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

    let disk_id = DiskId::try_new("seed-disk").unwrap();
    let disk_path = mgr.disks().store().disk_path(&disk_id);
    fs::write(&disk_path, vec![0_u8; 4096]).unwrap();
    let cache_key = CacheKey::try_new("rust-main-x86_64").unwrap();
    mgr.disks()
        .store()
        .promote_cache_base(&disk_id, &cache_key)
        .unwrap();

    let app = HttpGatewayServer::router(Arc::clone(&mgr), Some(OP_TOKEN.to_owned()));

    let (status, node) =
        send_router_json(&app, Method::GET, "/v1/node/status", Some(OP_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK, "body={node}");
    assert_eq!(node["node_id"], "node-test-01");
    assert_eq!(node["arch"], std::env::consts::ARCH);
    assert_eq!(
        node["labels"],
        json!({ "tier": "untrusted-pr", "zone": "fsn1" })
    );
    assert_eq!(node["max_sandboxes"], 48);
    assert_eq!(node["mem_reserve_mib"], 2048);
    assert_eq!(node["active_sandboxes"], 0);
    assert_eq!(node["spare_pool_warm"], 0);
    assert!(node["ficlone_supported"].is_boolean());
    assert!(node["mem_total_mib"].as_u64().unwrap() > 0);
    assert_eq!(
        node["warm_checkpoints"],
        json!([{ "checkpoint_id": "cp-warm-1", "warm_spec_hash": "sha256:warm-abc" }])
    );
    assert_eq!(node["cache_keys"], json!(["rust-main-x86_64"]));

    let (ag_status, ag_body) = send_router_json(
        &app,
        Method::POST,
        "/v1/agent-tokens",
        Some(OP_TOKEN),
        Some(json!({})),
    )
    .await;
    assert_eq!(ag_status, StatusCode::CREATED);
    let ag_token = ag_body["token"].as_str().unwrap();
    let (status, _) =
        send_router_json(&app, Method::GET, "/v1/node/status", Some(ag_token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (ls_status, ls_body) = mint_lease(
        &app,
        json!({
            "lease_id": "lease-1",
            "sandbox_id": "sb-1",
            "allow_exec": true,
            "ttl_secs": 60
        }),
    )
    .await;
    assert_eq!(ls_status, StatusCode::CREATED);
    let ls_token = ls_body["token"].as_str().unwrap();
    let (status, _) =
        send_router_json(&app, Method::GET, "/v1/node/status", Some(ls_token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn lease_token_lifecycle_validation_redaction_revoke_and_ttl_expiry() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp, &[]);
    let mgr = SandboxManager::new(cfg).unwrap();
    let app = HttpGatewayServer::router(Arc::clone(&mgr), Some(OP_TOKEN.to_owned()));

    for bad in [
        json!({ "lease_id": "", "sandbox_id": "sb-1", "ttl_secs": 60 }),
        json!({ "lease_id": "l-1", "sandbox_id": "../escape", "ttl_secs": 60 }),
        json!({ "lease_id": "l-1", "sandbox_id": "sb-1", "allow_cas_sync": true, "ttl_secs": 60 }),
        json!({ "lease_id": "l-1", "sandbox_id": "sb-1", "ttl_secs": 0 }),
        json!({ "lease_id": "l-1", "sandbox_id": "sb-1", "ttl_secs": 7201 }),
    ] {
        let (status, _) = mint_lease(&app, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    let (status, minted) = mint_lease(
        &app,
        json!({
            "lease_id": "lease-lifecycle",
            "sandbox_id": "sb-life",
            "workspace_branch": "pr/10",
            "allow_exec": true,
            "allow_rollback": true,
            "allow_cas_sync": true,
            "allow_mcp": true,
            "ttl_secs": 300
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "mint={minted}");
    let token_id = minted["token_id"].as_str().unwrap().to_owned();
    let raw_token = minted["token"].as_str().unwrap().to_owned();
    assert!(raw_token.starts_with("pm_ls_"));

    let (status, listed) =
        send_router_json(&app, Method::GET, "/v1/lease-tokens", Some(OP_TOKEN), None).await;
    assert_eq!(status, StatusCode::OK);
    let tokens = listed["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0]["token_id"], token_id);
    assert!(tokens[0].get("token").is_none());

    let (status, deleted) = send_router_json(
        &app,
        Method::DELETE,
        &format!("/v1/lease-tokens/{token_id}"),
        Some(OP_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(deleted["deleted"], true);

    let (status, _) = send_router_json(
        &app,
        Method::DELETE,
        &format!("/v1/lease-tokens/{token_id}"),
        Some(OP_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = send_router_json(
        &app,
        Method::GET,
        "/v1/sandboxes/sb-life",
        Some(&raw_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let server = HttpGatewayServer::bind_with_options(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&mgr),
        Some(OP_TOKEN.to_owned()),
        false,
        None,
    )
    .await
    .unwrap();
    let addr = server.local_addr();
    assert!(server.lease_tokens().list().is_empty());
    let (tx, rx) = oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let mint_payload = serde_json::to_vec(&json!({
        "lease_id": "lease-ttl",
        "sandbox_id": "sb-ttl",
        "allow_exec": true,
        "ttl_secs": 1
    }))
    .unwrap();
    let mint_req = format!(
        "POST /v1/lease-tokens HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {OP_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        mint_payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(mint_req.as_bytes()).await.unwrap();
    stream.write_all(&mint_payload).await.unwrap();
    let mut resp_buf = Vec::new();
    stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    let (_, body_str) = resp_str.split_once("\r\n\r\n").unwrap();
    let body_json: Value = serde_json::from_str(body_str).unwrap();
    let short_token = body_json["token"].as_str().unwrap();

    tokio::time::sleep(Duration::from_millis(1150)).await;
    let probe_req = format!(
        "GET /v1/sandboxes/sb-ttl HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {short_token}\r\nConnection: close\r\n\r\n"
    );
    let mut stream2 = TcpStream::connect(addr).await.unwrap();
    stream2.write_all(probe_req.as_bytes()).await.unwrap();
    let mut probe_buf = Vec::new();
    stream2.read_to_end(&mut probe_buf).await.unwrap();
    let probe_head = String::from_utf8_lossy(&probe_buf);
    assert!(
        probe_head.starts_with("HTTP/1.1 401 "),
        "expected 401 after TTL expiry, got: {probe_head}"
    );

    let _ = tx.send(());
    srv_task.await.unwrap();
}

#[tokio::test]
async fn lease_token_permission_matrix_and_cas_mcp_isolation() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_test_config(&tmp, &[]);
    let mgr = SandboxManager::new(cfg).unwrap();

    let store = mgr.workspaces().store().clone();
    let allowed_branch = BranchName::parse("pr/allowed").unwrap();
    let secret_branch = BranchName::parse("other/secret").unwrap();

    let d_a1 = store.objects().put_blob(b"alpha-v1").unwrap();
    let mut entries_1 = BTreeMap::new();
    entries_1.insert(
        RelPath::parse("a.txt").unwrap(),
        FlatEntry::File {
            digest: d_a1,
            size: 8,
            mode: EntryMode::regular_default(),
        },
    );
    store
        .commit_flat_tree(
            &allowed_branch,
            entries_1.clone(),
            &CommitOptions::new("c1"),
        )
        .unwrap();
    let allowed_commit_1 = store.branch_head(&allowed_branch).unwrap();

    let d_b2 = store.objects().put_blob(b"beta-v2").unwrap();
    let mut entries_2 = entries_1;
    entries_2.insert(
        RelPath::parse("b.txt").unwrap(),
        FlatEntry::File {
            digest: d_b2,
            size: 7,
            mode: EntryMode::regular_default(),
        },
    );
    store
        .commit_flat_tree(&allowed_branch, entries_2, &CommitOptions::new("c2"))
        .unwrap();

    let d_secret = store.objects().put_blob(b"top-secret-payload").unwrap();
    let mut secret_entries = BTreeMap::new();
    secret_entries.insert(
        RelPath::parse("secret.txt").unwrap(),
        FlatEntry::File {
            digest: d_secret,
            size: 18,
            mode: EntryMode::regular_default(),
        },
    );
    store
        .commit_flat_tree(&secret_branch, secret_entries, &CommitOptions::new("sec"))
        .unwrap();
    let secret_commit = store.branch_head(&secret_branch).unwrap();

    let app = HttpGatewayServer::router(Arc::clone(&mgr), Some(OP_TOKEN.to_owned()));

    let (status, full_minted) = mint_lease(
        &app,
        json!({
            "lease_id": "lease-full",
            "sandbox_id": "sb-bound",
            "workspace_branch": "pr/allowed",
            "allow_exec": true,
            "allow_rollback": true,
            "allow_cas_sync": true,
            "allow_mcp": true,
            "ttl_secs": 300
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let full_tok = full_minted["token"].as_str().unwrap();

    let (status, _) = send_router_json(
        &app,
        Method::GET,
        "/v1/sandboxes/sb-bound",
        Some(full_tok),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let upload_bytes = b"uploaded-in-lease".to_vec();
    let upload_digest = sha256_hex(&upload_bytes);
    let (status, missing) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/missing-blobs",
        Some(full_tok),
        Some(json!({ "digests": [d_a1.to_hex(), d_secret.to_hex(), upload_digest] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // `d_a1` is reachable from `pr/allowed` (not missing), whereas `d_secret` belongs to
    // `other/secret` and MUST be reported as missing to prevent a global CAS existence oracle.
    assert_eq!(
        missing["missing"],
        json!([d_secret.to_hex(), upload_digest])
    );

    let (status, _, _) = send_router(
        &app,
        Method::PUT,
        &format!("/v1/cas/blobs/{upload_digest}"),
        Some(full_tok),
        Some(upload_bytes.clone()),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // After uploading `upload_digest`, it is recognized as present for this lease while
    // `d_secret` remains hidden.
    let (status, missing_after_put) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/missing-blobs",
        Some(full_tok),
        Some(json!({ "digests": [d_a1.to_hex(), d_secret.to_hex(), upload_digest] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(missing_after_put["missing"], json!([d_secret.to_hex()]));

    // Digest-reference exfiltration attempt: committing another tenant's existing CAS blob
    // onto the lease's own branch MUST be rejected with 403 Forbidden.
    let (status, _) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/commits",
        Some(full_tok),
        Some(json!({
            "branch": "pr/allowed",
            "entries": {
                "stolen.txt": { "kind": "file", "digest": d_secret.to_hex(), "size": 18, "mode": 0o644 }
            },
            "message": "exfiltrate other tenant blob"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/commits",
        Some(full_tok),
        Some(json!({
            "branch": "pr/allowed",
            "entries": {
                "c.txt": { "kind": "file", "digest": upload_digest, "size": upload_bytes.len(), "mode": 0o644 }
            },
            "message": "lease commit"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, blob_raw) = send_router(
        &app,
        Method::GET,
        &format!("/v1/cas/blobs/{upload_digest}"),
        Some(full_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(blob_raw, upload_bytes);

    let (status, delta_same) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/export-delta",
        Some(full_tok),
        Some(json!({ "base_branch": "pr/allowed", "target_branch": "pr/allowed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "delta_same={delta_same}");

    let (status, delta_anc) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/export-delta",
        Some(full_tok),
        Some(json!({ "base_commit": allowed_commit_1.to_hex(), "target_branch": "pr/allowed" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "delta_anc={delta_anc}");

    let (status, mcp_init) = send_router_json(
        &app,
        Method::POST,
        "/mcp",
        Some(full_tok),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(mcp_init["result"]["serverInfo"]["name"].is_string());

    let (status, _, _) = send_router(
        &app,
        Method::GET,
        &format!("/v1/cas/blobs/{}", d_secret.to_hex()),
        Some(full_tok),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = send_router_json(
        &app,
        Method::POST,
        "/v1/cas/commits",
        Some(full_tok),
        Some(json!({
            "branch": "other/secret",
            "entries": {},
            "message": "escape"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    for bad_delta in [
        json!({ "base_branch": "other/secret", "target_branch": "other/secret" }),
        json!({ "base_branch": "other/secret", "target_branch": "pr/allowed" }),
        json!({ "base_commit": secret_commit.to_hex(), "target_branch": "pr/allowed" }),
    ] {
        let (status, _) = send_router_json(
            &app,
            Method::POST,
            "/v1/cas/export-delta",
            Some(full_tok),
            Some(bad_delta),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    for (method, path, payload) in [
        (Method::GET, "/v1/sandboxes/sb-other", None),
        (
            Method::POST,
            "/v1/sandboxes/sb-other/run",
            Some(json!({ "argv": ["echo", "hi"] })),
        ),
        (
            Method::POST,
            "/v1/sandboxes/sb-other/run/stream",
            Some(json!({ "argv": ["echo", "hi"] })),
        ),
        (
            Method::GET,
            "/v1/sandboxes/sb-other/files?path=/etc/hosts",
            None,
        ),
        (
            Method::PUT,
            "/v1/sandboxes/sb-other/files?path=/tmp/x",
            None,
        ),
        (Method::POST, "/v1/sandboxes/sb-other/rollback", None),
    ] {
        let (status, _) = send_router_json(&app, method, path, Some(full_tok), payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "path={path}");
    }

    for (method, path) in [
        (Method::GET, "/v1/node/status"),
        (Method::GET, "/v1/capabilities"),
        (Method::GET, "/v1/sandboxes"),
        (Method::POST, "/v1/sandboxes"),
        (Method::GET, "/v1/agent-tokens"),
        (Method::GET, "/v1/lease-tokens"),
        (Method::GET, "/v1/caches"),
        (Method::GET, "/v1/disks"),
        (Method::GET, "/v1/checkpoints"),
        (Method::POST, "/v1/checkpoints/cp-1/fork"),
    ] {
        let (status, _) = send_router_json(&app, method, path, Some(full_tok), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "op route={path}");
    }

    for (id, name, args) in [
        (2, "sandbox_fork", json!({ "checkpoint_id": "cp-1" })),
        (3, "sandbox_checkpoint", json!({ "name": "cp-illegal" })),
        (
            4,
            "workspace_diff",
            json!({ "base_branch": "other/secret", "target_branch": "pr/allowed" }),
        ),
    ] {
        let (status, mcp_err) = send_router_json(
            &app,
            Method::POST,
            "/mcp",
            Some(full_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "tool={name}");
        assert_eq!(mcp_err["error"]["code"], -32003, "tool={name}: {mcp_err}");
    }

    let (_, no_cap_minted) = mint_lease(
        &app,
        json!({
            "lease_id": "lease-readonly",
            "sandbox_id": "sb-bound",
            "workspace_branch": "pr/allowed",
            "allow_exec": false,
            "allow_rollback": false,
            "allow_cas_sync": false,
            "allow_mcp": false,
            "ttl_secs": 120
        }),
    )
    .await;
    let ro_tok = no_cap_minted["token"].as_str().unwrap();

    for (method, path, payload) in [
        (
            Method::POST,
            "/v1/sandboxes/sb-bound/run",
            Some(json!({ "argv": ["true"] })),
        ),
        (
            Method::POST,
            "/v1/sandboxes/sb-bound/run/stream",
            Some(json!({ "argv": ["true"] })),
        ),
        (
            Method::GET,
            "/v1/sandboxes/sb-bound/files?path=/tmp/a",
            None,
        ),
        (
            Method::PUT,
            "/v1/sandboxes/sb-bound/files?path=/tmp/a",
            None,
        ),
        (Method::POST, "/v1/sandboxes/sb-bound/rollback", None),
        (
            Method::POST,
            "/v1/cas/missing-blobs",
            Some(json!({ "digests": [] })),
        ),
        (
            Method::POST,
            "/v1/cas/commits",
            Some(json!({ "branch": "pr/allowed", "entries": {} })),
        ),
        (
            Method::POST,
            "/v1/cas/export-delta",
            Some(json!({ "base_branch": "pr/allowed", "target_branch": "pr/allowed" })),
        ),
        (
            Method::POST,
            "/mcp",
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
        ),
    ] {
        let (status, _) = send_router_json(&app, method, path, Some(ro_tok), payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "ro path={path}");
    }

    let (_, mcp_only_minted) = mint_lease(
        &app,
        json!({
            "lease_id": "lease-mcp-only",
            "sandbox_id": "sb-bound",
            "workspace_branch": "pr/allowed",
            "allow_exec": false,
            "allow_rollback": false,
            "allow_cas_sync": false,
            "allow_mcp": true,
            "ttl_secs": 120
        }),
    )
    .await;
    let mcp_only_tok = mcp_only_minted["token"].as_str().unwrap();
    for (id, name, args) in [
        (10, "sandbox_exec", json!({ "argv": ["true"] })),
        (11, "sandbox_read_file", json!({ "path": "/etc/hostname" })),
        (
            12,
            "sandbox_write_file",
            json!({ "path": "/tmp/x", "content": "hi" }),
        ),
        (13, "sandbox_rollback", json!({})),
        (14, "workspace_diff", json!({ "base_branch": "pr/allowed" })),
    ] {
        let (status, mcp_err) = send_router_json(
            &app,
            Method::POST,
            "/mcp",
            Some(mcp_only_tok),
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(mcp_err["error"]["code"], -32003, "tool={name}: {mcp_err}");
    }
}

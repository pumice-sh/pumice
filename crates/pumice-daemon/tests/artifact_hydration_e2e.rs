#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[tokio::test] functions"
)]

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, ETAG};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use clap::Parser;
use flate2::Compression;
use flate2::write::GzEncoder;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::http_gateway::HttpGatewayServer;
use pumice_daemon::sandbox::SandboxManager;
use pumice_disk::{CacheKey, DiskId};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tower::ServiceExt;

const OP_TOKEN: &str = "pumice-operator-token-0123456789abcdef";
const S3_ACCESS: &str = "AKIDHYDRATE";
const S3_SECRET: &str = "SECRETHYDRATE";

#[derive(Clone, Default)]
struct MockS3 {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    cache_img_gets: Arc<AtomicUsize>,
}

async fn mock_s3_handler(
    State(st): State<MockS3>,
    Path((bucket, key)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={S3_ACCESS}/")) {
        return (StatusCode::FORBIDDEN, Vec::new()).into_response();
    }
    let full = format!("{bucket}/{key}");
    match method {
        Method::PUT => {
            st.objects.lock().unwrap().insert(full, body.to_vec());
            (StatusCode::OK, [(ETAG, "\"mock\"")], Vec::new()).into_response()
        }
        Method::HEAD => {
            let guard = st.objects.lock().unwrap();
            match guard.get(&full) {
                Some(v) => (
                    StatusCode::OK,
                    [(CONTENT_LENGTH, v.len().to_string())],
                    Vec::new(),
                )
                    .into_response(),
                None => (StatusCode::NOT_FOUND, Vec::new()).into_response(),
            }
        }
        Method::GET => {
            if key.ends_with(".img.gz") {
                st.cache_img_gets.fetch_add(1, Ordering::SeqCst);
            }
            let guard = st.objects.lock().unwrap();
            match guard.get(&full) {
                Some(v) => (StatusCode::OK, v.clone()).into_response(),
                None => (StatusCode::NOT_FOUND, Vec::new()).into_response(),
            }
        }
        Method::DELETE => {
            if st.objects.lock().unwrap().remove(&full).is_some() {
                (StatusCode::NO_CONTENT, Vec::new()).into_response()
            } else {
                (StatusCode::NOT_FOUND, Vec::new()).into_response()
            }
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, Vec::new()).into_response(),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let digest = h.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn build_daemon_router(
    tmp: &TempDir,
    name: &str,
    s3_endpoint: Option<&str>,
) -> (Arc<SandboxManager>, Router) {
    let root = tmp.path().join(name);
    let sock = root.join("run").join("pumiced.sock");
    let state = root.join("state");
    let assets = root.join("assets");
    let mut argv = vec![
        "pumiced".to_owned(),
        "--socket".to_owned(),
        sock.to_string_lossy().into_owned(),
        "--state-dir".to_owned(),
        state.to_string_lossy().into_owned(),
        "--assets-dir".to_owned(),
        assets.to_string_lossy().into_owned(),
        "--node-id".to_owned(),
        name.to_owned(),
        "--spare-pool-size".to_owned(),
        "0".to_owned(),
        "--disable-prewarm".to_owned(),
    ];
    if let Some(ep) = s3_endpoint {
        argv.extend([
            "--artifact-s3-endpoint".to_owned(),
            ep.to_owned(),
            "--artifact-s3-bucket".to_owned(),
            "pumice-art".to_owned(),
            "--artifact-s3-prefix".to_owned(),
            "fleet-e2e".to_owned(),
            "--artifact-s3-access-key".to_owned(),
            S3_ACCESS.to_owned(),
            "--artifact-s3-secret-key".to_owned(),
            S3_SECRET.to_owned(),
        ]);
    }
    let cfg = DaemonConfig::from_cli(CliArgs::parse_from(argv));
    let mgr = SandboxManager::new(cfg).unwrap();
    let router =
        HttpGatewayServer::tunnel_router(Arc::clone(&mgr), Some(OP_TOKEN.to_owned()), None)
            .expect("build tunnel router");
    (mgr, router)
}

async fn send_raw(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Vec<u8>,
    content_type: Option<&str>,
) -> (StatusCode, Value, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        builder = builder.header("content-type", ct);
    }
    let req = builder.body(Body::from(body)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let raw = to_bytes(resp.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    let parsed = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, parsed, raw)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let ct = (!bytes.is_empty()).then_some("application/json");
    let (st, val, _) = send_raw(app, method, uri, Some(OP_TOKEN), bytes, ct).await;
    (st, val)
}

#[tokio::test]
async fn s3_lazy_cas_and_cache_hydration_and_corruption_guards() {
    let mock_s3 = MockS3::default();
    let s3_app = Router::new()
        .route(
            "/{bucket}/{*key}",
            get(mock_s3_handler)
                .put(mock_s3_handler)
                .head(mock_s3_handler)
                .delete(mock_s3_handler),
        )
        .with_state(mock_s3.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s3_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, s3_app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
    });
    let s3_url = format!("http://{s3_addr}");

    let tmp = TempDir::new().unwrap();
    let (_plain_mgr, plain_router) = build_daemon_router(&tmp, "node-plain", None);
    let (warm_mgr, warm_router) = build_daemon_router(&tmp, "node-warm", Some(&s3_url));
    let (_cold_mgr, cold_router) = build_daemon_router(&tmp, "node-cold", Some(&s3_url));

    let (st, plain_status) = send_json(&plain_router, Method::GET, "/v1/node/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(plain_status["artifact_store_configured"], false);
    let (st, _) = send_json(&plain_router, Method::POST, "/v1/caches/k1/hydrate", None).await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED);

    let (st, cold_status) = send_json(&cold_router, Method::GET, "/v1/node/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cold_status["artifact_store_configured"], true);

    let payload_a = b"phase3b-lazy-cas-blob-a".to_vec();
    let digest_a = sha256_hex(&payload_a);
    let (st, _, _) = send_raw(
        &warm_router,
        Method::PUT,
        &format!("/v1/cas/blobs/{digest_a}"),
        Some(OP_TOKEN),
        payload_a.clone(),
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let s3_key_a = format!(
        "pumice-art/fleet-e2e/cas/v1/{}/{}/{digest_a}",
        &digest_a[0..2],
        &digest_a[2..4]
    );
    let mut published = false;
    for _ in 0..40 {
        if mock_s3.objects.lock().unwrap().contains_key(&s3_key_a) {
            published = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(published, "async CAS write-through upload did not complete");

    let digest_absent = sha256_hex(b"never-uploaded");
    let (st, missing_resp) = send_json(
        &cold_router,
        Method::POST,
        "/v1/cas/missing-blobs",
        Some(json!({ "digests": [digest_a, digest_absent] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(missing_resp["missing"], json!([digest_absent]));

    let payload_b = b"phase3b-lazy-cas-blob-b".to_vec();
    let digest_b = sha256_hex(&payload_b);
    let s3_key_b = format!(
        "pumice-art/fleet-e2e/cas/v1/{}/{}/{digest_b}",
        &digest_b[0..2],
        &digest_b[2..4]
    );
    mock_s3
        .objects
        .lock()
        .unwrap()
        .insert(s3_key_b, payload_b.clone());

    let (st, _, fetched_b) = send_raw(
        &cold_router,
        Method::GET,
        &format!("/v1/cas/blobs/{digest_b}"),
        Some(OP_TOKEN),
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched_b, payload_b);

    let expected_c = sha256_hex(b"good-data-c");
    let s3_key_c = format!(
        "pumice-art/fleet-e2e/cas/v1/{}/{}/{expected_c}",
        &expected_c[0..2],
        &expected_c[2..4]
    );
    mock_s3
        .objects
        .lock()
        .unwrap()
        .insert(s3_key_c, b"corrupted-data-c".to_vec());
    let (st, bad_missing) = send_json(
        &cold_router,
        Method::POST,
        "/v1/cas/missing-blobs",
        Some(json!({ "digests": [expected_c] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bad_missing["missing"], json!([expected_c]));
    let (st, _, _) = send_raw(
        &cold_router,
        Method::GET,
        &format!("/v1/cas/blobs/{expected_c}"),
        Some(OP_TOKEN),
        Vec::new(),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY);

    let disk_id = DiskId::try_new("warm-seed").unwrap();
    let disk_path = warm_mgr.disks().store().disk_path(&disk_id);
    let raw_img = vec![0x5A_u8; 16_384];
    fs::write(&disk_path, &raw_img).unwrap();
    let ckey = CacheKey::try_new("rust-hyd-test").unwrap();
    let promoted = warm_mgr
        .disks()
        .store()
        .promote_cache_base(&disk_id, &ckey)
        .unwrap();

    let (st, pub_resp) = send_json(
        &warm_router,
        Method::POST,
        "/v1/caches/rust-hyd-test/publish",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "publish={pub_resp}");
    assert_eq!(pub_resp["sha256"], promoted.digest_sha256);

    let (res1, res2) = tokio::join!(
        send_json(
            &cold_router,
            Method::POST,
            "/v1/caches/rust-hyd-test/hydrate",
            None
        ),
        send_json(
            &cold_router,
            Method::POST,
            "/v1/caches/rust-hyd-test/hydrate",
            None
        ),
    );
    assert_eq!(res1.0, StatusCode::OK, "res1={res1:?}");
    assert_eq!(res2.0, StatusCode::OK, "res2={res2:?}");
    let statuses = [
        res1.1["status"].as_str().unwrap(),
        res2.1["status"].as_str().unwrap(),
    ];
    assert!(statuses.contains(&"hydrated"), "statuses={statuses:?}");
    assert!(statuses.contains(&"local_hit"), "statuses={statuses:?}");
    assert_eq!(
        mock_s3.cache_img_gets.load(Ordering::SeqCst),
        1,
        "single-flight should download .img.gz only once"
    );

    let (st, list_resp) = send_json(&cold_router, Method::GET, "/v1/caches", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_resp["caches"][0]["key"], "rust-hyd-test");
    assert_eq!(
        list_resp["caches"][0]["digest_sha256"],
        promoted.digest_sha256
    );

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&[0x77_u8; 4096]).unwrap();
    let gz_bad = enc.finish().unwrap();
    {
        let mut guard = mock_s3.objects.lock().unwrap();
        guard.insert(
            "pumice-art/fleet-e2e/caches/v1/rust-corrupt.img.gz".to_owned(),
            gz_bad,
        );
        guard.insert(
            "pumice-art/fleet-e2e/caches/v1/rust-corrupt.json".to_owned(),
            serde_json::to_vec(&json!({
                "cache_key": "rust-corrupt",
                "sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "logical_bytes": 4096,
                "compressed_bytes": 64,
                "updated_at_ms": 1
            }))
            .unwrap(),
        );
    }
    let (st, bad_hyd) = send_json(
        &cold_router,
        Method::POST,
        "/v1/caches/rust-corrupt/hydrate",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_GATEWAY, "expected 502={bad_hyd}");

    let _ = stop_tx.send(());
}

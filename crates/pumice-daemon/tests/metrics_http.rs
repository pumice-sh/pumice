#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use pumice_daemon::config::{CliArgs, DaemonConfig};
use pumice_daemon::metrics::{DaemonMetrics, MetricsServer, ProxyBlockReason};
use pumice_daemon::server::DaemonServer;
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

async fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn metrics_http_serves_prometheus_text_and_enforces_read_only() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = make_test_config(&tmp);
    let bound = DaemonServer::bind(cfg).unwrap();
    let mgr = Arc::clone(bound.manager());

    mgr.register_managed_sandbox("sb-metrics-1".into(), String::new(), None, None)
        .unwrap();

    let metrics = DaemonMetrics::new();
    metrics.record_spare_pool_hit();
    metrics.record_spare_pool_miss();
    metrics.observe_fork_duration(Duration::from_micros(900));
    metrics.observe_rollback_duration(Duration::from_micros(300));
    metrics.record_proxy_block_reason(ProxyBlockReason::Policy);
    metrics.record_proxy_scrub();
    metrics.record_disk_lease_acquire();

    let server = MetricsServer::bind("127.0.0.1:0".parse().unwrap(), Some(mgr), metrics)
        .await
        .unwrap();
    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .serve_with_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let resp = send_raw_http(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (headers, body) = resp.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 OK"), "headers={headers}");
    assert!(
        headers.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"),
        "headers={headers}"
    );
    assert!(body.contains("pumice_sandboxes_active 1\n"), "body={body}");
    assert!(
        body.contains("pumice_sandboxes_by_state{state=\"ready\"} 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_spare_pool_hits_total 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_spare_pool_misses_total 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_fork_duration_seconds_count 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_rollback_duration_seconds_count 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_proxy_blocks_total 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_proxy_scrubs_total 1\n"),
        "body={body}"
    );
    assert!(
        body.contains("pumice_disk_leases_acquired_total 1\n"),
        "body={body}"
    );

    let head_resp = send_raw_http(
        addr,
        "HEAD /metrics?foo=bar HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let (head_headers, head_body) = head_resp.split_once("\r\n\r\n").unwrap();
    assert!(head_headers.starts_with("HTTP/1.1 200 OK"));
    assert!(head_body.is_empty());

    let health_resp = send_raw_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(health_resp.ends_with("ok\n"));

    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let mut_resp = send_raw_http(
            addr,
            &format!("{method} /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert!(
            mut_resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
            "{method} resp={mut_resp}"
        );
        assert!(mut_resp.contains("Allow: GET, HEAD"));
    }

    let not_found = send_raw_http(addr, "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(not_found.starts_with("HTTP/1.1 404 Not Found"));

    let _ = shutdown_tx.send(());
    task.await.unwrap().unwrap();
    bound.manager().shutdown_all().await;
}

#[tokio::test]
async fn metrics_http_rejects_non_loopback_bind_address() {
    let err = MetricsServer::bind("0.0.0.0:0".parse().unwrap(), None, DaemonMetrics::new())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("loopback-bound"), "{err}");
}

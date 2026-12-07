//! Multi-host `pumice-hub` fleet soak stress harness (`--fleet-soak`).
//!
//! Spawns a real SQLite-backed [`pumice_hub::HubServer`] coordinating `N` mock `pumiced` hosts,
//! drives concurrent lease create -> proxy run -> rollback -> release storms interleaved with live
//! host `drain`/`undrain` cycles and short-TTL lease reaping, and asserts zero orphan sandboxes,
//! zero leaked host tokens, zero SQLite lock failures, and bounded process FD drift.

mod mock_host;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use pumice_hub::HubServer;
use pumice_hub::config::{DEFAULT_GITHUB_OIDC_AUDIENCE, DEFAULT_GITHUB_OIDC_ISSUER, HubConfig};
use pumice_hub::poller::{poll_once, reap_expired_leases_once};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{Barrier, oneshot};
use tokio::task::JoinSet;

use crate::gates::LatencyStats;
use crate::soak::{signed_delta_usize, snapshot_fd_targets};
use mock_host::{MOCK_HOST_OP_TOKEN, MockHostHandle};

const ADMIN_TOKEN: &str = "pumice-fleet-soak-admin-token-0123456789abcdef";
const WARM_C0_HASH: &str = "sha256:fleet-soak-warm-c0-00000000000000000000000000000000";

/// Configuration knobs for [`run_fleet_soak`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct FleetSoakConfig {
    /// Number of simulated `pumiced` hosts enrolled in `pumice-hub` (must be >= 2 for drain).
    pub hosts: usize,
    /// Concurrent lease worker tasks.
    pub concurrency: usize,
    /// Number of create -> run -> rollback -> release iterations per worker.
    pub iterations_per_worker: usize,
    /// Deliberately unreleased short-TTL leases reaped via `reap_expired_leases_once`.
    pub ttl_reap_count: usize,
    /// Number of concurrent host `drain` -> `undrain` cycles run alongside worker traffic.
    pub drain_cycles: usize,
}

/// Aggregated multi-host soak verification report emitted by `--fleet-soak`.
#[derive(Debug, Serialize)]
pub(crate) struct FleetSoakReport {
    pub hosts: usize,
    pub concurrency: usize,
    pub iterations_per_worker: usize,
    pub completed_iterations: usize,
    pub failed_iterations: usize,
    pub total_forks: usize,
    pub total_rollbacks: usize,
    pub drain_cycles_completed: usize,
    pub reaped_leases: usize,
    pub active_leases_remaining: usize,
    pub orphan_sandboxes: usize,
    pub leaked_host_tokens: usize,
    pub fd_before: usize,
    pub fd_after: usize,
    pub fd_delta: isize,
    pub lease_create_ms: LatencyStats,
    pub proxy_run_ms: LatencyStats,
    pub rollback_ms: LatencyStats,
    pub lease_release_ms: LatencyStats,
    pub passed: bool,
}

#[derive(Default)]
struct WorkerSamples {
    create_ms: Vec<f64>,
    run_ms: Vec<f64>,
    rollback_ms: Vec<f64>,
    release_ms: Vec<f64>,
    completed: usize,
    failed: usize,
}

async fn http_json(
    addr: SocketAddr,
    method: Method,
    path: &str,
    bearer: &str,
    body: Option<Value>,
) -> Result<(u16, Value)> {
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect {addr}"))?;
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let bytes = match body {
        Some(v) => Bytes::from(serde_json::to_vec(&v)?),
        None => Bytes::new(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, "127.0.0.1")
        .header(AUTHORIZATION, format!("Bearer {bearer}"));
    if !bytes.is_empty() {
        builder = builder.header(CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Full::new(bytes))?;
    let res = sender.send_request(req).await?;
    let status = res.status().as_u16();
    let raw = res.into_body().collect().await?.to_bytes();
    let val = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    drop(sender);
    let _ = conn_task.await;
    Ok((status, val))
}

async fn run_worker_loop(
    worker_id: usize,
    iterations: usize,
    hub_addr: SocketAddr,
    runner_token: String,
    barrier: Arc<Barrier>,
) -> WorkerSamples {
    let mut out = WorkerSamples::default();
    barrier.wait().await;

    for iter in 0..iterations {
        let key = format!("fleet-soak-w{worker_id}-i{iter}-{}", uuid::Uuid::new_v4());
        let create_req = json!({
            "idempotency_key": key,
            "arch": std::env::consts::ARCH,
            "labels": { "tier": "untrusted-pr" },
            "warm_spec_hash": WARM_C0_HASH,
            "access_mode": "PROXY",
            "workspace_branch": format!("pr/{}", worker_id + 1),
            "vcpu": 1,
            "mem_mib": 256,
            "ttl_secs": 120,
        });

        let t0 = Instant::now();
        let Ok((st, lease_val)) = http_json(
            hub_addr,
            Method::POST,
            "/v1/fleet/leases",
            &runner_token,
            Some(create_req),
        )
        .await
        else {
            out.failed += 1;
            continue;
        };
        if st != 201 {
            out.failed += 1;
            continue;
        }
        out.create_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let lease_id = lease_val["lease"]["lease_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let sandbox_id = lease_val["lease"]["sandbox_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        let t1 = Instant::now();
        let run_ok = matches!(
            http_json(
                hub_addr,
                Method::POST,
                &format!("/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/{sandbox_id}/run"),
                &runner_token,
                Some(json!({ "argv": ["/bin/echo", "ok"] })),
            )
            .await,
            Ok((200, _))
        );
        if run_ok {
            out.run_ms.push(t1.elapsed().as_secs_f64() * 1000.0);
        }

        let t2 = Instant::now();
        let rb_ok = matches!(
            http_json(
                hub_addr,
                Method::POST,
                &format!("/v1/fleet/leases/{lease_id}/proxy/v1/sandboxes/{sandbox_id}/rollback"),
                &runner_token,
                Some(json!({})),
            )
            .await,
            Ok((200, _))
        );
        if rb_ok {
            out.rollback_ms.push(t2.elapsed().as_secs_f64() * 1000.0);
        }

        let t3 = Instant::now();
        let rel_ok = matches!(
            http_json(
                hub_addr,
                Method::DELETE,
                &format!("/v1/fleet/leases/{lease_id}"),
                &runner_token,
                None,
            )
            .await,
            Ok((200, _))
        );
        if rel_ok {
            out.release_ms.push(t3.elapsed().as_secs_f64() * 1000.0);
        }

        if run_ok && rb_ok && rel_ok {
            out.completed += 1;
        } else {
            out.failed += 1;
        }
    }

    out
}

/// Run the multi-host fleet soak validation against `N` mock `pumiced` hosts and 1 `pumice-hub`.
pub(crate) async fn run_fleet_soak(cfg: FleetSoakConfig) -> Result<FleetSoakReport> {
    if cfg.hosts < 2 {
        bail!("--fleet-soak-hosts must be >= 2 so drain/undrain leaves capacity online");
    }
    if cfg.concurrency == 0 || cfg.iterations_per_worker == 0 {
        bail!("--fleet-soak-concurrency and --fleet-soak-iterations must be >= 1");
    }

    let tmp = tempfile::tempdir().context("create fleet-soak tempdir")?;
    let tok_file = tmp.path().join("host-op.tok");
    std::fs::write(&tok_file, MOCK_HOST_OP_TOKEN)?;
    let tok_ref = format!("file:{}", tok_file.display());

    let mut hosts = Vec::with_capacity(cfg.hosts);
    for idx in 0..cfg.hosts {
        let host_id = format!("soak-host-{idx}");
        hosts.push(MockHostHandle::spawn(&host_id, WARM_C0_HASH).await?);
    }

    let hub_cfg = HubConfig {
        bind: "127.0.0.1:0".parse()?,
        allow_remote: false,
        db_path: tmp.path().join("hub-soak.db"),
        bootstrap_admin_token: Some(ADMIN_TOKEN.to_owned()),
        heartbeat_interval_secs: 300,
        heartbeat_timeout_secs: 600,
        reaper_interval_secs: 300,
        oidc_jwks_url: "http://127.0.0.1:9/jwks".to_owned(),
        oidc_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_owned(),
        oidc_audience: DEFAULT_GITHUB_OIDC_AUDIENCE.to_owned(),
        require_kvm_ready: true,
        jwks_refresh_cooldown_secs: 30,
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        metrics_bind: None,
    };
    let srv = HubServer::bind(hub_cfg).await?;
    let hub_addr = srv.local_addr();
    let hub_state = srv.state().clone();
    let (hub_tx, hub_rx) = oneshot::channel::<()>();
    let hub_task = tokio::spawn(async move {
        let _ = srv
            .serve_with_shutdown(async {
                let _ = hub_rx.await;
            })
            .await;
    });

    for h in &hosts {
        let (st, body) = http_json(
            hub_addr,
            Method::POST,
            "/v1/fleet/hosts",
            ADMIN_TOKEN,
            Some(json!({
                "host_id": h.node_id(),
                "endpoint_url": h.endpoint_url(),
                "auth_token_ref": tok_ref,
            })),
        )
        .await?;
        if st != 201 {
            bail!("enroll host {} failed (HTTP {st}): {body}", h.node_id());
        }
    }
    let polled = poll_once(&hub_state).await;
    if polled != cfg.hosts {
        bail!("expected {polled} == {} ready hosts after poll", cfg.hosts);
    }

    let (tok_st, tok_val) = http_json(
        hub_addr,
        Method::POST,
        "/v1/fleet/api-tokens",
        ADMIN_TOKEN,
        Some(json!({ "name": "fleet-soak-runner", "role": "DEVELOPER" })),
    )
    .await?;
    if tok_st != 201 {
        bail!("mint runner token failed (HTTP {tok_st}): {tok_val}");
    }
    let runner_token = tok_val["token"]
        .as_str()
        .context("missing runner token")?
        .to_owned();

    let fd_before = snapshot_fd_targets(std::process::id())?.len();
    let barrier = Arc::new(Barrier::new(cfg.concurrency + 1));
    let mut workers = JoinSet::new();
    for worker_id in 0..cfg.concurrency {
        workers.spawn(run_worker_loop(
            worker_id,
            cfg.iterations_per_worker,
            hub_addr,
            runner_token.clone(),
            Arc::clone(&barrier),
        ));
    }

    let drain_completed = Arc::new(AtomicUsize::new(0));
    let drain_counter = Arc::clone(&drain_completed);
    let drain_host = hosts[0].node_id().to_owned();
    let drain_task = tokio::spawn(async move {
        for _ in 0..cfg.drain_cycles {
            let d = http_json(
                hub_addr,
                Method::POST,
                &format!("/v1/fleet/hosts/{drain_host}/drain"),
                ADMIN_TOKEN,
                None,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(12)).await;
            let u = http_json(
                hub_addr,
                Method::POST,
                &format!("/v1/fleet/hosts/{drain_host}/undrain"),
                ADMIN_TOKEN,
                None,
            )
            .await;
            if matches!(d, Ok((200, _))) && matches!(u, Ok((200, _))) {
                drain_counter.fetch_add(1, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(12)).await;
        }
    });

    barrier.wait().await;

    let mut all_samples = WorkerSamples::default();
    while let Some(res) = workers.join_next().await {
        let s = res?;
        all_samples.completed += s.completed;
        all_samples.failed += s.failed;
        all_samples.create_ms.extend(s.create_ms);
        all_samples.run_ms.extend(s.run_ms);
        all_samples.rollback_ms.extend(s.rollback_ms);
        all_samples.release_ms.extend(s.release_ms);
    }
    drain_task.await?;

    // Exercise short-TTL expiration & reaper cleanup with zero manual DELETE.
    for i in 0..cfg.ttl_reap_count {
        let (st, val) = http_json(
            hub_addr,
            Method::POST,
            "/v1/fleet/leases",
            &runner_token,
            Some(json!({
                "idempotency_key": format!("fleet-soak-ttl-{i}-{}", uuid::Uuid::new_v4()),
                "warm_spec_hash": WARM_C0_HASH,
                "access_mode": "PROXY",
                "workspace_branch": "pr/ttl",
                "ttl_secs": 1,
            })),
        )
        .await?;
        if st != 201 {
            bail!("short-TTL lease allocation failed (HTTP {st}): {val}");
        }
    }

    let mut reaped_leases = 0_usize;
    if cfg.ttl_reap_count > 0 {
        tokio::time::sleep(Duration::from_millis(1250)).await;
        reaped_leases = reap_expired_leases_once(&hub_state).await;
    }

    // Settle client sockets before sampling final FDs.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let fd_after = snapshot_fd_targets(std::process::id())?.len();
    let fd_delta = signed_delta_usize(fd_after, fd_before);

    let active_leases_remaining = hub_state
        .store_call(|s| s.list_leases(None))
        .await?
        .into_iter()
        .filter(|l| l.state.is_active())
        .count();

    let orphan_sandboxes: usize = hosts.iter().map(MockHostHandle::active_sandboxes).sum();
    let leaked_host_tokens: usize = hosts.iter().map(MockHostHandle::active_lease_tokens).sum();
    let total_forks: usize = hosts.iter().map(MockHostHandle::total_forks).sum();
    let total_rollbacks: usize = hosts.iter().map(MockHostHandle::total_rollbacks).sum();

    let _ = hub_tx.send(());
    let _ = hub_task.await;
    for h in hosts {
        h.shutdown();
    }

    let drain_cycles_completed = drain_completed.load(Ordering::Relaxed);
    let passed = all_samples.failed == 0
        && all_samples.completed == cfg.concurrency * cfg.iterations_per_worker
        && orphan_sandboxes == 0
        && leaked_host_tokens == 0
        && active_leases_remaining == 0
        && reaped_leases == cfg.ttl_reap_count
        && drain_cycles_completed == cfg.drain_cycles
        && fd_delta <= 16;

    Ok(FleetSoakReport {
        hosts: cfg.hosts,
        concurrency: cfg.concurrency,
        iterations_per_worker: cfg.iterations_per_worker,
        completed_iterations: all_samples.completed,
        failed_iterations: all_samples.failed,
        total_forks,
        total_rollbacks,
        drain_cycles_completed,
        reaped_leases,
        active_leases_remaining,
        orphan_sandboxes,
        leaked_host_tokens,
        fd_before,
        fd_after,
        fd_delta,
        lease_create_ms: LatencyStats::from_samples(all_samples.create_ms)?,
        proxy_run_ms: LatencyStats::from_samples(all_samples.run_ms)?,
        rollback_ms: LatencyStats::from_samples(all_samples.rollback_ms)?,
        lease_release_ms: LatencyStats::from_samples(all_samples.release_ms)?,
        passed,
    })
}

/// Print a human-readable summary of [`FleetSoakReport`] to stdout.
pub(crate) fn print_fleet_soak_report(r: &FleetSoakReport) {
    println!("=== Pumice Multi-Host Fleet Soak Report ===");
    println!("Hosts / Workers : {} / {}", r.hosts, r.concurrency);
    println!(
        "Iterations      : {} ok, {} failed",
        r.completed_iterations, r.failed_iterations
    );
    println!(
        "Forks / Rollback: {} / {}",
        r.total_forks, r.total_rollbacks
    );
    println!(
        "Drain / Reaped  : {} cycles, {} TTL leases reaped",
        r.drain_cycles_completed, r.reaped_leases
    );
    println!(
        "Leaks Check     : orphans={}, leaked_tokens={}, active_leases={}, fd_delta={}",
        r.orphan_sandboxes, r.leaked_host_tokens, r.active_leases_remaining, r.fd_delta
    );
    println!(
        "Latencies (p95) : create={:.2}ms run={:.2}ms rollback={:.2}ms release={:.2}ms",
        r.lease_create_ms.p95, r.proxy_run_ms.p95, r.rollback_ms.p95, r.lease_release_ms.p95
    );
    println!("Passed          : {}", r.passed);
}

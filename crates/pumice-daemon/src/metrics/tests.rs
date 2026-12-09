use super::*;

#[test]
fn metrics_exposition_renders_all_required_families_and_histograms() {
    let metrics = DaemonMetrics::new();
    metrics.set_active_sandboxes(3);
    metrics.record_spare_pool_hit();
    metrics.record_spare_pool_hit();
    metrics.record_spare_pool_miss();
    metrics.record_standby_pool_hit();
    metrics.record_standby_pool_miss();
    metrics.observe_fork_micros(420);
    metrics.observe_fork_duration(Duration::from_millis(12));
    metrics.observe_rollback_micros(250);
    metrics.observe_rollback_duration(Duration::from_secs(12));
    metrics.record_proxy_block();
    metrics.record_proxy_block_reason(ProxyBlockReason::Policy);
    metrics.record_proxy_block_reason(ProxyBlockReason::Ssrf);
    metrics.record_proxy_block_reason(ProxyBlockReason::SecretLeak);
    metrics.add_proxy_scrubs(4);
    metrics.record_disk_lease_acquire();
    metrics.record_disk_lease_acquire();
    metrics.record_disk_lease_release();

    let text = metrics.render_prometheus_sync();

    assert!(text.contains("# TYPE pumice_sandboxes_active gauge"));
    assert!(text.contains("pumice_sandboxes_active 3\n"));
    assert!(text.contains("pumice_spare_pool_hits_total 2\n"));
    assert!(text.contains("pumice_spare_pool_misses_total 1\n"));
    assert!(text.contains("pumice_standby_pool_hits_total 1\n"));
    assert!(text.contains("pumice_standby_pool_misses_total 1\n"));

    assert!(text.contains("# TYPE pumice_fork_duration_seconds histogram"));
    assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"0.0005\"} 1\n"));
    assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"0.025\"} 2\n"));
    assert!(text.contains("pumice_fork_duration_seconds_bucket{le=\"+Inf\"} 2\n"));
    assert!(text.contains("pumice_fork_duration_seconds_count 2\n"));

    assert!(text.contains("# TYPE pumice_rollback_duration_seconds histogram"));
    assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"0.00025\"} 1\n"));
    assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"10\"} 1\n"));
    assert!(text.contains("pumice_rollback_duration_seconds_bucket{le=\"+Inf\"} 2\n"));
    assert!(text.contains("pumice_rollback_duration_seconds_count 2\n"));

    assert!(text.contains("pumice_proxy_blocks_total 4\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"policy\"} 1\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"ssrf\"} 1\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"secret_leak\"} 1\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"other\"} 1\n"));
    assert!(text.contains("pumice_proxy_scrubs_total 4\n"));

    assert!(text.contains("pumice_disk_leases_active 1\n"));
    assert!(text.contains("pumice_disk_leases_acquired_total 2\n"));
    assert!(text.contains("pumice_disk_leases_released_total 1\n"));
}

#[test]
fn disk_lease_release_saturates_at_zero_and_proxy_delta_avoids_double_counting() {
    let metrics = DaemonMetrics::new();
    metrics.record_disk_lease_release();
    let text = metrics.render_prometheus_sync();
    assert!(text.contains("pumice_disk_leases_active 0\n"));
    assert!(text.contains("pumice_disk_leases_released_total 1\n"));

    let s1 = MetricsSnapshot {
        denied_policy: 2,
        denied_ssrf: 1,
        denied_secret_leak: 3,
        responses_scrubbed: 5,
        ..Default::default()
    };
    let s2 = MetricsSnapshot {
        denied_policy: 5,
        denied_ssrf: 1,
        denied_secret_leak: 4,
        responses_scrubbed: 9,
        ..Default::default()
    };
    metrics.observe_proxy_snapshot_delta(&MetricsSnapshot::default(), &s1);
    metrics.observe_proxy_snapshot_delta(&s1, &s2);
    let text = metrics.render_prometheus_sync();
    assert!(text.contains("pumice_proxy_blocks_total 10\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"policy\"} 5\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"ssrf\"} 1\n"));
    assert!(text.contains("pumice_proxy_blocks_by_reason_total{reason=\"secret_leak\"} 4\n"));
    assert!(text.contains("pumice_proxy_scrubs_total 9\n"));
}

#[test]
fn validate_metrics_addr_rejects_non_loopback_and_accepts_loopback() {
    validate_metrics_addr("127.0.0.1:9090".parse().unwrap()).unwrap();
    validate_metrics_addr("[::1]:0".parse().unwrap()).unwrap();
    let err = validate_metrics_addr("0.0.0.0:9090".parse().unwrap()).unwrap_err();
    assert!(err.to_string().contains("loopback-bound"), "{err}");
}

#[test]
fn latency_histogram_snapshot_is_always_monotonic_under_concurrency() {
    const WRITERS: usize = 4;
    const PER_WRITER: usize = 25_000;

    let hist = Arc::new(LatencyHistogram::new(LATENCY_BUCKETS_SECS));
    let done_writers = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let mut writers = Vec::new();
    for t in 0..WRITERS {
        let h = Arc::clone(&hist);
        let done = Arc::clone(&done_writers);
        writers.push(std::thread::spawn(move || {
            for i in 0..PER_WRITER {
                let micros = match (i + t) % 5 {
                    0 => 20,
                    1 => 400,
                    2 => 15_000,
                    3 => 800_000,
                    _ => 15_000_000,
                };
                h.observe_micros(micros);
            }
            done.fetch_add(1, std::sync::atomic::Ordering::Release);
        }));
    }

    while done_writers.load(std::sync::atomic::Ordering::Acquire) < WRITERS {
        let snap = hist.snapshot();
        let mut prev = 0u64;
        for (_, count) in &snap.buckets {
            assert!(
                *count >= prev,
                "non-monotonic histogram bucket: prev={prev} cur={count}"
            );
            prev = *count;
        }
        assert!(
            snap.count >= prev,
            "histogram count {} < last bucket {prev}",
            snap.count
        );
        std::thread::yield_now();
    }

    for w in writers {
        w.join().unwrap();
    }
    let final_snap = hist.snapshot();
    assert_eq!(final_snap.count, (WRITERS * PER_WRITER) as u64);
}

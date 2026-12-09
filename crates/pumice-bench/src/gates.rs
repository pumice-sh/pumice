//! Live KVM benchmark implementations for Gates 1–5.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CommandExitStatus, ForkSandboxRequest, RemoveSandboxRequest, RollbackSandboxRequest,
    RunCommandRequest, run_command_event,
};
use pumice_proto::wire::{FLAG_NONE, Frame, MsgType, Ping, Pong};
use serde::Serialize;
use serde_json::json;
use tokio_stream::StreamExt;
use tonic::transport::Channel;

use crate::connect_uds;

#[derive(Debug, Clone, Copy)]
pub(crate) struct BenchParams {
    pub ping_runs: usize,
    pub exec_runs: usize,
    pub fork_runs: usize,
    pub rollback_runs: usize,
    pub idle_secs: u64,
    pub colocation: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LatencyStats {
    pub count: usize,
    pub min: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl LatencyStats {
    pub(crate) fn from_samples(mut samples: Vec<f64>) -> Result<Self> {
        if samples.is_empty() {
            bail!("cannot compute percentiles on empty sample set");
        }
        samples.sort_by(f64::total_cmp);
        let pct = |p_num: usize| -> f64 {
            let idx = (samples.len().saturating_mul(p_num).div_ceil(100))
                .saturating_sub(1)
                .min(samples.len() - 1);
            samples[idx]
        };
        Ok(Self {
            count: samples.len(),
            min: samples[0],
            p50: pct(50),
            p95: pct(95),
            p99: pct(99),
            max: samples[samples.len() - 1],
        })
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Gate1Result {
    pub ping_rtt_us: LatencyStats,
    pub exec_ms: LatencyStats,
    pub colocation_pinned: bool,
    pub ping_passed: bool,
    pub exec_passed: bool,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Gate2Result {
    pub fork_only_ms: LatencyStats,
    pub fork_to_first_exec_ms: LatencyStats,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct RollbackSetResult {
    pub dirty_mib: usize,
    pub vmm_rollback_us: LatencyStats,
    pub grpc_rollback_us: LatencyStats,
    pub avg_dirty_pages: u64,
    pub invariance_verified: bool,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Gate3Result {
    pub sets: Vec<RollbackSetResult>,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Gate4Result {
    pub vmm_pid: u32,
    pub elapsed_secs: f64,
    pub cpu_percent: f64,
    pub wakeup_ok: bool,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Gate5Result {
    pub sibling_count: usize,
    pub isolation_verified: bool,
    pub mean_rss_kib: f64,
    pub mean_pss_kib: f64,
    pub mean_shared_clean_kib: f64,
    pub mean_private_dirty_kib: f64,
    pub pss_to_rss_ratio: f64,
    pub passed: bool,
}

/// Run a command over UDS gRPC, assert exit code 0, and return decoded UTF-8 stdout.
pub(crate) async fn run_command_ok(
    client: &mut SandboxServiceClient<Channel>,
    sandbox_id: &str,
    argv: Vec<String>,
) -> Result<String> {
    let mut stream = client
        .run_command(RunCommandRequest {
            sandbox_id: sandbox_id.to_string(),
            argv,
            env: HashMap::new(),
            cwd: "/".to_string(),
            timeout_ms: 15_000,
            pty: None,
        })
        .await?
        .into_inner();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit = None;
    while let Some(ev) = stream.next().await {
        let ev = ev?;
        match ev.event {
            Some(run_command_event::Event::Stdout(b)) => stdout.extend_from_slice(&b),
            Some(run_command_event::Event::Stderr(b)) => stderr.extend_from_slice(&b),
            Some(run_command_event::Event::Exit(ex)) => {
                exit = Some(ex);
                break;
            }
            None => {}
        }
    }
    let exit = exit.context("RunCommand stream ended without CommandExit")?;
    if exit.status != CommandExitStatus::Exited as i32 || exit.exit_code != 0 {
        bail!(
            "command failed: status={} exit_code={} err={} stderr={}",
            exit.status,
            exit.exit_code,
            exit.error_message,
            String::from_utf8_lossy(&stderr)
        );
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sync_http_put(api_sock: &Path, path: &str, body: &serde_json::Value) -> Result<()> {
    let payload = serde_json::to_vec(body)?;
    let mut stream = StdUnixStream::connect(api_sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        if resp.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
    }
    let header = String::from_utf8_lossy(&resp);
    let first_line = header.lines().next().unwrap_or("");
    if !first_line.contains(" 204 ") && !first_line.contains(" 200 ") {
        bail!("Firecracker PUT {path} failed: {header}");
    }
    Ok(())
}

/// Match `pumiced`'s production VMM affinity on hybrid x86 CPUs (prefer P-cores >= 95% peak freq
/// when >= 4 exist; no-op on homogeneous hosts or constrained affinity masks).
fn detect_perf_cpu_mask() -> Option<libc::cpu_set_t> {
    // SAFETY: POD zero-init of `libc::cpu_set_t`.
    let mut current: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `current` is a valid, properly sized `libc::cpu_set_t` pointer for pid 0.
    let rc = unsafe {
        libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut current)
    };
    if rc != 0 {
        return None;
    }
    let mut freqs: Vec<(usize, u64)> = Vec::new();
    for cpu in 0..libc::CPU_SETSIZE as usize {
        // SAFETY: `cpu < CPU_SETSIZE`.
        if !unsafe { libc::CPU_ISSET(cpu, &current) } {
            continue;
        }
        let path = format!("/sys/devices/system/cpu/cpu{cpu}/cpufreq/cpuinfo_max_freq");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(khz) = raw.trim().parse::<u64>()
        {
            freqs.push((cpu, khz));
        }
    }
    let max_khz = freqs.iter().map(|&(_, f)| f).max()?;
    let min_khz = freqs.iter().map(|&(_, f)| f).min()?;
    if min_khz * 100 >= max_khz * 95 {
        return None;
    }
    let p_threshold = (max_khz * 95) / 100;
    let fast_cpus: Vec<usize> = freqs
        .iter()
        .filter_map(|&(cpu, f)| (f >= p_threshold).then_some(cpu))
        .collect();
    if fast_cpus.len() < 4 {
        return None;
    }
    // SAFETY: POD zero-init of `libc::cpu_set_t`.
    let mut mask: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for cpu in fast_cpus {
        // SAFETY: `cpu` was collected from `< CPU_SETSIZE` indices above.
        unsafe { libc::CPU_SET(cpu, &mut mask) };
    }
    Some(mask)
}

/// Pick a single CPU from the preferred performance mask (or current affinity mask) for strict
/// vCPU/VMM/client co-location testing.
fn detect_single_colocation_cpu_mask() -> Option<libc::cpu_set_t> {
    let source = detect_perf_cpu_mask().or_else(|| {
        // SAFETY: POD zero-init of `libc::cpu_set_t`.
        let mut current: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `current` is a valid, properly sized `libc::cpu_set_t` pointer for pid 0.
        let rc = unsafe {
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut current)
        };
        (rc == 0).then_some(current)
    })?;

    for cpu in 0..libc::CPU_SETSIZE as usize {
        // SAFETY: `cpu < CPU_SETSIZE`.
        if unsafe { libc::CPU_ISSET(cpu, &source) } {
            // SAFETY: POD zero-init of `libc::cpu_set_t`.
            let mut single: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            // SAFETY: `cpu < CPU_SETSIZE`.
            unsafe { libc::CPU_SET(cpu, &mut single) };
            return Some(single);
        }
    }
    None
}

/// RAII guard that pins the current thread to `target` and restores its previous affinity mask on drop.
struct ThreadAffinityGuard {
    prev: Option<libc::cpu_set_t>,
}

impl ThreadAffinityGuard {
    fn pin_current(target: &libc::cpu_set_t) -> Self {
        // SAFETY: POD zero-init of `libc::cpu_set_t`.
        let mut prev: libc::cpu_set_t = unsafe { std::mem::zeroed() };
        // SAFETY: `prev` is a valid `libc::cpu_set_t` for calling thread (tid 0).
        let got = unsafe {
            libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw mut prev)
        };
        // SAFETY: `target` is a valid `libc::cpu_set_t` for calling thread (tid 0).
        let set =
            unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), target) };
        Self {
            prev: (got == 0 && set == 0).then_some(prev),
        }
    }
}

impl Drop for ThreadAffinityGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.prev {
            // SAFETY: restoring previously retrieved `libc::cpu_set_t` on calling thread.
            let _ = unsafe {
                libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &prev)
            };
        }
    }
}

/// Gate 1:
/// 1a. Direct `VMM <-> pumice-agent` control-plane ping RTT over `ctrl.sock`: p50 < 50 us.
/// 1b. End-to-end minimal `/bin/echo` exec over `pumiced` UDS gRPC: p50 < 2 ms.
pub(crate) async fn run_gate1_control_plane(
    client: &mut SandboxServiceClient<Channel>,
    vmm_bin: &Path,
    checkpoint_id: &str,
    c0_snap: &Path,
    c0_mem: &Path,
    params: &BenchParams,
) -> Result<Gate1Result> {
    let fc_bin = vmm_bin.to_path_buf();
    let snap = c0_snap.to_path_buf();
    let mem = c0_mem.to_path_buf();
    let ping_runs = params.ping_runs;
    let colocation = params.colocation;

    let (ping_samples_us, colocation_pinned) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<f64>, bool)> {
            use std::os::unix::process::CommandExt;
            let dir = tempfile::tempdir()?;
            let api_sock = dir.path().join("api.sock");
            let ctrl_sock = dir.path().join("ctrl.sock");
            let (affinity_mask, pinned) = if colocation {
                match detect_single_colocation_cpu_mask() {
                    Some(mask) => (Some(mask), true),
                    None => (detect_perf_cpu_mask(), false),
                }
            } else {
                (detect_perf_cpu_mask(), false)
            };
            let _thread_pin = if pinned {
                affinity_mask.as_ref().map(ThreadAffinityGuard::pin_current)
            } else {
                None
            };

            let mut cmd = Command::new(&fc_bin);
            cmd.args(["--api-sock", "api.sock"])
                .current_dir(dir.path())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(mask) = affinity_mask {
                // SAFETY: async-signal-safe `sched_setaffinity` between fork and exec.
                unsafe {
                    cmd.pre_exec(move || {
                        let _ = libc::sched_setaffinity(
                            0,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            &mask,
                        );
                        Ok(())
                    });
                }
            }
            let child = cmd
                .spawn()
                .context("failed to spawn pumice-vmm for Gate 1a ping RTT")?;
            let _guard = ChildGuard(child);

            let mut api_ready = false;
            for _ in 0..1000 {
                if api_sock.exists() && StdUnixStream::connect(&api_sock).is_ok() {
                    api_ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            if !api_ready {
                bail!("timed out waiting for pumice-vmm {}", api_sock.display());
            }

            sync_http_put(
                &api_sock,
                "/snapshot/load",
                &json!({
                    "snapshot_path": snap,
                    "mem_backend": {
                        "backend_path": mem,
                        "backend_type": "File",
                    },
                    "track_dirty_pages": true,
                    "resume_vm": true,
                    "clock_realtime": true,
                }),
            )?;

            let ctrl_deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                if let Ok(s) = StdUnixStream::connect(&ctrl_sock) {
                    break s;
                }
                if Instant::now() >= ctrl_deadline {
                    bail!("timed out waiting for ctrl.sock {}", ctrl_sock.display());
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;

            let mut rx_buf = Vec::with_capacity(4096);
            let mut tmp = [0u8; 4096];
            let mut do_ping = |req_id: u64| -> Result<()> {
                let nonce = req_id ^ 0xA5A5_5A5A_0000_0001;
                let frame =
                    Frame::new(MsgType::Ping, FLAG_NONE, 0, req_id, Ping { nonce }.encode())?;
                let encoded = frame.encode()?;
                stream.write_all(&encoded)?;

                loop {
                    if let Some((resp, consumed)) = Frame::decode_stream(&rx_buf)? {
                        rx_buf.drain(..consumed);
                        if resp.header.msg_type == MsgType::Pong && resp.header.req_id == req_id {
                            let pong = Pong::decode(&resp.payload)?;
                            if pong.nonce != nonce {
                                bail!("pong nonce mismatch");
                            }
                            return Ok(());
                        }
                        continue;
                    }
                    let n = stream.read(&mut tmp)?;
                    if n == 0 {
                        bail!("EOF on ctrl.sock during ping RTT test");
                    }
                    rx_buf.extend_from_slice(&tmp[..n]);
                }
            };

            for i in 1..=25u64 {
                do_ping(i)?;
            }

            let mut samples = Vec::with_capacity(ping_runs);
            for i in 0..ping_runs {
                let req_id = 100 + u64::try_from(i).unwrap_or(0);
                let t0 = Instant::now();
                do_ping(req_id)?;
                samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
            }
            Ok((samples, pinned))
        })
        .await??;

    let ping_rtt_us = LatencyStats::from_samples(ping_samples_us)?;

    let forked = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: checkpoint_id.to_string(),
            name: "gate1-exec".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await?
        .into_inner()
        .sandbox
        .context("empty ForkSandboxResponse")?;

    for _ in 0..10 {
        let out = run_command_ok(client, &forked.id, vec!["/bin/echo".into(), "ok".into()]).await?;
        if out.trim() != "ok" {
            bail!("unexpected echo output: {out:?}");
        }
    }

    let mut exec_samples_ms = Vec::with_capacity(params.exec_runs);
    for _ in 0..params.exec_runs {
        let t0 = Instant::now();
        let out = run_command_ok(client, &forked.id, vec!["/bin/echo".into(), "ok".into()]).await?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        if out.trim() != "ok" {
            bail!("unexpected echo output: {out:?}");
        }
        exec_samples_ms.push(elapsed_ms);
    }

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: forked.id,
            force: false,
        })
        .await?;

    let exec_ms = LatencyStats::from_samples(exec_samples_ms)?;
    let ping_passed = ping_rtt_us.p50 < 50.0;
    let exec_passed = exec_ms.p50 < 2.0;

    Ok(Gate1Result {
        ping_rtt_us,
        exec_ms,
        colocation_pinned,
        ping_passed,
        exec_passed,
        passed: ping_passed && exec_passed,
    })
}

/// Gate 2: Warm Base Fork-to-first-exec (`p50 < 5.0 ms`) from pre-warmed `SpareVmmPool` + `C0`.
pub(crate) async fn run_gate2_warm_fork(
    client: &mut SandboxServiceClient<Channel>,
    checkpoint_id: &str,
    params: &BenchParams,
) -> Result<Gate2Result> {
    let mut fork_only = Vec::with_capacity(params.fork_runs);
    let mut fork_to_exec = Vec::with_capacity(params.fork_runs);

    for iter in 0..(params.fork_runs + 2) {
        tokio::time::sleep(Duration::from_millis(80)).await;

        let t0 = Instant::now();
        let resp = client
            .fork_sandbox(ForkSandboxRequest {
                checkpoint_id: checkpoint_id.to_string(),
                name: format!("gate2-fork-{iter}"),
                labels: HashMap::new(),
                prewarm_hot_pages: false,
                network: None,
                workspace: None,
                ..Default::default()
            })
            .await?
            .into_inner();
        let sb = resp.sandbox.context("empty ForkSandboxResponse")?;
        let after_fork = t0.elapsed();

        let out = run_command_ok(client, &sb.id, vec!["/bin/echo".into(), "hi".into()]).await?;
        let total = t0.elapsed();
        if out.trim() != "hi" {
            bail!("unexpected post-fork echo stdout: {out:?}");
        }

        if iter >= 2 {
            fork_only.push(after_fork.as_secs_f64() * 1_000.0);
            fork_to_exec.push(total.as_secs_f64() * 1_000.0);
        }

        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb.id,
                force: false,
            })
            .await?;
    }

    let fork_only_ms = LatencyStats::from_samples(fork_only)?;
    let fork_to_first_exec_ms = LatencyStats::from_samples(fork_to_exec)?;
    let passed = fork_to_first_exec_ms.p50 < 5.0;

    Ok(Gate2Result {
        fork_only_ms,
        fork_to_first_exec_ms,
        passed,
    })
}

/// Gate 3: In-place rollback under default seccomp (`p50 < 1 ms`) across 1, 16, and 40 MiB dirty
/// working sets, asserting filesystem/process/daemon state invariance + immediate re-exec.
pub(crate) async fn run_gate3_rollback(
    client: &mut SandboxServiceClient<Channel>,
    checkpoint_id: &str,
    params: &BenchParams,
) -> Result<Gate3Result> {
    let forked = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: checkpoint_id.to_string(),
            name: "gate3-rollback".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await?
        .into_inner()
        .sandbox
        .context("empty ForkSandboxResponse")?;

    let mut sets = Vec::new();
    for dirty_mib in [1usize, 16, 40] {
        let mut vmm_samples = Vec::with_capacity(params.rollback_runs);
        let mut grpc_samples = Vec::with_capacity(params.rollback_runs);
        let mut pages_sum = 0u64;

        for iter in 0..(params.rollback_runs + 1) {
            let dirty_cmd = format!(
                "dd if=/dev/zero of=/tmp/dirty.bin bs=1M count={dirty_mib} 2>/dev/null && \
                 printf 'mutated\\n' > /workspace/baseline.txt && \
                 (sleep 300 </dev/null >/dev/null 2>&1 & echo $! > /tmp/stray.pid)"
            );
            run_command_ok(
                client,
                &forked.id,
                vec!["/bin/sh".into(), "-c".into(), dirty_cmd],
            )
            .await?;

            let t0 = Instant::now();
            let rb = client
                .rollback_sandbox(RollbackSandboxRequest {
                    sandbox_id: forked.id.clone(),
                })
                .await?
                .into_inner();
            let grpc_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

            let expected_min_pages = u64::try_from(dirty_mib * 200).unwrap_or(1);
            if rb.dirty_pages_discarded < expected_min_pages {
                bail!(
                    "rollback({dirty_mib} MiB) discarded only {} pages (expected >= {expected_min_pages})",
                    rb.dirty_pages_discarded
                );
            }

            let verify_out = run_command_ok(
                client,
                &forked.id,
                vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "test ! -e /tmp/dirty.bin && test ! -e /tmp/stray.pid && \
                     kill -0 $(cat /workspace/daemon.pid) && cat /workspace/baseline.txt"
                        .into(),
                ],
            )
            .await?;
            if verify_out.trim() != "c0-v1" {
                bail!("post-rollback invariance check failed: got {verify_out:?}");
            }

            if iter > 0 {
                vmm_samples.push(rb.rollback_us as f64);
                grpc_samples.push(grpc_us);
                pages_sum = pages_sum.saturating_add(rb.dirty_pages_discarded);
            }
        }

        let vmm_rollback_us = LatencyStats::from_samples(vmm_samples)?;
        let grpc_rollback_us = LatencyStats::from_samples(grpc_samples)?;
        let avg_dirty_pages = pages_sum / u64::try_from(params.rollback_runs).unwrap_or(1);
        let passed = vmm_rollback_us.p50 < 1000.0;

        sets.push(RollbackSetResult {
            dirty_mib,
            vmm_rollback_us,
            grpc_rollback_us,
            avg_dirty_pages,
            invariance_verified: true,
            passed,
        });
    }

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: forked.id,
            force: false,
        })
        .await?;

    let passed = sets.iter().all(|s| s.passed);
    Ok(Gate3Result { sets, passed })
}

// Prefers nanosecond-exact `/proc/<pid>/task/*/schedstat` (field 1 = `sum_exec_runtime` ns) to
// avoid 10 ms jiffy quantization cliffs over 5s windows, falling back to `/proc/<pid>/stat`.
fn read_proc_cpu_secs(pid: u32) -> Result<f64> {
    let task_dir = format!("/proc/{pid}/task");
    if let Ok(entries) = std::fs::read_dir(&task_dir) {
        let mut total_ns: u64 = 0;
        let mut read_any = false;
        for entry in entries.flatten() {
            let sched_path = entry.path().join("schedstat");
            if let Ok(raw) = std::fs::read_to_string(&sched_path)
                && let Some(first) = raw.split_whitespace().next()
                && let Ok(ns) = first.parse::<u64>()
            {
                total_ns = total_ns.saturating_add(ns);
                read_any = true;
            }
        }
        if read_any {
            return Ok(total_ns as f64 / 1_000_000_000.0);
        }
    }

    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .with_context(|| format!("failed reading /proc/{pid}/stat"))?;
    let rparen = raw
        .rfind(')')
        .context("malformed /proc/<pid>/stat (missing ')')")?;
    let fields: Vec<&str> = raw[rparen + 2..].split_whitespace().collect();
    // After `comm`, index 0 is field 3 (`state`), so utime (14) = idx 11, stime (15) = idx 12.
    let utime: u64 = fields
        .get(11)
        .context("missing utime in /proc/<pid>/stat")?
        .parse()?;
    let stime: u64 = fields
        .get(12)
        .context("missing stime in /proc/<pid>/stat")?
        .parse()?;
    // SAFETY: standard POSIX sysconf query for clock ticks per second.
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let clk_tck = if clk_tck > 0 { clk_tck as f64 } else { 100.0 };
    Ok(utime.saturating_add(stime) as f64 / clk_tck)
}

/// Gate 4: Idle host CPU per `READY` sandbox `< 0.1%` of 1 vCPU over `>= 5s` after spin settles.
pub(crate) async fn run_gate4_idle_cpu(
    client: &mut SandboxServiceClient<Channel>,
    checkpoint_id: &str,
    params: &BenchParams,
) -> Result<Gate4Result> {
    let sb = client
        .fork_sandbox(ForkSandboxRequest {
            checkpoint_id: checkpoint_id.to_string(),
            name: "gate4-idle".into(),
            labels: HashMap::new(),
            prewarm_hot_pages: false,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await?
        .into_inner()
        .sandbox
        .context("empty ForkSandboxResponse")?;

    let _ = run_command_ok(client, &sb.id, vec!["/bin/echo".into(), "warm".into()]).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let cpu_before = read_proc_cpu_secs(sb.vmm_pid)?;
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(params.idle_secs)).await;
    let elapsed_secs = t0.elapsed().as_secs_f64();
    let cpu_after = read_proc_cpu_secs(sb.vmm_pid)?;

    let cpu_secs = (cpu_after - cpu_before).max(0.0);
    let cpu_percent = (cpu_secs / elapsed_secs) * 100.0;

    let wake_out = run_command_ok(client, &sb.id, vec!["/bin/echo".into(), "awake".into()]).await?;
    let wakeup_ok = wake_out.trim() == "awake";

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: sb.id,
            force: false,
        })
        .await?;

    let passed = cpu_percent < 0.1 && wakeup_ok;
    Ok(Gate4Result {
        vmm_pid: sb.vmm_pid,
        elapsed_secs,
        cpu_percent,
        wakeup_ok,
        passed,
    })
}

#[derive(Debug, Default)]
pub(crate) struct SmapsRollup {
    pub rss_kib: u64,
    pub pss_kib: u64,
    pub shared_clean_kib: u64,
    pub private_dirty_kib: u64,
}

pub(crate) fn read_smaps_rollup(pid: u32) -> Result<SmapsRollup> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
        .with_context(|| format!("failed reading /proc/{pid}/smaps_rollup"))?;
    let mut out = SmapsRollup::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let val: u64 = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        match key {
            "Rss:" => out.rss_kib = val,
            "Pss:" => out.pss_kib = val,
            "Shared_Clean:" => out.shared_clean_kib = val,
            "Private_Dirty:" => out.private_dirty_kib = val,
            _ => {}
        }
    }
    Ok(out)
}

/// Gate 5: 16 concurrent sibling sandboxes forked from `C0`, parallel independent writes/commands,
/// strict cross-sandbox isolation, and `/proc/<pid>/smaps_rollup` RAM sharing (`PSS << RSS`).
pub(crate) async fn run_gate5_concurrent_siblings(
    sock_path: &Path,
    checkpoint_id: &str,
) -> Result<Gate5Result> {
    const N: usize = 16;

    let mut fork_set = tokio::task::JoinSet::new();
    for idx in 0..N {
        let sock = sock_path.to_path_buf();
        let cp_id = checkpoint_id.to_string();
        fork_set.spawn(async move {
            let mut c = connect_uds(&sock).await?;
            let sb = c
                .fork_sandbox(ForkSandboxRequest {
                    checkpoint_id: cp_id,
                    name: format!("gate5-sib-{idx}"),
                    labels: HashMap::new(),
                    prewarm_hot_pages: false,
                    network: None,
                    workspace: None,
                    ..Default::default()
                })
                .await?
                .into_inner()
                .sandbox
                .context("empty ForkSandboxResponse")?;
            Ok::<(usize, String, u32), anyhow::Error>((idx, sb.id, sb.vmm_pid))
        });
    }

    let mut siblings = Vec::with_capacity(N);
    while let Some(res) = fork_set.join_next().await {
        siblings.push(res??);
    }
    siblings.sort_by_key(|(idx, _, _)| *idx);

    let mut write_set = tokio::task::JoinSet::new();
    for &(idx, ref sb_id, _) in &siblings {
        let sock = sock_path.to_path_buf();
        let id = sb_id.clone();
        write_set.spawn(async move {
            let mut c = connect_uds(&sock).await?;
            let cmd = format!(
                "printf 'sibling-{idx}\\n' > /tmp/sibling-{idx}.txt && \
                 cat /workspace/baseline.txt >/dev/null && \
                 cat /tmp/sibling-{idx}.txt"
            );
            let out = run_command_ok(&mut c, &id, vec!["/bin/sh".into(), "-c".into(), cmd]).await?;
            if out.trim() != format!("sibling-{idx}") {
                bail!("sibling {idx} write mismatch: {out:?}");
            }
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = write_set.join_next().await {
        res??;
    }

    let mut verify_set = tokio::task::JoinSet::new();
    for &(idx, ref sb_id, _) in &siblings {
        let sock = sock_path.to_path_buf();
        let id = sb_id.clone();
        verify_set.spawn(async move {
            let mut c = connect_uds(&sock).await?;
            let out = run_command_ok(
                &mut c,
                &id,
                vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "ls -1 /tmp/sibling-*.txt".into(),
                ],
            )
            .await?;
            let files: Vec<&str> = out
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            let expected = format!("/tmp/sibling-{idx}.txt");
            if files != vec![expected.as_str()] {
                bail!("sibling {idx} isolation violation: saw {files:?}");
            }
            Ok::<(), anyhow::Error>(())
        });
    }
    while let Some(res) = verify_set.join_next().await {
        res??;
    }

    let mut rss_sum = 0.0f64;
    let mut pss_sum = 0.0f64;
    let mut shared_sum = 0.0f64;
    let mut private_dirty_sum = 0.0f64;
    for &(_, _, pid) in &siblings {
        let m = read_smaps_rollup(pid)?;
        rss_sum += m.rss_kib as f64;
        pss_sum += m.pss_kib as f64;
        shared_sum += m.shared_clean_kib as f64;
        private_dirty_sum += m.private_dirty_kib as f64;
    }
    let count_f = siblings.len() as f64;
    let mean_rss_kib = rss_sum / count_f;
    let mean_pss_kib = pss_sum / count_f;
    let mean_shared_clean_kib = shared_sum / count_f;
    let mean_private_dirty_kib = private_dirty_sum / count_f;
    let pss_to_rss_ratio = if mean_rss_kib > 0.0 {
        mean_pss_kib / mean_rss_kib
    } else {
        1.0
    };

    let mut rm_client = connect_uds(sock_path).await?;
    for (_, sb_id, _) in siblings {
        rm_client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb_id,
                force: false,
            })
            .await?;
    }

    let passed = pss_to_rss_ratio < 0.5 && mean_shared_clean_kib > 0.0;
    Ok(Gate5Result {
        sibling_count: N,
        isolation_verified: true,
        mean_rss_kib,
        mean_pss_kib,
        mean_shared_clean_kib,
        mean_private_dirty_kib,
        pss_to_rss_ratio,
        passed,
    })
}

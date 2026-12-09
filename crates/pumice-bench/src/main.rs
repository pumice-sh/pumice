//! Reproducible live KVM acceptance & 6-gate benchmark suite for Pumice MVP 1.
//!
//! Runs against the real musl release `pumice-vmm` (default production seccomp),
//! `pumiced`, `pumice` (`pumice mcp`), and verified offline base assets on `/dev/kvm`.

mod assets;
mod fleet_soak;
mod gates;
mod mcp_dogfood;
mod soak;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use hyper_util::rt::TokioIo;
use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
use pumice_proto::v1::{
    CreateCheckpointRequest, CreateSandboxRequest, GetCapabilitiesRequest, RemoveCheckpointRequest,
    RemoveSandboxRequest, SandboxState,
};
use serde::Serialize;
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use crate::assets::{
    HostEnv, ResolvedAssets, RootfsFs, RootfsFsArg, SingleRootfsSelection, collect_host_env,
    is_host_contended, prepare_assets_view, read_host_loadavg, validate_assets_selection,
};
use crate::fleet_soak::{FleetSoakConfig, print_fleet_soak_report, run_fleet_soak};
use crate::gates::{
    BenchParams, Gate1Result, Gate2Result, Gate3Result, Gate4Result, Gate5Result, run_command_ok,
    run_gate1_control_plane, run_gate2_warm_fork, run_gate3_rollback, run_gate4_idle_cpu,
    run_gate5_concurrent_siblings,
};
use crate::mcp_dogfood::{Gate6Result, run_gate6_mcp_dogfood};
use crate::soak::{
    SoakConfig, SoakReport, find_zombie_descendants, print_soak_report, run_soak_suite,
};

#[derive(Debug, Parser)]
#[command(
    name = "pumice-bench",
    about = "Pumice MVP 1 live KVM 6-gate benchmark & acceptance suite"
)]
struct Args {
    /// Path to musl release `pumice-vmm` binary (must use default seccomp; required unless
    /// `--fleet-soak` is enabled).
    #[arg(long, env = "PUMICE_VMM_BIN")]
    vmm_bin: Option<PathBuf>,

    /// Path to release `pumiced` daemon binary (required unless `--fleet-soak` is enabled).
    #[arg(long, env = "PUMICE_DAEMON_BIN")]
    pumiced_bin: Option<PathBuf>,

    /// Path to release `pumice` CLI binary (required for 6-gate mode; optional in `--soak` mode).
    #[arg(long, env = "PUMICE_CLI_BIN")]
    pumice_bin: Option<PathBuf>,

    /// Directory containing verified offline assets (`vmlinux`, `rootfs.ext4`/`rootfs.erofs`,
    /// `manifest.json`).
    #[arg(long, env = "PUMICE_ASSETS_DIR", default_value_os_t = default_assets_dir())]
    assets_dir: PathBuf,

    /// Rootfs filesystem to benchmark (`auto`, `ext4`, `erofs`, or `both` for side-by-side
    /// comparison).
    #[arg(long, value_enum, default_value_t = RootfsFsArg::Auto, env = "PUMICE_BENCH_ROOTFS_FS")]
    rootfs_fs: RootfsFsArg,

    /// Optional explicit 2 MiB-aligned rootfs image path override (incompatible with `--rootfs-fs
    /// both`).
    #[arg(long, env = "PUMICE_BENCH_ROOTFS_PATH")]
    rootfs_path: Option<PathBuf>,

    /// Emit full structured JSON report to stdout.
    #[arg(long)]
    json: bool,

    /// Optional file path to write the structured JSON report (works alongside stdout tables).
    #[arg(long)]
    json_out: Option<PathBuf>,

    /// Pin Gate 1a Firecracker and ping thread to the same single CPU to verify co-location
    /// behavior without dual-spin stalls.
    #[arg(long, env = "PUMICE_BENCH_COLOCATION")]
    colocation: bool,

    /// Number of measured control-plane ping RTT iterations (Gate 1a).
    #[arg(long, default_value_t = 200)]
    ping_runs: usize,

    /// Number of measured minimal `/bin/echo` exec iterations over UDS gRPC (Gate 1b).
    #[arg(long, default_value_t = 100)]
    exec_runs: usize,

    /// Number of measured warm fork-to-first-exec iterations (Gate 2).
    #[arg(long, default_value_t = 15)]
    fork_runs: usize,

    /// Number of measured rollback iterations per dirty working set size (Gate 3).
    #[arg(long, default_value_t = 15)]
    rollback_runs: usize,

    /// Idle measurement duration in seconds (Gate 4, must be >= 5).
    #[arg(long, default_value_t = 5)]
    idle_secs: u64,

    /// Run concurrent soak/stress mode (`fork -> exec -> rollback -> PTY attach/detach ->
    /// workspace sync -> destroy`) instead of the 6-gate acceptance suite.
    #[arg(long, env = "PUMICE_BENCH_SOAK")]
    soak: bool,

    /// Number of concurrent worker loops in `--soak` mode.
    #[arg(long, default_value_t = 4, env = "PUMICE_BENCH_SOAK_CONCURRENCY")]
    soak_concurrency: usize,

    /// Soak duration in seconds (defaults to 30s if `--soak-iterations` is not set).
    #[arg(long, env = "PUMICE_BENCH_SOAK_DURATION_SECS")]
    soak_duration_secs: Option<u64>,

    /// Maximum iterations per worker in `--soak` mode.
    #[arg(long, env = "PUMICE_BENCH_SOAK_ITERATIONS")]
    soak_iterations: Option<usize>,

    /// Optional maximum allowed RSS drift (KiB) between post-warmup baseline and post-soak.
    #[arg(long, env = "PUMICE_BENCH_SOAK_MAX_RSS_DRIFT_KIB")]
    soak_max_rss_drift_kib: Option<i64>,

    /// Optional maximum allowed PSS drift (KiB) between post-warmup baseline and post-soak.
    #[arg(long, env = "PUMICE_BENCH_SOAK_MAX_PSS_DRIFT_KIB")]
    soak_max_pss_drift_kib: Option<i64>,

    /// Run multi-host `pumice-hub` fleet soak validation instead of local KVM acceptance.
    #[arg(long, env = "PUMICE_BENCH_FLEET_SOAK")]
    fleet_soak: bool,

    /// Number of simulated `pumiced` hosts enrolled in `--fleet-soak` mode.
    #[arg(long, default_value_t = 3, env = "PUMICE_BENCH_FLEET_SOAK_HOSTS")]
    fleet_soak_hosts: usize,

    /// Concurrent worker loops in `--fleet-soak` mode.
    #[arg(long, default_value_t = 8, env = "PUMICE_BENCH_FLEET_SOAK_CONCURRENCY")]
    fleet_soak_concurrency: usize,

    /// Lease -> run -> rollback -> release iterations per worker in `--fleet-soak` mode.
    #[arg(long, default_value_t = 24, env = "PUMICE_BENCH_FLEET_SOAK_ITERATIONS")]
    fleet_soak_iterations: usize,

    /// Deliberately unreleased short-TTL leases tested via reaper in `--fleet-soak` mode.
    #[arg(long, default_value_t = 4, env = "PUMICE_BENCH_FLEET_SOAK_TTL_REAP")]
    fleet_soak_ttl_reap_count: usize,

    /// Host drain/undrain cycles run concurrently during `--fleet-soak`.
    #[arg(
        long,
        default_value_t = 2,
        env = "PUMICE_BENCH_FLEET_SOAK_DRAIN_CYCLES"
    )]
    fleet_soak_drain_cycles: usize,
}

#[derive(Debug, Serialize)]
struct SuiteReport {
    vmm_bin: String,
    pumiced_bin: String,
    pumice_bin: String,
    assets_dir: String,
    rootfs_fs: String,
    rootfs_path: String,
    rootfs_size_bytes: u64,
    guest_rootfs_verified: String,
    host_env: HostEnv,
    host_loadavg_start: String,
    host_loadavg_end: String,
    host_contended: bool,
    gate1: Gate1Result,
    gate2: Gate2Result,
    gate3: Gate3Result,
    gate4: Gate4Result,
    gate5: Gate5Result,
    gate6: Gate6Result,
    all_passed: bool,
}

#[derive(Debug, Serialize)]
struct ComparisonReport {
    ext4: SuiteReport,
    erofs: SuiteReport,
    all_passed: bool,
}

#[derive(Debug, Serialize)]
struct SoakComparisonReport {
    ext4: SoakReport,
    erofs: SoakReport,
    passed: bool,
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn spawn(
        pumiced_bin: &Path,
        vmm_bin: &Path,
        assets_dir: &Path,
        sock_path: &Path,
        state_dir: &Path,
        log_path: &Path,
        spare_pool_size: usize,
    ) -> Result<Self> {
        let log_file = std::fs::File::create(log_path)
            .with_context(|| format!("failed to create daemon log {}", log_path.display()))?;
        let log_err = log_file.try_clone()?;
        let pool_str = spare_pool_size.to_string();

        let child = std::process::Command::new(pumiced_bin)
            .args([
                "--socket",
                sock_path.to_str().context("non-UTF8 socket path")?,
                "--state-dir",
                state_dir.to_str().context("non-UTF8 state dir")?,
                "--assets-dir",
                assets_dir.to_str().context("non-UTF8 assets dir")?,
                "--vmm-bin",
                vmm_bin.to_str().context("non-UTF8 vmm path")?,
                "--spare-pool-size",
                &pool_str,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .with_context(|| format!("failed to spawn {}", pumiced_bin.display()))?;
        Ok(Self { child })
    }

    fn shutdown(mut self) {
        let pid = self.child.id();
        if let Ok(raw_pid) = i32::try_from(pid)
            && raw_pid > 0
        {
            // SAFETY: `raw_pid` is the exact PID of our direct child process.
            let _ = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub(crate) async fn connect_uds(sock: &Path) -> Result<SandboxServiceClient<Channel>> {
    let sock = sock.to_path_buf();
    let channel = Endpoint::try_from("http://[::]:50051")
        .context("invalid tonic UDS placeholder URI")?
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = sock.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .context("failed to connect to pumiced UDS")?;
    Ok(SandboxServiceClient::new(channel))
}

async fn wait_for_daemon(sock: &Path, timeout: Duration) -> Result<SandboxServiceClient<Channel>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(mut client) = connect_uds(sock).await
            && client
                .get_capabilities(GetCapabilitiesRequest {})
                .await
                .is_ok()
        {
            return Ok(client);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for pumiced at {}", sock.display());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn write_json_report<T: Serialize>(path: &Path, report: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating parent dir {}", parent.display()))?;
    }
    let rendered = serde_json::to_vec_pretty(report)?;
    std::fs::write(path, rendered)
        .with_context(|| format!("failed writing JSON report to {}", path.display()))
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("pumice-bench error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn default_assets_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("pumice/assets/default");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".local/share/pumice/assets/default");
    }
    PathBuf::from(".local/share/pumice/assets/default")
}

fn canonicalize_required_path(label: &str, opt: Option<&Path>) -> Result<PathBuf> {
    let path = opt.with_context(|| format!("--{label} is required in local KVM mode"))?;
    if !path.exists() {
        bail!("{label} does not exist: {}", path.display());
    }
    std::fs::canonicalize(path)
        .with_context(|| format!("failed to canonicalize {label} {}", path.display()))
}

async fn run() -> Result<bool> {
    let mut args = Args::parse();
    if args.fleet_soak {
        let report = run_fleet_soak(FleetSoakConfig {
            hosts: args.fleet_soak_hosts,
            concurrency: args.fleet_soak_concurrency,
            iterations_per_worker: args.fleet_soak_iterations,
            ttl_reap_count: args.fleet_soak_ttl_reap_count,
            drain_cycles: args.fleet_soak_drain_cycles,
        })
        .await?;
        if let Some(json_out) = &args.json_out {
            write_json_report(json_out, &report)?;
        }
        if args.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_fleet_soak_report(&report);
        }
        return Ok(report.passed);
    }

    let vmm_bin = canonicalize_required_path("vmm-bin", args.vmm_bin.as_deref())?;
    let pumiced_bin = canonicalize_required_path("pumiced-bin", args.pumiced_bin.as_deref())?;
    if !args.assets_dir.exists() {
        bail!("assets-dir does not exist: {}", args.assets_dir.display());
    }
    args.assets_dir = std::fs::canonicalize(&args.assets_dir).with_context(|| {
        format!(
            "failed to canonicalize assets-dir {}",
            args.assets_dir.display()
        )
    })?;

    if let Some(pumice_bin) = &mut args.pumice_bin {
        if !pumice_bin.exists() {
            bail!("pumice-bin does not exist: {}", pumice_bin.display());
        }
        *pumice_bin = std::fs::canonicalize(&*pumice_bin).with_context(|| {
            format!("failed to canonicalize pumice-bin {}", pumice_bin.display())
        })?;
    } else if !args.soak {
        bail!("--pumice-bin (or PUMICE_CLI_BIN) is required in 6-gate mode");
    }

    if args.rootfs_fs == RootfsFsArg::Both && args.rootfs_path.is_some() {
        bail!("--rootfs-path cannot be combined with --rootfs-fs both");
    }
    if let Some(rootfs_path) = &mut args.rootfs_path {
        if !rootfs_path.exists() {
            bail!("rootfs-path does not exist: {}", rootfs_path.display());
        }
        *rootfs_path = std::fs::canonicalize(&*rootfs_path).with_context(|| {
            format!(
                "failed to canonicalize rootfs-path {}",
                rootfs_path.display()
            )
        })?;
    }

    if args.soak {
        let soak_cfg = build_soak_config(&args)?;
        return run_soak_mode(&args, &vmm_bin, &pumiced_bin, soak_cfg).await;
    }

    match args.rootfs_fs {
        RootfsFsArg::Both => {
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Ext4),
                None,
            )
            .context("ext4 asset pre-validation failed")?;
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Erofs),
                None,
            )
            .context("erofs asset pre-validation failed")?;

            let ext4 = run_single_fs(
                &args,
                &vmm_bin,
                &pumiced_bin,
                SingleRootfsSelection::Specific(RootfsFs::Ext4),
            )
            .await
            .context("ext4 benchmark run failed")?;
            let erofs = run_single_fs(
                &args,
                &vmm_bin,
                &pumiced_bin,
                SingleRootfsSelection::Specific(RootfsFs::Erofs),
            )
            .await
            .context("erofs benchmark run failed")?;
            let all_passed = ext4.all_passed && erofs.all_passed;
            let cmp = ComparisonReport {
                ext4,
                erofs,
                all_passed,
            };
            if let Some(json_out) = &args.json_out {
                write_json_report(json_out, &cmp)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&cmp)?);
            } else {
                print_summary_table(&cmp.ext4);
                print_summary_table(&cmp.erofs);
                print_comparison_table(&cmp);
            }
            Ok(cmp.all_passed)
        }
        other => {
            let selection = match other {
                RootfsFsArg::Auto => SingleRootfsSelection::Auto,
                RootfsFsArg::Ext4 => SingleRootfsSelection::Specific(RootfsFs::Ext4),
                RootfsFsArg::Erofs => SingleRootfsSelection::Specific(RootfsFs::Erofs),
                RootfsFsArg::Both => unreachable!("handled above"),
            };
            let report = run_single_fs(&args, &vmm_bin, &pumiced_bin, selection).await?;
            if let Some(json_out) = &args.json_out {
                write_json_report(json_out, &report)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_summary_table(&report);
            }
            Ok(report.all_passed)
        }
    }
}

fn build_soak_config(args: &Args) -> Result<SoakConfig> {
    if args.soak_concurrency == 0 {
        bail!("--soak-concurrency must be >= 1");
    }
    if args.soak_iterations == Some(0) {
        bail!("--soak-iterations must be >= 1");
    }
    if args.soak_duration_secs == Some(0) {
        bail!("--soak-duration-secs must be >= 1");
    }
    let duration = match (args.soak_duration_secs, args.soak_iterations) {
        (Some(secs), _) => Some(Duration::from_secs(secs)),
        (None, None) => Some(Duration::from_secs(30)),
        (None, Some(_)) => None,
    };
    Ok(SoakConfig {
        concurrency: args.soak_concurrency,
        duration,
        iterations_per_worker: args.soak_iterations,
        max_rss_drift_kib: args.soak_max_rss_drift_kib,
        max_pss_drift_kib: args.soak_max_pss_drift_kib,
    })
}

async fn run_soak_mode(
    args: &Args,
    vmm_bin: &Path,
    pumiced_bin: &Path,
    soak_cfg: SoakConfig,
) -> Result<bool> {
    match args.rootfs_fs {
        RootfsFsArg::Both => {
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Ext4),
                None,
            )
            .context("ext4 asset pre-validation failed")?;
            validate_assets_selection(
                &args.assets_dir,
                SingleRootfsSelection::Specific(RootfsFs::Erofs),
                None,
            )
            .context("erofs asset pre-validation failed")?;

            let ext4 = run_soak_single_fs(
                args,
                vmm_bin,
                pumiced_bin,
                SingleRootfsSelection::Specific(RootfsFs::Ext4),
                soak_cfg,
            )
            .await
            .context("ext4 soak run failed")?;
            let erofs = run_soak_single_fs(
                args,
                vmm_bin,
                pumiced_bin,
                SingleRootfsSelection::Specific(RootfsFs::Erofs),
                soak_cfg,
            )
            .await
            .context("erofs soak run failed")?;
            let passed = ext4.passed && erofs.passed;
            let cmp = SoakComparisonReport {
                ext4,
                erofs,
                passed,
            };
            if let Some(json_out) = &args.json_out {
                write_json_report(json_out, &cmp)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&cmp)?);
            } else {
                print_soak_report(&cmp.ext4);
                print_soak_report(&cmp.erofs);
            }
            Ok(cmp.passed)
        }
        other => {
            let selection = match other {
                RootfsFsArg::Auto => SingleRootfsSelection::Auto,
                RootfsFsArg::Ext4 => SingleRootfsSelection::Specific(RootfsFs::Ext4),
                RootfsFsArg::Erofs => SingleRootfsSelection::Specific(RootfsFs::Erofs),
                RootfsFsArg::Both => unreachable!("handled above"),
            };
            let report =
                run_soak_single_fs(args, vmm_bin, pumiced_bin, selection, soak_cfg).await?;
            if let Some(json_out) = &args.json_out {
                write_json_report(json_out, &report)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_soak_report(&report);
            }
            Ok(report.passed)
        }
    }
}

async fn run_soak_single_fs(
    args: &Args,
    vmm_bin: &Path,
    pumiced_bin: &Path,
    selection: SingleRootfsSelection,
    soak_cfg: SoakConfig,
) -> Result<SoakReport> {
    let tmp = tempfile::tempdir().context("failed to create soak bench tempdir")?;
    let view_dir = tmp.path().join("assets-view");
    let resolved = prepare_assets_view(
        &args.assets_dir,
        selection,
        args.rootfs_path.as_deref(),
        &view_dir,
    )?;

    let sock_path = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let log_path = tmp.path().join("pumiced.log");
    std::fs::create_dir_all(sock_path.parent().context("sock parent")?)?;

    let spare_pool_size = soak_cfg.concurrency.clamp(4, 16);
    let daemon = DaemonGuard::spawn(
        pumiced_bin,
        vmm_bin,
        &resolved.daemon_assets_dir,
        &sock_path,
        &state_dir,
        &log_path,
        spare_pool_size,
    )?;
    let pumiced_pid = daemon.pid();

    let soak_res = async {
        let host_loadavg_start = read_host_loadavg();
        let mut client = wait_for_daemon(&sock_path, Duration::from_secs(10)).await?;
        let caps = client
            .get_capabilities(GetCapabilitiesRequest {})
            .await?
            .into_inner();
        if !caps.kvm_available || !caps.assets_ready {
            bail!(
                "host prerequisites not met: kvm_available={} assets_ready={} caps={caps:?}",
                caps.kvm_available,
                caps.assets_ready
            );
        }

        let (c0_id, guest_rootfs_verified) =
            prepare_c0_baseline(&mut client, resolved.rootfs_fs).await?;
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(client);

        run_soak_suite(
            vmm_bin,
            pumiced_bin,
            &args.assets_dir,
            &resolved,
            guest_rootfs_verified,
            host_loadavg_start,
            &sock_path,
            tmp.path(),
            pumiced_pid,
            &c0_id,
            soak_cfg,
        )
        .await
    }
    .await;

    daemon.shutdown();
    let bench_zombies = find_zombie_descendants(&[std::process::id()]).unwrap_or_default();
    if !bench_zombies.is_empty() {
        bail!("leftover zombie child processes after daemon shutdown: {bench_zombies:?}");
    }

    match soak_res {
        Ok(report) => Ok(report),
        Err(err) => {
            dump_daemon_log_tail(&log_path, resolved.rootfs_fs);
            Err(err)
        }
    }
}

fn dump_daemon_log_tail(log_path: &Path, rootfs_fs: RootfsFs) {
    if let Ok(log) = std::fs::read_to_string(log_path)
        && !log.trim().is_empty()
    {
        let tail: Vec<&str> = log.lines().rev().take(40).collect();
        eprintln!("=== pumiced.log tail ({rootfs_fs}) ===");
        for line in tail.into_iter().rev() {
            eprintln!("{line}");
        }
    }
}

async fn run_single_fs(
    args: &Args,
    vmm_bin: &Path,
    pumiced_bin: &Path,
    selection: SingleRootfsSelection,
) -> Result<SuiteReport> {
    let tmp = tempfile::tempdir().context("failed to create bench tempdir")?;
    let view_dir = tmp.path().join("assets-view");
    let resolved = prepare_assets_view(
        &args.assets_dir,
        selection,
        args.rootfs_path.as_deref(),
        &view_dir,
    )?;

    let sock_path = tmp.path().join("run").join("pumiced.sock");
    let state_dir = tmp.path().join("state");
    let log_path = tmp.path().join("pumiced.log");
    std::fs::create_dir_all(sock_path.parent().context("sock parent")?)?;

    let daemon = DaemonGuard::spawn(
        pumiced_bin,
        vmm_bin,
        &resolved.daemon_assets_dir,
        &sock_path,
        &state_dir,
        &log_path,
        4,
    )?;

    let suite_res = run_suite(
        args,
        vmm_bin,
        pumiced_bin,
        &resolved,
        &sock_path,
        &state_dir,
        tmp.path(),
    )
    .await;
    daemon.shutdown();

    match suite_res {
        Ok(report) => Ok(report),
        Err(err) => {
            dump_daemon_log_tail(&log_path, resolved.rootfs_fs);
            Err(err)
        }
    }
}

async fn prepare_c0_baseline(
    client: &mut SandboxServiceClient<Channel>,
    expected_fs: RootfsFs,
) -> Result<(String, String)> {
    let created = client
        .create_sandbox(CreateSandboxRequest {
            name: "bench-base".into(),
            vcpu_count: 1,
            mem_size_mib: 256,
            env: HashMap::new(),
            labels: HashMap::from([("pumice.cold".into(), "true".into())]),
            assets_dir: String::new(),
            boot_timeout_ms: 15_000,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await?
        .into_inner();
    let base_sb = created.sandbox.context("empty CreateSandboxResponse")?;
    if base_sb.state != SandboxState::Ready as i32 {
        bail!("base sandbox did not reach READY");
    }

    let guest_rootfs_verified = run_command_ok(
        client,
        &base_sb.id,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "if [ -d /sys/fs/erofs/pmem0 ]; then printf 'erofs'; elif [ -d /sys/fs/ext4/pmem0 ]; \
             then printf 'ext4'; else found=''; for fs in erofs ext4; do for d in \
             /sys/fs/\"$fs\"/pmem*; do [ -d \"$d\" ] && found=\"$fs\" && break 2; done; done; if \
             [ -n \"$found\" ]; then printf '%s' \"$found\"; else dmesg 2>/dev/null | sed -n \
             's/.*Mounted root (\\([a-z0-9]*\\) filesystem).*/\\1/p' | head -n 1; fi; fi"
                .into(),
        ],
    )
    .await?
    .trim()
    .to_owned();
    if guest_rootfs_verified != expected_fs.as_str() {
        bail!(
            "guest rootfs mismatch: expected '{}' but live guest reported {:?}",
            expected_fs,
            guest_rootfs_verified
        );
    }

    let setup_out = run_command_ok(
        client,
        &base_sb.id,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p /workspace && printf 'c0-v1\\n' > /workspace/baseline.txt && (sleep 3600 \
             </dev/null >/dev/null 2>&1 & echo $! > /workspace/daemon.pid) && kill -0 $(cat \
             /workspace/daemon.pid) && /bin/echo warm >/dev/null && cat /workspace/baseline.txt"
                .into(),
        ],
    )
    .await?;
    if !setup_out.contains("c0-v1") {
        bail!("unexpected C0 setup stdout: {setup_out:?}");
    }

    let c0 = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: base_sb.id.clone(),
            name: "bench-c0".into(),
            labels: HashMap::new(),
        })
        .await?
        .into_inner()
        .checkpoint
        .context("empty CreateCheckpointResponse")?;

    client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id: base_sb.id.clone(),
            force: false,
        })
        .await?;

    Ok((c0.id, guest_rootfs_verified))
}

async fn run_suite(
    args: &Args,
    vmm_bin: &Path,
    pumiced_bin: &Path,
    resolved: &ResolvedAssets,
    sock_path: &Path,
    state_dir: &Path,
    work_root: &Path,
) -> Result<SuiteReport> {
    let pumice_bin = args
        .pumice_bin
        .as_deref()
        .context("--pumice-bin is required in 6-gate mode")?;
    let host_loadavg_start = read_host_loadavg();
    let mut client = wait_for_daemon(sock_path, Duration::from_secs(10)).await?;
    let caps = client
        .get_capabilities(GetCapabilitiesRequest {})
        .await?
        .into_inner();
    if !caps.kvm_available || !caps.assets_ready {
        bail!(
            "host prerequisites not met: kvm_available={} assets_ready={} caps={caps:?}",
            caps.kvm_available,
            caps.assets_ready
        );
    }

    let (c0_id, guest_rootfs_verified) =
        prepare_c0_baseline(&mut client, resolved.rootfs_fs).await?;

    let c0_dir = state_dir.join("checkpoints").join(&c0_id);
    let c0_snap = c0_dir.join("state.snap");
    let c0_mem = c0_dir.join("mem.bin");

    let params = BenchParams {
        ping_runs: args.ping_runs,
        exec_runs: args.exec_runs,
        fork_runs: args.fork_runs,
        rollback_runs: args.rollback_runs,
        idle_secs: args.idle_secs.max(5),
        colocation: args.colocation,
    };

    tokio::time::sleep(Duration::from_millis(250)).await;

    let gate1 = run_gate1_control_plane(&mut client, vmm_bin, &c0_id, &c0_snap, &c0_mem, &params)
        .await
        .context("Gate 1 failed")?;

    let gate2 = run_gate2_warm_fork(&mut client, &c0_id, &params)
        .await
        .context("Gate 2 failed")?;

    let gate3 = run_gate3_rollback(&mut client, &c0_id, &params)
        .await
        .context("Gate 3 failed")?;

    let gate4 = run_gate4_idle_cpu(&mut client, &c0_id, &params)
        .await
        .context("Gate 4 failed")?;

    let gate5 = run_gate5_concurrent_siblings(sock_path, &c0_id)
        .await
        .context("Gate 5 failed")?;

    client
        .remove_checkpoint(RemoveCheckpointRequest {
            checkpoint_id: c0_id,
            force: false,
            recursive: false,
        })
        .await?;

    let gate6 = run_gate6_mcp_dogfood(pumice_bin, sock_path, work_root)
        .await
        .context("Gate 6 failed")?;

    let all_passed = gate1.passed
        && gate2.passed
        && gate3.passed
        && gate4.passed
        && gate5.passed
        && gate6.passed;

    let host_env = collect_host_env();
    let host_loadavg_end = read_host_loadavg();
    let host_contended = is_host_contended(
        &host_loadavg_start,
        &host_loadavg_end,
        host_env.logical_cpus,
    );

    Ok(SuiteReport {
        vmm_bin: vmm_bin.display().to_string(),
        pumiced_bin: pumiced_bin.display().to_string(),
        pumice_bin: pumice_bin.display().to_string(),
        assets_dir: args.assets_dir.display().to_string(),
        rootfs_fs: resolved.rootfs_fs.as_str().to_owned(),
        rootfs_path: resolved.rootfs_path.display().to_string(),
        rootfs_size_bytes: resolved.rootfs_size_bytes,
        guest_rootfs_verified,
        host_env,
        host_loadavg_start,
        host_loadavg_end,
        host_contended,
        gate1,
        gate2,
        gate3,
        gate4,
        gate5,
        gate6,
        all_passed,
    })
}

fn print_summary_table(r: &SuiteReport) {
    let status = |ok: bool| if ok { "PASS" } else { "FAIL" };
    println!();
    println!(
        "=== Pumice MVP 1 — Live KVM 6-Gate Acceptance & Benchmark Report [{}] ===",
        r.rootfs_fs
    );
    println!("VMM         : {} (default seccomp)", r.vmm_bin);
    println!("Assets      : {}", r.assets_dir);
    println!(
        "Rootfs      : {} ({} MiB, fs={}, guest_verified={})",
        r.rootfs_path,
        r.rootfs_size_bytes / (1024 * 1024),
        r.rootfs_fs,
        r.guest_rootfs_verified
    );
    println!(
        "Host        : {} / Linux {} / {} ({} CPUs, halt_poll_ns={}, seccomp={})",
        r.host_env.arch,
        r.host_env.kernel_release,
        r.host_env.cpu_model,
        r.host_env.logical_cpus,
        r.host_env
            .kvm_halt_poll_ns
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
        r.host_env.seccomp,
    );
    let load_tag = if r.host_contended {
        "CONTENDED (gates remain strict; re-run on a quiet host for baseline numbers)"
    } else {
        "QUIET"
    };
    println!(
        "Host loadavg: start=[{}] | end=[{}] ({load_tag})",
        r.host_loadavg_start, r.host_loadavg_end
    );
    println!();
    println!("| Gate | Metric | Target | Measured (p50 / p95 / p99 or value) | Status |");
    println!("| --- | --- | --- | --- | --- |");
    let ping_mode = if r.gate1.colocation_pinned {
        " (single-CPU co-located)"
    } else {
        ""
    };
    println!(
        "| 1a | Control-plane ping RTT{ping_mode} (VMM <-> agent, n={}) | p50 < 50 us | {:.1} / {:.1} / \
         {:.1} us | {} |",
        r.gate1.ping_rtt_us.count,
        r.gate1.ping_rtt_us.p50,
        r.gate1.ping_rtt_us.p95,
        r.gate1.ping_rtt_us.p99,
        status(r.gate1.ping_passed),
    );
    println!(
        "| 1b | Minimal exec (/bin/echo over UDS gRPC, n={}) | p50 < 2.0 ms | {:.3} / {:.3} / \
         {:.3} ms | {} |",
        r.gate1.exec_ms.count,
        r.gate1.exec_ms.p50,
        r.gate1.exec_ms.p95,
        r.gate1.exec_ms.p99,
        status(r.gate1.exec_passed),
    );
    println!(
        "| 2 | Warm Base Fork-to-first-exec (n={}) | p50 < 5.0 ms | {:.3} / {:.3} / {:.3} ms \
         (fork-only p50={:.3} ms) | {} |",
        r.gate2.fork_to_first_exec_ms.count,
        r.gate2.fork_to_first_exec_ms.p50,
        r.gate2.fork_to_first_exec_ms.p95,
        r.gate2.fork_to_first_exec_ms.p99,
        r.gate2.fork_only_ms.p50,
        status(r.gate2.passed),
    );
    for set in &r.gate3.sets {
        println!(
            "| 3 ({} MiB) | In-place rollback under default seccomp (n={}) | p50 < 1000 us | VMM \
             {:.1} / {:.1} / {:.1} us (gRPC p50={:.1} us, avg_pages={}) | {} |",
            set.dirty_mib,
            set.vmm_rollback_us.count,
            set.vmm_rollback_us.p50,
            set.vmm_rollback_us.p95,
            set.vmm_rollback_us.p99,
            set.grpc_rollback_us.p50,
            set.avg_dirty_pages,
            status(set.passed),
        );
    }
    println!(
        "| 4 | Idle host CPU per READY sandbox ({:.2}s window) | < 0.10% vCPU | {:.4}% vCPU \
         (post-idle wakeup ok={}) | {} |",
        r.gate4.elapsed_secs,
        r.gate4.cpu_percent,
        r.gate4.wakeup_ok,
        status(r.gate4.passed),
    );
    println!(
        "| 5 | 16 concurrent siblings + isolation + RAM sharing | 16 isolated, PSS << RSS | mean \
         RSS={:.1} MiB, PSS={:.1} MiB (PSS/RSS={:.2}x, Shared={:.1} MiB) | {} |",
        r.gate5.mean_rss_kib / 1024.0,
        r.gate5.mean_pss_kib / 1024.0,
        r.gate5.pss_to_rss_ratio,
        r.gate5.mean_shared_clean_kib / 1024.0,
        status(r.gate5.passed),
    );
    println!(
        "| 6 | Real `pumice mcp` stdio dogfood workflow | zero non-JSON stdout, full loop | {} \
         JSON-RPC stdout lines, {} non-JSON, {} steps | {} |",
        r.gate6.jsonrpc_stdout_lines,
        r.gate6.non_json_stdout_lines,
        r.gate6.steps_completed,
        status(r.gate6.passed),
    );
    println!();
    println!(
        "OVERALL ({}): {}",
        r.rootfs_fs,
        if r.all_passed {
            "ALL 6 GATES PASSED"
        } else {
            "ONE OR MORE GATES FAILED"
        }
    );
}

fn print_comparison_table(cmp: &ComparisonReport) {
    println!();
    println!("=== Pumice MVP 1 — ext4 vs EROFS Side-by-Side Comparison ===");
    println!("| Metric | ext4 | erofs | Delta (erofs vs ext4) |");
    println!("| --- | --- | --- | --- |");
    let ext4_mib = cmp.ext4.rootfs_size_bytes / (1024 * 1024);
    let erofs_mib = cmp.erofs.rootfs_size_bytes / (1024 * 1024);
    println!(
        "| Rootfs image size | {ext4_mib} MiB | {erofs_mib} MiB | {:+} MiB |",
        i64::try_from(erofs_mib).unwrap_or(0) - i64::try_from(ext4_mib).unwrap_or(0),
    );
    println!(
        "| Gate 1a Ping RTT p50 | {:.1} us | {:.1} us | {:+.1} us |",
        cmp.ext4.gate1.ping_rtt_us.p50,
        cmp.erofs.gate1.ping_rtt_us.p50,
        cmp.erofs.gate1.ping_rtt_us.p50 - cmp.ext4.gate1.ping_rtt_us.p50,
    );
    println!(
        "| Gate 1b Minimal exec p50 | {:.3} ms | {:.3} ms | {:+.3} ms |",
        cmp.ext4.gate1.exec_ms.p50,
        cmp.erofs.gate1.exec_ms.p50,
        cmp.erofs.gate1.exec_ms.p50 - cmp.ext4.gate1.exec_ms.p50,
    );
    println!(
        "| Gate 2 Fork-to-first-exec p50 | {:.3} ms | {:.3} ms | {:+.3} ms |",
        cmp.ext4.gate2.fork_to_first_exec_ms.p50,
        cmp.erofs.gate2.fork_to_first_exec_ms.p50,
        cmp.erofs.gate2.fork_to_first_exec_ms.p50 - cmp.ext4.gate2.fork_to_first_exec_ms.p50,
    );
    for (e4, er) in cmp.ext4.gate3.sets.iter().zip(cmp.erofs.gate3.sets.iter()) {
        println!(
            "| Gate 3 ({} MiB) VMM rollback p50 | {:.1} us | {:.1} us | {:+.1} us |",
            e4.dirty_mib,
            e4.vmm_rollback_us.p50,
            er.vmm_rollback_us.p50,
            er.vmm_rollback_us.p50 - e4.vmm_rollback_us.p50,
        );
    }
    println!(
        "| Gate 4 Idle host CPU | {:.4}% vCPU | {:.4}% vCPU | {:+.4}% |",
        cmp.ext4.gate4.cpu_percent,
        cmp.erofs.gate4.cpu_percent,
        cmp.erofs.gate4.cpu_percent - cmp.ext4.gate4.cpu_percent,
    );
    println!(
        "| Gate 5 16-sibling mean RSS / PSS | {:.1} / {:.1} MiB ({:.2}x) | {:.1} / {:.1} MiB \
         ({:.2}x) | {:+.1} / {:+.1} MiB |",
        cmp.ext4.gate5.mean_rss_kib / 1024.0,
        cmp.ext4.gate5.mean_pss_kib / 1024.0,
        cmp.ext4.gate5.pss_to_rss_ratio,
        cmp.erofs.gate5.mean_rss_kib / 1024.0,
        cmp.erofs.gate5.mean_pss_kib / 1024.0,
        cmp.erofs.gate5.pss_to_rss_ratio,
        (cmp.erofs.gate5.mean_rss_kib - cmp.ext4.gate5.mean_rss_kib) / 1024.0,
        (cmp.erofs.gate5.mean_pss_kib - cmp.ext4.gate5.mean_pss_kib) / 1024.0,
    );
    let gate6_delta = if cmp.ext4.gate6.passed
        && cmp.erofs.gate6.passed
        && cmp.ext4.gate6.steps_completed == cmp.erofs.gate6.steps_completed
        && cmp.ext4.gate6.non_json_stdout_lines == cmp.erofs.gate6.non_json_stdout_lines
    {
        "parity"
    } else if cmp.ext4.gate6.passed && cmp.erofs.gate6.passed {
        "pass (diff)"
    } else {
        "FAIL"
    };
    println!(
        "| Gate 6 MCP dogfood | {} steps ({} non-JSON) | {} steps ({} non-JSON) | {gate6_delta} |",
        cmp.ext4.gate6.steps_completed,
        cmp.ext4.gate6.non_json_stdout_lines,
        cmp.erofs.gate6.steps_completed,
        cmp.erofs.gate6.non_json_stdout_lines,
    );
    println!();
    println!(
        "OVERALL (ext4 + erofs): {}",
        if cmp.all_passed {
            "BOTH SUITES PASSED ALL 6 GATES"
        } else {
            "ONE OR MORE GATES FAILED"
        }
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_soak_flags_and_preserves_six_gate_defaults() {
        let six_gate = Args::parse_from([
            "pumice-bench",
            "--vmm-bin",
            "/tmp/fc",
            "--pumiced-bin",
            "/tmp/pumiced",
            "--pumice-bin",
            "/tmp/pumice",
        ]);
        assert!(!six_gate.soak);
        assert_eq!(six_gate.soak_concurrency, 4);
        assert_eq!(six_gate.ping_runs, 200);

        let soak = Args::parse_from([
            "pumice-bench",
            "--vmm-bin",
            "/tmp/fc",
            "--pumiced-bin",
            "/tmp/pumiced",
            "--soak",
            "--soak-concurrency",
            "6",
            "--soak-iterations",
            "10",
        ]);
        assert!(soak.soak);
        assert!(soak.pumice_bin.is_none());
        let cfg = build_soak_config(&soak).unwrap();
        assert_eq!(cfg.concurrency, 6);
        assert_eq!(cfg.iterations_per_worker, Some(10));
        assert!(cfg.duration.is_none());

        let coloc_and_json = Args::parse_from([
            "pumice-bench",
            "--vmm-bin",
            "/tmp/fc",
            "--pumiced-bin",
            "/tmp/pumiced",
            "--pumice-bin",
            "/tmp/pumice",
            "--colocation",
            "--json-out",
            "/tmp/bench-report.json",
        ]);
        assert!(coloc_and_json.colocation);
        assert_eq!(
            coloc_and_json.json_out.as_deref(),
            Some(Path::new("/tmp/bench-report.json"))
        );
    }
}

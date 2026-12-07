//! Fleet host enrollment and lifecycle commands (`pumice fleet host ...`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use crate::commands::{CommandContext, parse_key_val};
use crate::output::print_json;
use crate::remote_http::DEFAULT_MAX_RESPONSE_BYTES;

use super::{FleetTargetArgs, build_hub_client, validate_path_segment};

#[derive(Debug, Args)]
pub struct HostArgs {
    #[command(subcommand)]
    pub action: HostAction,
}

#[derive(Debug, Subcommand)]
pub enum HostAction {
    /// Enroll a `pumiced` host with `pumice-hub`.
    Add(HostAddArgs),
    /// List enrolled hosts and live capacity/warm artifact telemetry.
    #[command(visible_alias = "list")]
    Ls(HostTargetArgs),
    /// Inspect detailed telemetry and warm artifacts for one host.
    #[command(visible_alias = "get")]
    Inspect(HostIdArgs),
    /// Put a host into DRAINING state (stop placing new leases while active leases finish).
    Drain(HostIdArgs),
    /// Return a draining host back to READY/OFFLINE scheduling eligibility.
    Undrain(HostIdArgs),
    /// Remove an enrolled host (only allowed when no active leases remain).
    #[command(visible_alias = "delete")]
    Rm(HostIdArgs),
}

#[derive(Debug, Args)]
pub struct HostTargetArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,
}

#[derive(Debug, Args)]
pub struct HostIdArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Target `host_id` enrolled in `pumice-hub`.
    pub host_id: String,
}

#[derive(Debug, Args)]
pub struct HostAddArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Unique host identifier (e.g. `kvm-eu-1`).
    pub host_id: String,

    /// Reachable HTTP/HTTPS `pumiced` gateway URL from `pumice-hub`.
    #[arg(long)]
    pub endpoint: String,

    /// Secret reference for dialing the host (`env:VAR`, `file:/path`, or inline).
    #[arg(long)]
    pub auth_token_ref: String,

    /// Optional PEM CA certificate file uploaded to `pumice-hub` for host TLS verification.
    #[arg(long, value_name = "PATH")]
    pub ca_cert_file: Option<PathBuf>,

    /// Host CPU architecture (`x86_64` or `aarch64`). Defaults to hub host arch if omitted.
    #[arg(long)]
    pub arch: Option<String>,

    /// Host scheduling labels (`KEY=VAL`), repeatable (e.g. `--label tier=untrusted-pr`).
    #[arg(long = "label", value_name = "KEY=VAL")]
    pub labels: Vec<String>,

    /// Maximum concurrent sandboxes allowed on this host.
    #[arg(long)]
    pub max_sandboxes: Option<u32>,

    /// Physical memory headroom (MiB) kept reserved for the host OS.
    #[arg(long)]
    pub mem_reserve_mib: Option<u64>,
}

#[derive(Debug, Serialize)]
struct EnrollHostReq {
    host_id: String,
    endpoint_url: String,
    auth_token_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert_pem: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arch: Option<String>,
    labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_sandboxes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mem_reserve_mib: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
struct HostSummaryResp {
    host_id: String,
    org_id: String,
    endpoint_url: String,
    state: String,
    arch: String,
    labels: BTreeMap<String, String>,
    mem_total_mib: u64,
    mem_available_mib: u64,
    mem_reserve_mib: u64,
    active_sandboxes: u64,
    max_sandboxes: u32,
    spare_pool_warm: u64,
    ficlone_supported: bool,
    #[serde(default)]
    tunnel_connected: bool,
    #[serde(default)]
    artifact_store_configured: bool,
    last_heartbeat_ms: Option<u64>,
    created_at_ms: u64,
    warm_c0_hashes: Vec<String>,
    cache_keys: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ListHostsResp {
    hosts: Vec<HostSummaryResp>,
}

#[derive(Debug, Deserialize, Serialize)]
struct HostStateResp {
    host_id: String,
    state: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct DeletedResp {
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct HostDeleteView {
    host_id: String,
    deleted: bool,
}

pub async fn execute(ctx: &CommandContext, args: HostArgs) -> Result<ExitCode> {
    match args.action {
        HostAction::Add(a) => run_add(ctx, a).await,
        HostAction::Ls(a) => run_ls(ctx, a).await,
        HostAction::Inspect(a) => run_inspect(ctx, a).await,
        HostAction::Drain(a) => run_drain_toggle(ctx, a, "drain").await,
        HostAction::Undrain(a) => run_drain_toggle(ctx, a, "undrain").await,
        HostAction::Rm(a) => run_rm(ctx, a).await,
    }
}

async fn run_add(ctx: &CommandContext, args: HostAddArgs) -> Result<ExitCode> {
    validate_path_segment("host_id", &args.host_id)?;
    let mut labels = BTreeMap::new();
    for raw in &args.labels {
        let (k, v) = parse_key_val(raw)?;
        labels.insert(k, v);
    }
    let ca_cert_pem = match args.ca_cert_file {
        Some(path) => {
            let pem = fs::read_to_string(&path)
                .with_context(|| format!("failed reading CA cert file `{}`", path.display()))?;
            if pem.trim().is_empty() {
                bail!("CA cert file `{}` must not be empty", path.display());
            }
            Some(pem)
        }
        None => None,
    };

    let client = build_hub_client(&args.target)?;
    let payload = EnrollHostReq {
        host_id: args.host_id,
        endpoint_url: args.endpoint,
        auth_token_ref: args.auth_token_ref,
        ca_cert_pem,
        arch: args.arch,
        labels,
        max_sandboxes: args.max_sandboxes,
        mem_reserve_mib: args.mem_reserve_mib,
    };
    let host: HostSummaryResp = client
        .post_json("/v1/fleet/hosts", &payload, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&host)?;
    } else {
        println!(
            "Enrolled host `{}` ({}) -> state {}",
            host.host_id, host.endpoint_url, host.state
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_ls(ctx: &CommandContext, args: HostTargetArgs) -> Result<ExitCode> {
    let client = build_hub_client(&args.target)?;
    let resp: ListHostsResp = client
        .get_json("/v1/fleet/hosts", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
        return Ok(ExitCode::SUCCESS);
    }

    if resp.hosts.is_empty() {
        println!("No hosts enrolled.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<18} {:<16} {:<9} {:<9} {:<16} {:<7} {:<4} LABELS",
        "HOST_ID", "STATE", "ARCH", "SANDBOXES", "MEM_AVAIL/TOTAL", "TUNNEL", "S3"
    );
    for h in &resp.hosts {
        let sbs = format!("{}/{}", h.active_sandboxes, h.max_sandboxes);
        let mem = format!("{}/{} MiB", h.mem_available_mib, h.mem_total_mib);
        let tunnel = if h.tunnel_connected { "yes" } else { "-" };
        let s3 = if h.artifact_store_configured {
            "yes"
        } else {
            "-"
        };
        let labels = if h.labels.is_empty() {
            "-".to_owned()
        } else {
            h.labels
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        println!(
            "{:<18} {:<16} {:<9} {:<9} {:<16} {:<7} {:<4} {labels}",
            h.host_id, h.state, h.arch, sbs, mem, tunnel, s3
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_inspect(ctx: &CommandContext, args: HostIdArgs) -> Result<ExitCode> {
    let host_id = validate_path_segment("host_id", &args.host_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/hosts/{host_id}");
    let host: HostSummaryResp = client
        .get_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&host)?;
    } else {
        println!("Host ID:          {}", host.host_id);
        println!("Org:              {}", host.org_id);
        println!("State:            {}", host.state);
        println!("Endpoint:         {}", host.endpoint_url);
        println!("Arch:             {}", host.arch);
        println!(
            "Sandboxes:        {}/{} (warm spare: {})",
            host.active_sandboxes, host.max_sandboxes, host.spare_pool_warm
        );
        println!(
            "Memory:           {} / {} MiB (reserve: {} MiB)",
            host.mem_available_mib, host.mem_total_mib, host.mem_reserve_mib
        );
        println!("FICLONE:          {}", host.ficlone_supported);
        println!("Tunnel connected: {}", host.tunnel_connected);
        println!("Artifact store:   {}", host.artifact_store_configured);
        println!("Warm C0 hashes:   {}", host.warm_c0_hashes.len());
        println!("Cache keys:       {}", host.cache_keys.len());
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_drain_toggle(ctx: &CommandContext, args: HostIdArgs, verb: &str) -> Result<ExitCode> {
    let host_id = validate_path_segment("host_id", &args.host_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/hosts/{host_id}/{verb}");
    let resp: HostStateResp = client
        .post_json(
            &endpoint,
            &serde_json::json!({}),
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .await?;

    if ctx.json {
        print_json(&resp)?;
    } else {
        println!("Host `{}` state -> {}", resp.host_id, resp.state);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_rm(ctx: &CommandContext, args: HostIdArgs) -> Result<ExitCode> {
    let host_id = validate_path_segment("host_id", &args.host_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/hosts/{host_id}");
    let resp: DeletedResp = client
        .delete_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&HostDeleteView {
            host_id: host_id.to_owned(),
            deleted: resp.deleted,
        })?;
    } else {
        println!("Removed host `{host_id}`");
    }
    Ok(ExitCode::SUCCESS)
}

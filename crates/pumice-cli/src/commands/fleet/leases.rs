use std::collections::BTreeMap;
use std::fmt;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::commands::token::parse_ttl_secs;
use crate::commands::{CommandContext, parse_key_val};
use crate::output::print_json;
use crate::remote_http::DEFAULT_MAX_RESPONSE_BYTES;

use super::{CacheModeArg, FleetTargetArgs, build_hub_client, validate_path_segment};

static IDEM_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Args)]
pub struct LeaseArgs {
    #[command(subcommand)]
    pub action: LeaseAction,
}

#[derive(Debug, Subcommand)]
pub enum LeaseAction {
    /// Allocate and place a new microVM compute lease across the fleet.
    Create(Box<LeaseCreateArgs>),
    /// List active and historical leases visible to the caller org.
    #[command(visible_alias = "list")]
    Ls(LeaseTargetArgs),
    /// Inspect one lease by ID.
    #[command(visible_alias = "get")]
    Inspect(LeaseIdArgs),
    /// Release an active lease, revoking its host token and removing its sandbox.
    #[command(visible_alias = "rm", visible_alias = "delete")]
    Release(LeaseIdArgs),
}

#[derive(Debug, Args)]
pub struct LeaseTargetArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,
}

#[derive(Debug, Args)]
pub struct LeaseIdArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Lease ID (e.g. `ls-...`).
    pub lease_id: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum AccessModeArg {
    #[default]
    Hybrid,
    Proxy,
    Direct,
}

impl AccessModeArg {
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Hybrid => "HYBRID",
            Self::Proxy => "PROXY",
            Self::Direct => "DIRECT",
        }
    }
}

#[derive(Debug, Args)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "CLI negation/opt-in flags map cleanly to 4 independent host lease-token capabilities"
)]
pub struct LeaseCreateArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Idempotency key for safe retries (auto-generated if omitted).
    #[arg(long)]
    pub idempotency_key: Option<String>,

    /// Required host CPU architecture (e.g. `x86_64`, `aarch64`).
    #[arg(long)]
    pub arch: Option<String>,

    /// Required host scheduling labels (`KEY=VAL`), repeatable.
    #[arg(long = "label", value_name = "KEY=VAL")]
    pub labels: Vec<String>,

    /// Preferred warm baseline `WarmSpec` hash for affinity scheduling.
    #[arg(long)]
    pub warm_spec_hash: Option<String>,

    /// Preferred `FICLONE` `CacheKey` identifier for affinity scheduling.
    #[arg(long)]
    pub cache_key: Option<String>,

    /// Repository slug (`owner/name`) recorded for quota and audit tracking.
    #[arg(long)]
    pub repo: Option<String>,

    /// Pull request number associated with the lease.
    #[arg(long)]
    pub pr: Option<u64>,

    /// Workspace branch bound to the host lease token scope.
    #[arg(long)]
    pub branch: Option<String>,

    /// Guest vCPU count (default 2).
    #[arg(long)]
    pub vcpu: Option<u32>,

    /// Guest memory in MiB (default 512).
    #[arg(long)]
    pub mem_mib: Option<u64>,

    /// Lease TTL (`900`, `15m`, `1h`; default `15m`).
    #[arg(long)]
    pub ttl: Option<String>,

    /// Data-plane connectivity mode (`hybrid`, `proxy`, or `direct`).
    #[arg(long, value_enum, default_value_t = AccessModeArg::Hybrid)]
    pub access_mode: AccessModeArg,

    /// Shared build cache mode (`ro` or `rw`).
    #[arg(long, value_enum)]
    pub cache_mode: Option<CacheModeArg>,

    /// Disable command execution (`allow_exec = false`) on the minted host lease token.
    #[arg(long, default_value_t = false)]
    pub no_exec: bool,

    /// Disable rollback (`allow_rollback = false`) on the minted host lease token.
    #[arg(long, default_value_t = false)]
    pub no_rollback: bool,

    /// Disable CAS delta sync (`allow_cas_sync = false`) on the minted host lease token.
    #[arg(long, default_value_t = false)]
    pub no_cas_sync: bool,

    /// Enable MCP endpoint access (`allow_mcp = true`) on the minted host lease token.
    #[arg(long, default_value_t = false)]
    pub allow_mcp: bool,
}

#[derive(Debug, Serialize)]
struct CreateLeaseReq {
    idempotency_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    arch: Option<String>,
    labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warm_spec_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mem_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    access_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_mode: Option<&'static str>,
    allow_exec: bool,
    allow_rollback: bool,
    allow_cas_sync: bool,
    allow_mcp: bool,
}

#[derive(Deserialize, Serialize)]
struct DirectLeaseAccessResp {
    endpoint_url: String,
    sandbox_id: String,
    lease_token: String,
}

impl fmt::Debug for DirectLeaseAccessResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectLeaseAccessResp")
            .field("endpoint_url", &self.endpoint_url)
            .field("sandbox_id", &self.sandbox_id)
            .field("lease_token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct LeaseRecordResp {
    lease_id: String,
    org_id: String,
    idempotency_key: String,
    state: String,
    principal_kind: String,
    repo: Option<String>,
    pr_number: Option<u64>,
    host_id: Option<String>,
    sandbox_id: Option<String>,
    workspace_branch: Option<String>,
    access_mode: String,
    cache_mode: String,
    mem_mib: u64,
    vcpu: u32,
    ttl_secs: u64,
    expires_at_ms: u64,
    created_at_ms: u64,
    updated_at_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct CreateLeaseResp {
    lease: LeaseRecordResp,
    proxy_url: Option<String>,
    direct: Option<DirectLeaseAccessResp>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ListLeasesResp {
    leases: Vec<LeaseRecordResp>,
}

#[derive(Debug, Deserialize, Serialize)]
struct ReleaseLeaseResp {
    released: bool,
    state: String,
}

pub async fn execute(ctx: &CommandContext, args: LeaseArgs) -> Result<ExitCode> {
    match args.action {
        LeaseAction::Create(a) => run_create(ctx, *a).await,
        LeaseAction::Ls(a) => run_ls(ctx, a).await,
        LeaseAction::Inspect(a) => run_inspect(ctx, a).await,
        LeaseAction::Release(a) => run_release(ctx, a).await,
    }
}

fn generate_idempotency_key() -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let pid = std::process::id();
    let seq = IDEM_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("cli-{now_ms}-{pid}-{seq}")
}

async fn run_create(ctx: &CommandContext, args: LeaseCreateArgs) -> Result<ExitCode> {
    let mut labels = BTreeMap::new();
    for raw in &args.labels {
        let (k, v) = parse_key_val(raw)?;
        labels.insert(k, v);
    }
    let ttl_secs = args.ttl.as_deref().map(parse_ttl_secs).transpose()?;
    let idempotency_key = args
        .idempotency_key
        .unwrap_or_else(generate_idempotency_key);

    let client = build_hub_client(&args.target)?;
    let payload = CreateLeaseReq {
        idempotency_key,
        arch: args.arch,
        labels,
        warm_spec_hash: args.warm_spec_hash,
        cache_key: args.cache_key,
        repo: args.repo,
        pr_number: args.pr,
        workspace_branch: args.branch,
        vcpu: args.vcpu,
        mem_mib: args.mem_mib,
        ttl_secs,
        access_mode: args.access_mode.wire(),
        cache_mode: args.cache_mode.map(CacheModeArg::wire),
        allow_exec: !args.no_exec,
        allow_rollback: !args.no_rollback,
        allow_cas_sync: !args.no_cas_sync,
        allow_mcp: args.allow_mcp,
    };

    let resp: CreateLeaseResp = client
        .post_json("/v1/fleet/leases", &payload, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
    } else {
        println!("Lease ID:   {}", resp.lease.lease_id);
        println!("State:      {}", resp.lease.state);
        println!(
            "Host ID:    {}",
            resp.lease.host_id.as_deref().unwrap_or("-")
        );
        println!(
            "Sandbox ID: {}",
            resp.lease.sandbox_id.as_deref().unwrap_or("-")
        );
        if let Some(ref proxy) = resp.proxy_url {
            println!("Proxy path: {proxy}");
        }
        if let Some(ref direct) = resp.direct {
            println!("Direct URL: {}", direct.endpoint_url);
            println!("Lease tok:  {} (shown once)", direct.lease_token);
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_ls(ctx: &CommandContext, args: LeaseTargetArgs) -> Result<ExitCode> {
    let client = build_hub_client(&args.target)?;
    let resp: ListLeasesResp = client
        .get_json("/v1/fleet/leases", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
        return Ok(ExitCode::SUCCESS);
    }

    if resp.leases.is_empty() {
        println!("No leases found.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<16} {:<11} {:<16} {:<16} {:<8} REPO",
        "LEASE_ID", "STATE", "HOST", "SANDBOX", "MODE"
    );
    for l in &resp.leases {
        let repo = match (l.repo.as_deref(), l.pr_number) {
            (Some(r), Some(pr)) => format!("{r}#{pr}"),
            (Some(r), None) => r.to_owned(),
            _ => "-".to_owned(),
        };
        println!(
            "{:<16} {:<11} {:<16} {:<16} {:<8} {repo}",
            l.lease_id,
            l.state,
            l.host_id.as_deref().unwrap_or("-"),
            l.sandbox_id.as_deref().unwrap_or("-"),
            l.access_mode,
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_inspect(ctx: &CommandContext, args: LeaseIdArgs) -> Result<ExitCode> {
    let lease_id = validate_path_segment("lease_id", &args.lease_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/leases/{lease_id}");
    let lease: LeaseRecordResp = client
        .get_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&lease)?;
    } else {
        println!("Lease ID:     {}", lease.lease_id);
        println!("State:        {}", lease.state);
        println!("Principal:    {}", lease.principal_kind);
        println!("Host ID:      {}", lease.host_id.as_deref().unwrap_or("-"));
        println!(
            "Sandbox ID:   {}",
            lease.sandbox_id.as_deref().unwrap_or("-")
        );
        println!(
            "Resources:    {} vCPU / {} MiB (TTL {}s)",
            lease.vcpu, lease.mem_mib, lease.ttl_secs
        );
        println!("Access/Cache: {} / {}", lease.access_mode, lease.cache_mode);
        println!("Expires:      {} (unix ms)", lease.expires_at_ms);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_release(ctx: &CommandContext, args: LeaseIdArgs) -> Result<ExitCode> {
    let lease_id = validate_path_segment("lease_id", &args.lease_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/leases/{lease_id}");
    let resp: ReleaseLeaseResp = client
        .delete_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&serde_json::json!({
            "lease_id": lease_id,
            "released": resp.released,
            "state": resp.state,
        }))?;
    } else {
        println!("Released lease `{lease_id}` -> state {}", resp.state);
    }
    Ok(ExitCode::SUCCESS)
}

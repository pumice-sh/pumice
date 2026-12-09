use std::fmt;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::commands::CommandContext;
use crate::commands::token::parse_ttl_secs;
use crate::output::print_json;
use crate::remote_http::DEFAULT_MAX_RESPONSE_BYTES;

use super::{CacheModeArg, FleetTargetArgs, build_hub_client, validate_path_segment};

#[derive(Debug, Args)]
pub struct OidcArgs {
    #[command(subcommand)]
    pub action: OidcAction,
}

#[derive(Debug, Subcommand)]
pub enum OidcAction {
    /// Add a GitHub Actions OIDC trust policy on `pumice-hub`.
    Add(Box<OidcAddArgs>),
    /// List configured OIDC trust policies.
    #[command(visible_alias = "list")]
    Ls(PolicyTargetArgs),
    /// Delete an OIDC trust policy by policy ID.
    #[command(visible_alias = "delete")]
    Rm(OidcRmArgs),
}

#[derive(Debug, Args)]
pub struct PolicyTargetArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,
}

#[derive(Debug, Args)]
pub struct OidcRmArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// OIDC policy ID (`pol-...`).
    pub policy_id: String,
}

#[derive(Debug, Args)]
pub struct OidcAddArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Policy name.
    pub name: String,

    /// Repository glob pattern (e.g. `pumice-sh/*` or `pumice-sh/pumice`).
    #[arg(long)]
    pub repo_pattern: String,

    /// Host scheduling tier assigned to matched workflows (e.g. `untrusted-pr`).
    #[arg(long)]
    pub target_tier: String,

    /// Permitted GitHub Actions `event_name` claims (defaults to `pull_request`), repeatable.
    #[arg(long = "event")]
    pub events: Vec<String>,

    /// Optional git ref glob pattern (e.g. `refs/heads/main`).
    #[arg(long)]
    pub ref_pattern: Option<String>,

    /// Optional `job_workflow_ref` glob pattern.
    #[arg(long)]
    pub workflow_ref_pattern: Option<String>,

    /// Override expected JWT `iss` issuer URL.
    #[arg(long)]
    pub issuer: Option<String>,

    /// Override expected JWT `aud` audience.
    #[arg(long)]
    pub audience: Option<String>,

    /// Named egress profile attached to the policy.
    #[arg(long)]
    pub egress_profile: Option<String>,

    /// Shared build cache mode (`ro` or `rw`, default `ro`).
    #[arg(long, value_enum, default_value_t = CacheModeArg::Ro)]
    pub cache_mode: CacheModeArg,

    /// Maximum active leases per repository (default 8).
    #[arg(long)]
    pub max_concurrent_per_repo: Option<u32>,

    /// Maximum active leases per PR (default 2).
    #[arg(long)]
    pub max_concurrent_per_pr: Option<u32>,

    /// Maximum lease TTL cap (`1800`, `30m`; default `30m`).
    #[arg(long)]
    pub max_lease_ttl: Option<String>,

    /// Maximum vCPU per lease (default 4).
    #[arg(long)]
    pub max_vcpu: Option<u32>,

    /// Maximum memory (MiB) per lease (default 4096).
    #[arg(long)]
    pub max_mem_mib: Option<u64>,

    /// Create this policy in disabled state (`enabled = false`).
    #[arg(long, default_value_t = false)]
    pub disabled: bool,
}

#[derive(Debug, Args)]
pub struct FleetTokenArgs {
    #[command(subcommand)]
    pub action: FleetTokenAction,
}

#[derive(Debug, Subcommand)]
pub enum FleetTokenAction {
    /// Mint a new static `pm_hub_` API token.
    Mint(FleetTokenMintArgs),
    /// List minted `pumice-hub` API tokens (metadata only).
    #[command(visible_alias = "list")]
    Ls(PolicyTargetArgs),
    /// Revoke an active `pumice-hub` API token by ID.
    #[command(visible_alias = "rm", visible_alias = "delete")]
    Revoke(FleetTokenRevokeArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HubRoleArg {
    FleetAdmin,
    CiRunner,
    Developer,
}

impl HubRoleArg {
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::FleetAdmin => "FLEET_ADMIN",
            Self::CiRunner => "CI_RUNNER",
            Self::Developer => "DEVELOPER",
        }
    }
}

#[derive(Debug, Args)]
pub struct FleetTokenMintArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Human-readable token name.
    pub name: String,

    /// Authorization role (`fleet-admin`, `ci-runner`, `developer`).
    #[arg(long, value_enum)]
    pub role: HubRoleArg,

    /// Allowed scheduling tiers for non-admin tokens, repeatable.
    #[arg(long = "allowed-tier")]
    pub allowed_tiers: Vec<String>,

    /// Optional token lifetime (`3600`, `24h`, `7d`).
    #[arg(long)]
    pub ttl: Option<String>,
}

#[derive(Debug, Args)]
pub struct FleetTokenRevokeArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Hub API token ID (`hubtok-...`).
    pub token_id: String,
}

#[derive(Debug, Serialize)]
struct CreateOidcPolicyReq {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audience: Option<String>,
    repo_pattern: String,
    events: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ref_pattern: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workflow_ref_pattern: Option<String>,
    target_tier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    egress_profile: Option<String>,
    cache_mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrent_per_repo: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrent_per_pr: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_lease_ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_vcpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_mem_mib: Option<u64>,
    enabled: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct OidcPolicyResp {
    policy_id: String,
    org_id: String,
    name: String,
    issuer: String,
    audience: String,
    repo_pattern: String,
    events: Vec<String>,
    ref_pattern: Option<String>,
    workflow_ref_pattern: Option<String>,
    target_tier: String,
    egress_profile: String,
    cache_mode: String,
    max_concurrent_per_repo: u32,
    max_concurrent_per_pr: u32,
    max_lease_ttl_secs: u64,
    max_vcpu: u32,
    max_mem_mib: u64,
    enabled: bool,
    created_at_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct ListOidcPoliciesResp {
    policies: Vec<OidcPolicyResp>,
}

#[derive(Debug, Serialize)]
struct MintHubTokenReq {
    name: String,
    role: &'static str,
    allowed_tiers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct MintHubTokenResp {
    token_id: String,
    token: String,
    org_id: String,
    name: String,
    role: String,
    allowed_tiers: Vec<String>,
    expires_at_ms: Option<u64>,
    created_at_ms: u64,
}

impl fmt::Debug for MintHubTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintHubTokenResp")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .field("org_id", &self.org_id)
            .field("name", &self.name)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct HubTokenSummaryResp {
    token_id: String,
    org_id: String,
    name: String,
    role: String,
    allowed_tiers: Vec<String>,
    expires_at_ms: Option<u64>,
    revoked_at_ms: Option<u64>,
    created_at_ms: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct ListHubTokensResp {
    tokens: Vec<HubTokenSummaryResp>,
}

#[derive(Debug, Deserialize, Serialize)]
struct DeletedResp {
    deleted: bool,
}

pub async fn execute_oidc(ctx: &CommandContext, args: OidcArgs) -> Result<ExitCode> {
    match args.action {
        OidcAction::Add(a) => run_oidc_add(ctx, *a).await,
        OidcAction::Ls(a) => run_oidc_ls(ctx, a).await,
        OidcAction::Rm(a) => run_oidc_rm(ctx, a).await,
    }
}

pub async fn execute_token(ctx: &CommandContext, args: FleetTokenArgs) -> Result<ExitCode> {
    match args.action {
        FleetTokenAction::Mint(a) => run_token_mint(ctx, a).await,
        FleetTokenAction::Ls(a) => run_token_ls(ctx, a).await,
        FleetTokenAction::Revoke(a) => run_token_revoke(ctx, a).await,
    }
}

async fn run_oidc_add(ctx: &CommandContext, args: OidcAddArgs) -> Result<ExitCode> {
    let max_lease_ttl_secs = args
        .max_lease_ttl
        .as_deref()
        .map(parse_ttl_secs)
        .transpose()?;
    let client = build_hub_client(&args.target)?;
    let payload = CreateOidcPolicyReq {
        name: args.name,
        issuer: args.issuer,
        audience: args.audience,
        repo_pattern: args.repo_pattern,
        events: args.events,
        ref_pattern: args.ref_pattern,
        workflow_ref_pattern: args.workflow_ref_pattern,
        target_tier: args.target_tier,
        egress_profile: args.egress_profile,
        cache_mode: args.cache_mode.wire(),
        max_concurrent_per_repo: args.max_concurrent_per_repo,
        max_concurrent_per_pr: args.max_concurrent_per_pr,
        max_lease_ttl_secs,
        max_vcpu: args.max_vcpu,
        max_mem_mib: args.max_mem_mib,
        enabled: !args.disabled,
    };

    let policy: OidcPolicyResp = client
        .post_json(
            "/v1/fleet/oidc-policies",
            &payload,
            DEFAULT_MAX_RESPONSE_BYTES,
        )
        .await?;

    if ctx.json {
        print_json(&policy)?;
    } else {
        println!(
            "Created OIDC policy `{}` ({}) -> repo={}, tier={}",
            policy.policy_id, policy.name, policy.repo_pattern, policy.target_tier
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_oidc_ls(ctx: &CommandContext, args: PolicyTargetArgs) -> Result<ExitCode> {
    let client = build_hub_client(&args.target)?;
    let resp: ListOidcPoliciesResp = client
        .get_json("/v1/fleet/oidc-policies", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
        return Ok(ExitCode::SUCCESS);
    }

    if resp.policies.is_empty() {
        println!("No OIDC policies configured.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<16} {:<16} {:<22} {:<14} {:<6} EVENTS",
        "POLICY_ID", "NAME", "REPO_PATTERN", "TIER", "CACHE"
    );
    for p in &resp.policies {
        println!(
            "{:<16} {:<16} {:<22} {:<14} {:<6} {}",
            p.policy_id,
            p.name,
            p.repo_pattern,
            p.target_tier,
            p.cache_mode,
            p.events.join(",")
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_oidc_rm(ctx: &CommandContext, args: OidcRmArgs) -> Result<ExitCode> {
    let policy_id = validate_path_segment("policy_id", &args.policy_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/oidc-policies/{policy_id}");
    let resp: DeletedResp = client
        .delete_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&serde_json::json!({
            "policy_id": policy_id,
            "deleted": resp.deleted,
        }))?;
    } else {
        println!("Deleted OIDC policy `{policy_id}`");
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_token_mint(ctx: &CommandContext, args: FleetTokenMintArgs) -> Result<ExitCode> {
    let ttl_secs = args.ttl.as_deref().map(parse_ttl_secs).transpose()?;
    let client = build_hub_client(&args.target)?;
    let payload = MintHubTokenReq {
        name: args.name,
        role: args.role.wire(),
        allowed_tiers: args.allowed_tiers,
        ttl_secs,
    };

    let minted: MintHubTokenResp = client
        .post_json("/v1/fleet/api-tokens", &payload, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&minted)?;
    } else {
        println!("Token ID: {}", minted.token_id);
        println!("Role:     {}", minted.role);
        println!("Token:    {} (shown once)", minted.token);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_token_ls(ctx: &CommandContext, args: PolicyTargetArgs) -> Result<ExitCode> {
    let client = build_hub_client(&args.target)?;
    let resp: ListHubTokensResp = client
        .get_json("/v1/fleet/api-tokens", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
        return Ok(ExitCode::SUCCESS);
    }

    if resp.tokens.is_empty() {
        println!("No hub API tokens found.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<18} {:<16} {:<12} {:<8} TIERS",
        "TOKEN_ID", "NAME", "ROLE", "REVOKED"
    );
    for t in &resp.tokens {
        let tiers = if t.allowed_tiers.is_empty() {
            "*".to_owned()
        } else {
            t.allowed_tiers.join(",")
        };
        let revoked = if t.revoked_at_ms.is_some() {
            "yes"
        } else {
            "no"
        };
        println!(
            "{:<18} {:<16} {:<12} {:<8} {tiers}",
            t.token_id, t.name, t.role, revoked
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_token_revoke(ctx: &CommandContext, args: FleetTokenRevokeArgs) -> Result<ExitCode> {
    let token_id = validate_path_segment("token_id", &args.token_id)?;
    let client = build_hub_client(&args.target)?;
    let endpoint = format!("/v1/fleet/api-tokens/{token_id}");
    let resp: DeletedResp = client
        .delete_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&serde_json::json!({
            "token_id": token_id,
            "deleted": resp.deleted,
        }))?;
    } else {
        println!("Revoked hub API token `{token_id}`");
    }
    Ok(ExitCode::SUCCESS)
}

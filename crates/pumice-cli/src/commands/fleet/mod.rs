//! Multi-host microVM fleet management commands (`pumice fleet ...`).

mod hosts;
mod leases;
mod policies;
mod profile;
mod warm;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::profile::{
    ca_cert_value_parser, ignore_empty_env_path, ignore_empty_env_str, require_hub_connection,
};
use crate::remote_http::{DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient};

#[derive(Debug, Args)]
pub struct FleetArgs {
    #[command(subcommand)]
    pub action: FleetAction,
}

#[derive(Debug, Subcommand)]
pub enum FleetAction {
    /// Manage saved `pumice-hub` connection profiles.
    Profile(profile::FleetProfileArgs),
    /// Show aggregate fleet capacity, warm artifacts, and active lease summary.
    Status(FleetStatusArgs),
    /// Enroll, inspect, drain, undrain, or remove `pumiced` hosts.
    Host(hosts::HostArgs),
    /// Allocate, inspect, and release microVM compute leases.
    Lease(leases::LeaseArgs),
    /// Manage GitHub Actions OIDC trust policies on `pumice-hub`.
    Oidc(policies::OidcArgs),
    /// Manage static `pm_hub_` API tokens.
    Token(policies::FleetTokenArgs),
    /// Prewarm host `C0` checkpoints and `CacheKey` bases from a declarative `WarmSpec`.
    Warm(Box<warm::WarmArgs>),
}

#[derive(Debug, Args)]
pub struct FleetTargetArgs {
    /// `pumice-hub` HTTP/HTTPS control plane URL (e.g. `https://hub.example:8444`).
    #[arg(long, env = "PUMICE_HUB_URL")]
    pub hub: Option<String>,

    /// Hub bearer token (`pm_hub_...` or bootstrap admin token).
    #[arg(long, env = "PUMICE_HUB_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` TLS verification.
    #[arg(long, env = "PUMICE_HUB_CA_CERT", value_name = "PATH", value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Named hub profile from `pumice fleet profile` config (defaults to active hub profile).
    #[arg(long, env = "PUMICE_HUB_PROFILE")]
    pub hub_profile: Option<String>,
}

#[derive(Debug, Args)]
pub struct FleetStatusArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum CacheModeArg {
    #[default]
    Ro,
    Rw,
}

impl CacheModeArg {
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Ro => "RO",
            Self::Rw => "RW",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct FleetStatusResp {
    org_id: String,
    total_hosts: u64,
    ready_hosts: u64,
    mem_total_mib: u64,
    mem_available_mib: u64,
    active_sandboxes: u64,
    active_leases: u64,
    warm_c0_count: u64,
    cache_key_count: u64,
}

pub async fn execute(ctx: &CommandContext, args: FleetArgs) -> Result<ExitCode> {
    match args.action {
        FleetAction::Profile(a) => profile::execute(ctx, a),
        FleetAction::Status(a) => execute_status(ctx, a).await,
        FleetAction::Host(a) => hosts::execute(ctx, a).await,
        FleetAction::Lease(a) => leases::execute(ctx, a).await,
        FleetAction::Oidc(a) => policies::execute_oidc(ctx, a).await,
        FleetAction::Token(a) => policies::execute_token(ctx, a).await,
        FleetAction::Warm(a) => warm::execute(ctx, *a).await,
    }
}

pub(super) fn build_hub_client(target: &FleetTargetArgs) -> Result<RemoteHttpClient> {
    let conn = require_hub_connection(
        ignore_empty_env_str(target.hub.clone(), "PUMICE_HUB_URL"),
        ignore_empty_env_str(target.token.clone(), "PUMICE_HUB_TOKEN"),
        ignore_empty_env_path(target.ca_cert.clone(), "PUMICE_HUB_CA_CERT"),
        ignore_empty_env_str(target.hub_profile.clone(), "PUMICE_HUB_PROFILE"),
    )?;
    RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)
}

pub(crate) fn validate_path_segment<'a>(label: &str, value: &'a str) -> Result<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed != value
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("invalid {label} `{value}`");
    }
    Ok(trimmed)
}

async fn execute_status(ctx: &CommandContext, args: FleetStatusArgs) -> Result<ExitCode> {
    let client = build_hub_client(&args.target)?;
    let resp: FleetStatusResp = client
        .get_json("/v1/fleet/status", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
    } else {
        println!("Org:              {}", resp.org_id);
        println!(
            "Hosts:            {}/{} ready",
            resp.ready_hosts, resp.total_hosts
        );
        println!(
            "Memory:           {} / {} MiB available",
            resp.mem_available_mib, resp.mem_total_mib
        );
        println!("Active sandboxes: {}", resp.active_sandboxes);
        println!("Active leases:    {}", resp.active_leases);
        println!("Warm C0 specs:    {}", resp.warm_c0_count);
        println!("Cache keys:       {}", resp.cache_key_count);
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::commands::Cli;

    #[test]
    fn validates_path_segments_strictly() {
        assert_eq!(
            validate_path_segment("host_id", "kvm-node-1").unwrap(),
            "kvm-node-1"
        );
        assert_eq!(
            validate_path_segment("lease_id", "ls_abc.12").unwrap(),
            "ls_abc.12"
        );
        for bad in [
            "", " ", ".", "..", "a..b", "a/b", "a\\b", "a?x=1", "a#frag", "a b",
        ] {
            let _ = validate_path_segment("id", bad).unwrap_err();
        }
    }

    #[test]
    fn parses_all_fleet_subcommands() {
        let cases = [
            vec![
                "pumice",
                "fleet",
                "status",
                "--hub",
                "http://127.0.0.1:8444",
            ],
            vec![
                "pumice",
                "fleet",
                "profile",
                "add",
                "prod",
                "--url",
                "https://hub.example:8444",
                "--token",
                "pm_hub_tok",
                "--use",
            ],
            vec!["pumice", "fleet", "profile", "use", "prod"],
            vec!["pumice", "fleet", "profile", "ls"],
            vec!["pumice", "fleet", "profile", "rm", "prod"],
            vec![
                "pumice",
                "fleet",
                "host",
                "add",
                "node-a",
                "--endpoint",
                "http://127.0.0.1:8443",
                "--auth-token-ref",
                "env:HOST_TOK",
                "--label",
                "tier=untrusted-pr",
                "--max-sandboxes",
                "32",
                "--mem-reserve-mib",
                "2048",
            ],
            vec!["pumice", "fleet", "host", "ls"],
            vec!["pumice", "fleet", "host", "inspect", "node-a"],
            vec!["pumice", "fleet", "host", "drain", "node-a"],
            vec!["pumice", "fleet", "host", "undrain", "node-a"],
            vec!["pumice", "fleet", "host", "rm", "node-a"],
            vec![
                "pumice",
                "fleet",
                "lease",
                "create",
                "--repo",
                "pumice-sh/pumice",
                "--pr",
                "42",
                "--ttl",
                "15m",
                "--access-mode",
                "hybrid",
                "--cache-mode",
                "ro",
                "--label",
                "tier=untrusted-pr",
                "--allow-mcp",
            ],
            vec!["pumice", "fleet", "lease", "ls"],
            vec!["pumice", "fleet", "lease", "inspect", "ls-123"],
            vec!["pumice", "fleet", "lease", "release", "ls-123"],
            vec![
                "pumice",
                "fleet",
                "oidc",
                "add",
                "pr-ro",
                "--repo-pattern",
                "pumice-sh/*",
                "--target-tier",
                "untrusted-pr",
                "--event",
                "pull_request",
                "--max-lease-ttl",
                "30m",
            ],
            vec!["pumice", "fleet", "oidc", "ls"],
            vec!["pumice", "fleet", "oidc", "rm", "pol-123"],
            vec![
                "pumice",
                "fleet",
                "token",
                "mint",
                "ci-bot",
                "--role",
                "ci-runner",
                "--allowed-tier",
                "untrusted-pr",
                "--ttl",
                "24h",
            ],
            vec!["pumice", "fleet", "token", "ls"],
            vec!["pumice", "fleet", "token", "revoke", "hubtok-123"],
            vec![
                "pumice",
                "fleet",
                "warm",
                "--from-config",
                "--force-refresh-cache",
                "--dry-run",
            ],
            vec![
                "pumice",
                "fleet",
                "warm",
                "--oci-image-digest",
                "sha256:abc",
                "--setup-script",
                "cargo fetch",
                "--arch",
                "x86_64",
                "--vcpu",
                "2",
                "--mem-mib",
                "1024",
                "--label",
                "tier=untrusted-pr",
                "--cache-key",
                "cargo-main",
                "--cache-refresh-script",
                "cargo fetch --locked",
                "--force",
            ],
        ];

        for args in cases {
            Cli::try_parse_from(args).expect("expected valid fleet CLI syntax");
        }
    }
}

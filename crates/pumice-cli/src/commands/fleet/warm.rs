use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::Args;
use serde::{Deserialize, Serialize};

use crate::commands::token::parse_ttl_secs;
use crate::commands::{CommandContext, parse_key_val};
use crate::output::print_json;
use crate::project_config::{
    LoadedProjectConfig, load_project_config, load_project_config_from_path,
};
use crate::remote_http::DEFAULT_MAX_RESPONSE_BYTES;

use super::{FleetTargetArgs, build_hub_client, validate_path_segment};

#[derive(Debug, Args)]
pub struct WarmArgs {
    #[command(flatten)]
    pub target: FleetTargetArgs,

    /// Read `[warm]` defaults from an explicit `pumice.toml` (or auto-discover if value omitted).
    #[arg(long, num_args = 0..=1, value_name = "PATH")]
    pub from_config: Option<Option<PathBuf>>,

    /// OCI rootfs image digest (overrides `[warm].oci_image_digest`).
    #[arg(long)]
    pub oci_image_digest: Option<String>,

    /// Inline C0 setup shell script run via `/bin/sh -euc`.
    #[arg(long)]
    pub setup_script: Option<String>,

    /// Path to C0 setup shell script file.
    #[arg(long, value_name = "PATH")]
    pub setup_script_file: Option<PathBuf>,

    /// Target host CPU architecture (`x86_64`, `aarch64`).
    #[arg(long)]
    pub arch: Option<String>,

    /// Guest vCPU count for builder/warmed microVMs.
    #[arg(long)]
    pub vcpu: Option<u32>,

    /// Guest memory in MiB for builder/warmed microVMs.
    #[arg(long)]
    pub mem_mib: Option<u64>,

    /// Host scheduling labels (`KEY=VAL`), repeatable.
    #[arg(long = "label", value_name = "KEY=VAL")]
    pub labels: Vec<String>,

    /// Restrict warmup to explicit `host_id`s, repeatable.
    #[arg(long = "host")]
    pub hosts: Vec<String>,

    /// Optional explicit checkpoint name created on each host.
    #[arg(long)]
    pub checkpoint_name: Option<String>,

    /// C0 `setup_script` timeout (`300`, `5m`, default `5m`).
    #[arg(long)]
    pub setup_timeout: Option<String>,

    /// Rebuild `C0` checkpoints even if a host already reports `warm_spec_hash`.
    #[arg(long, default_value_t = false)]
    pub force: bool,

    /// Compute canonical `WarmSpec` hashes and matched hosts without creating VMs.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Optional `0o444` `FICLONE` `CacheKey` identifier to populate/refresh.
    #[arg(long)]
    pub cache_key: Option<String>,

    /// Guest mount path for staging disk during cache refresh (default `/cache`).
    #[arg(long)]
    pub cache_mount_path: Option<String>,

    /// Staging disk size in MiB for cache refresh (default `4096`).
    #[arg(long)]
    pub cache_size_mib: Option<u64>,

    /// Inline cache refresh script run against the writable staging disk.
    #[arg(long)]
    pub cache_refresh_script: Option<String>,

    /// Path to cache refresh script file.
    #[arg(long, value_name = "PATH")]
    pub cache_refresh_script_file: Option<PathBuf>,

    /// Cache refresh script timeout (`600`, `10m`, default `10m`).
    #[arg(long)]
    pub cache_timeout: Option<String>,

    /// Replace existing `CacheKey` on matched hosts (intended for `main` branch push CI).
    #[arg(long, default_value_t = false)]
    pub force_refresh_cache: bool,
}

#[derive(Debug, Serialize)]
struct WarmFleetReq {
    spec: WarmSpecPayload,
    labels: BTreeMap<String, String>,
    host_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkpoint_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_timeout_secs: Option<u64>,
    force: bool,
    dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<WarmCachePayload>,
}

#[derive(Debug, Serialize)]
struct WarmSpecPayload {
    oci_image_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_script: Option<String>,
    arch: String,
    mem_mib: u64,
    vcpu: u32,
}

#[derive(Debug, Serialize)]
struct WarmCachePayload {
    cache_key: String,
    refresh_script: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mount_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_secs: Option<u64>,
    force_refresh: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct WarmHostResultResp {
    host_id: String,
    c0_status: String,
    checkpoint_id: Option<String>,
    cache_status: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct WarmFleetResp {
    warm_spec_hash: String,
    setup_script_sha256: String,
    matched_hosts: usize,
    warmed_hosts: usize,
    skipped_hosts: usize,
    failed_hosts: usize,
    results: Vec<WarmHostResultResp>,
}

pub async fn execute(ctx: &CommandContext, args: WarmArgs) -> Result<ExitCode> {
    if args.setup_script.is_some() && args.setup_script_file.is_some() {
        bail!("--setup-script and --setup-script-file cannot both be set");
    }
    if args.cache_refresh_script.is_some() && args.cache_refresh_script_file.is_some() {
        bail!("--cache-refresh-script and --cache-refresh-script-file cannot both be set");
    }

    let loaded = resolve_warm_project_config(&args)?;
    let warm_cfg = loaded.as_ref().and_then(|l| l.config.warm.as_ref());

    let oci_image_digest = args
        .oci_image_digest
        .or_else(|| warm_cfg.map(|w| w.oci_image_digest.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "--oci-image-digest is required when no `pumice.toml` [warm] section is present"
            )
        })?;

    let setup_script = resolve_script_pair(
        args.setup_script,
        args.setup_script_file,
        warm_cfg.and_then(|w| w.setup_script.clone()),
        warm_cfg.and_then(|w| w.setup_script_file.as_deref()),
        loaded.as_ref(),
        "setup_script",
    )?;

    let arch = args
        .arch
        .or_else(|| warm_cfg.and_then(|w| w.arch.clone()))
        .unwrap_or_else(|| std::env::consts::ARCH.to_owned());
    let vcpu = args
        .vcpu
        .or_else(|| warm_cfg.and_then(|w| w.vcpus))
        .unwrap_or(2);
    let mem_mib = args
        .mem_mib
        .or_else(|| warm_cfg.and_then(|w| w.mem_mib))
        .unwrap_or(512);

    let mut labels = warm_cfg.map(|w| w.labels.clone()).unwrap_or_default();
    for raw in &args.labels {
        let (k, v) = parse_key_val(raw)?;
        labels.insert(k, v);
    }

    let mut host_ids = Vec::with_capacity(args.hosts.len());
    for h in &args.hosts {
        host_ids.push(validate_path_segment("host_id", h)?.to_owned());
    }

    let setup_timeout_secs = args
        .setup_timeout
        .as_deref()
        .map(parse_ttl_secs)
        .transpose()?;

    let cache_key = args
        .cache_key
        .or_else(|| warm_cfg.and_then(|w| w.cache_key.clone()));
    let cache_script = resolve_script_pair(
        args.cache_refresh_script,
        args.cache_refresh_script_file,
        warm_cfg.and_then(|w| w.cache_refresh_script.clone()),
        warm_cfg.and_then(|w| w.cache_refresh_script_file.as_deref()),
        loaded.as_ref(),
        "cache_refresh_script",
    )?;

    let cache = match (cache_key, cache_script) {
        (Some(key), Some(script)) => Some(WarmCachePayload {
            cache_key: key,
            refresh_script: script,
            mount_path: args
                .cache_mount_path
                .or_else(|| warm_cfg.and_then(|w| w.cache_mount_path.clone())),
            size_mib: args
                .cache_size_mib
                .or_else(|| warm_cfg.and_then(|w| w.cache_size_mib)),
            timeout_secs: args
                .cache_timeout
                .as_deref()
                .map(parse_ttl_secs)
                .transpose()?,
            force_refresh: args.force_refresh_cache,
        }),
        (Some(_), None) => bail!(
            "--cache-key requires --cache-refresh-script / --cache-refresh-script-file (or [warm].cache_refresh_script in pumice.toml)"
        ),
        (None, Some(_)) => bail!("cache refresh script requires --cache-key"),
        (None, None) => None,
    };

    let client = build_hub_client(&args.target)?;
    let payload = WarmFleetReq {
        spec: WarmSpecPayload {
            oci_image_digest,
            setup_script,
            arch,
            mem_mib,
            vcpu,
        },
        labels,
        host_ids,
        checkpoint_name: args.checkpoint_name,
        setup_timeout_secs,
        force: args.force,
        dry_run: args.dry_run,
        cache,
    };

    let resp: WarmFleetResp = client
        .post_json("/v1/fleet/warm", &payload, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
    } else {
        println!("WarmSpec hash: {}", resp.warm_spec_hash);
        println!("Script SHA256: {}", resp.setup_script_sha256);
        println!(
            "Hosts:         {} matched ({} warmed, {} skipped, {} failed)",
            resp.matched_hosts, resp.warmed_hosts, resp.skipped_hosts, resp.failed_hosts
        );
        if !resp.results.is_empty() {
            println!(
                "{:<18} {:<20} {:<18} {:<20} ERROR",
                "HOST", "C0", "CHECKPOINT", "CACHE"
            );
            for r in &resp.results {
                println!(
                    "{:<18} {:<20} {:<18} {:<20} {}",
                    r.host_id,
                    r.c0_status,
                    r.checkpoint_id.as_deref().unwrap_or("-"),
                    r.cache_status.as_deref().unwrap_or("-"),
                    r.error.as_deref().unwrap_or("-")
                );
            }
        }
    }

    if resp.failed_hosts > 0 {
        Ok(ExitCode::FAILURE)
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn resolve_warm_project_config(args: &WarmArgs) -> Result<Option<LoadedProjectConfig>> {
    match &args.from_config {
        Some(Some(path)) => {
            let loaded = load_project_config_from_path(path)?;
            if loaded.config.warm.is_none() {
                bail!(
                    "`{}` does not define a [warm] section",
                    loaded.path.display()
                );
            }
            Ok(Some(loaded))
        }
        Some(None) => {
            let Some(loaded) = load_project_config(None, false)? else {
                bail!("--from-config requested, but no `pumice.toml` was found");
            };
            if loaded.config.warm.is_none() {
                bail!(
                    "`{}` does not define a [warm] section",
                    loaded.path.display()
                );
            }
            Ok(Some(loaded))
        }
        None if args.oci_image_digest.is_none() => load_project_config(None, false),
        None => Ok(None),
    }
}

fn resolve_script_pair(
    cli_inline: Option<String>,
    cli_file: Option<PathBuf>,
    cfg_inline: Option<String>,
    cfg_file: Option<&std::path::Path>,
    loaded: Option<&LoadedProjectConfig>,
    label: &str,
) -> Result<Option<String>> {
    if cli_inline.is_some() {
        return Ok(cli_inline);
    }
    if let Some(path) = cli_file {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed reading {label} file `{}`", path.display()))?;
        return Ok(Some(raw));
    }
    if cfg_inline.is_some() {
        return Ok(cfg_inline);
    }
    if let (Some(rel), Some(proj)) = (cfg_file, loaded) {
        let abs = proj.resolve_project_path(rel);
        let raw = fs::read_to_string(&abs)
            .with_context(|| format!("failed reading {label} file `{}`", abs.display()))?;
        return Ok(Some(raw));
    }
    Ok(None)
}

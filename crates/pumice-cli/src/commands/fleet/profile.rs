use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::profile::{HUB_SETUP_HINT, ProfileConfig, resolve_config_path};

#[derive(Debug, Args)]
pub struct FleetProfileArgs {
    #[command(subcommand)]
    pub action: FleetProfileAction,
}

#[derive(Debug, Subcommand)]
pub enum FleetProfileAction {
    /// Add or update a named `pumice-hub` profile.
    Add(FleetProfileAddArgs),
    /// Set the active default `pumice-hub` profile.
    Use(FleetProfileUseArgs),
    /// List configured `pumice-hub` profiles (tokens are always redacted).
    #[command(visible_alias = "list")]
    Ls,
    /// Remove a named `pumice-hub` profile.
    #[command(visible_alias = "delete")]
    Rm(FleetProfileRmArgs),
}

#[derive(Debug, Args)]
pub struct FleetProfileAddArgs {
    /// Profile name (`[a-zA-Z0-9._-]`).
    pub name: String,

    /// `pumice-hub` HTTP/HTTPS control plane URL (e.g. `https://hub.example:8444`).
    #[arg(long)]
    pub url: String,

    /// Optional bearer token stored in the local profile file (`0600` permissions).
    #[arg(long)]
    pub token: Option<String>,

    /// Optional custom PEM root CA certificate path for `https://` verification.
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Mark this profile as the active default hub profile immediately.
    #[arg(long = "use")]
    pub set_active: bool,
}

#[derive(Debug, Args)]
pub struct FleetProfileUseArgs {
    /// Hub profile name to set as active.
    pub name: String,
}

#[derive(Debug, Args)]
pub struct FleetProfileRmArgs {
    /// Hub profile name to remove.
    pub name: String,
}

#[derive(Debug, Serialize)]
struct HubProfileView {
    name: String,
    url: String,
    active: bool,
    token_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct HubProfileListView {
    config_path: PathBuf,
    active_hub_profile: Option<String>,
    profiles: Vec<HubProfileView>,
}

#[derive(Debug, Serialize)]
struct HubProfileRemoveView {
    name: String,
    removed: bool,
    was_active: bool,
    config_path: PathBuf,
}

pub fn execute(ctx: &CommandContext, args: FleetProfileArgs) -> Result<ExitCode> {
    match args.action {
        FleetProfileAction::Add(a) => run_add(ctx, a),
        FleetProfileAction::Use(a) => run_use(ctx, a),
        FleetProfileAction::Ls => run_ls(ctx),
        FleetProfileAction::Rm(a) => run_rm(ctx, a),
    }
}

fn run_add(ctx: &CommandContext, args: FleetProfileAddArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.upsert_hub_profile(
        &args.name,
        &args.url,
        args.token,
        args.ca_cert,
        args.set_active,
    )?;
    cfg.save_to_path(&config_path)?;

    let stored = &cfg.hub_profiles[&args.name];
    let active = cfg.active_hub_profile.as_deref() == Some(args.name.as_str());

    if ctx.json {
        print_json(&HubProfileView {
            name: args.name,
            url: stored.url.clone(),
            active,
            token_configured: stored.token.is_some(),
            token: stored.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: stored.ca_cert.clone(),
        })?;
    } else {
        println!(
            "Saved hub profile `{}` -> {} (active: {}, token_configured: {})",
            args.name,
            stored.url,
            active,
            stored.token.is_some()
        );
        println!("Config: {}", config_path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_use(ctx: &CommandContext, args: FleetProfileUseArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.set_active_hub(&args.name)?;
    cfg.save_to_path(&config_path)?;

    let stored = &cfg.hub_profiles[&args.name];
    if ctx.json {
        print_json(&HubProfileView {
            name: args.name,
            url: stored.url.clone(),
            active: true,
            token_configured: stored.token.is_some(),
            token: stored.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: stored.ca_cert.clone(),
        })?;
    } else {
        println!("Active hub profile set to `{}` ({})", args.name, stored.url);
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ls(ctx: &CommandContext) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    let views: Vec<HubProfileView> = cfg
        .hub_profiles
        .iter()
        .map(|(name, profile)| HubProfileView {
            name: name.clone(),
            url: profile.url.clone(),
            active: cfg.active_hub_profile.as_deref() == Some(name.as_str()),
            token_configured: profile.token.is_some(),
            token: profile.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: profile.ca_cert.clone(),
        })
        .collect();

    if ctx.json {
        print_json(&HubProfileListView {
            config_path,
            active_hub_profile: cfg.active_hub_profile,
            profiles: views,
        })?;
        return Ok(ExitCode::SUCCESS);
    }

    if views.is_empty() {
        println!("No hub profiles configured. {HUB_SETUP_HINT}");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<16} {:<6} {:<8} {:<36} CA_CERT",
        "NAME", "ACTIVE", "TOKEN", "URL"
    );
    for p in views {
        let active_str = if p.active { "*" } else { "" };
        let token_str = if p.token_configured { "yes" } else { "no" };
        let ca = p
            .ca_cert
            .as_ref()
            .map_or_else(|| "-".to_owned(), |path| path.display().to_string());
        println!(
            "{:<16} {:<6} {:<8} {:<36} {ca}",
            p.name, active_str, token_str, p.url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rm(ctx: &CommandContext, args: FleetProfileRmArgs) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    let was_active = cfg.remove_hub_profile(&args.name)?;
    cfg.save_to_path(&config_path)?;

    if ctx.json {
        print_json(&HubProfileRemoveView {
            name: args.name,
            removed: true,
            was_active,
            config_path,
        })?;
    } else {
        println!("Removed hub profile `{}`", args.name);
    }
    Ok(ExitCode::SUCCESS)
}

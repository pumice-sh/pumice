//! Remote `pumiced` gateway profile management commands (`pumice remote ...`).

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::profile::{ProfileConfig, ProfileKind, RemoteProfile, resolve_config_path};

#[derive(Debug, Args)]
pub struct RemoteArgs {
    #[command(subcommand)]
    pub action: RemoteAction,
}

#[derive(Debug, Subcommand)]
pub enum RemoteAction {
    /// Add or update a named remote `pumiced` gateway profile.
    Add(RemoteAddArgs),
    /// Set the active default remote profile.
    Use(RemoteUseArgs),
    /// List configured remote profiles (tokens are always redacted).
    #[command(visible_alias = "list")]
    Ls,
    /// Remove a named remote profile.
    #[command(visible_alias = "delete")]
    Rm(RemoteRmArgs),
}

#[derive(Debug, Args)]
pub struct RemoteAddArgs {
    /// Profile name (`[a-zA-Z0-9._-]`).
    pub name: String,

    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `https://kvm-host:8443`).
    #[arg(long)]
    pub url: String,

    /// Optional bearer token stored in the local profile file (`0600` permissions).
    #[arg(long)]
    pub token: Option<String>,

    /// Optional custom PEM root CA certificate path for `https://` verification.
    #[arg(long, value_name = "PATH")]
    pub ca_cert: Option<PathBuf>,

    /// Mark this profile as the active default immediately.
    #[arg(long = "use")]
    pub set_active: bool,
}

#[derive(Debug, Args)]
pub struct RemoteUseArgs {
    /// Profile name to set as active.
    pub name: String,
}

#[derive(Debug, Args)]
pub struct RemoteRmArgs {
    /// Profile name to remove.
    pub name: String,
}

#[derive(Debug, Serialize)]
struct ProfileView {
    name: String,
    url: String,
    active: bool,
    has_token: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_cert: Option<PathBuf>,
}

impl ProfileView {
    fn from_stored(name: String, profile: &RemoteProfile, active: bool) -> Self {
        Self {
            name,
            url: profile.url.clone(),
            active,
            has_token: profile.token.is_some(),
            token: profile.token.as_ref().map(|_| "[REDACTED]"),
            ca_cert: profile.ca_cert.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct ProfileListView {
    config_path: PathBuf,
    active_profile: Option<String>,
    profiles: Vec<ProfileView>,
}

#[derive(Debug, Serialize)]
struct ProfileRemoveView {
    name: String,
    removed: bool,
    was_active: bool,
    config_path: PathBuf,
}

pub(crate) enum ProfileCommand {
    Add {
        name: String,
        url: String,
        token: Option<String>,
        ca_cert: Option<PathBuf>,
        set_active: bool,
    },
    Use {
        name: String,
    },
    Ls,
    Rm {
        name: String,
    },
}

pub async fn execute(ctx: &CommandContext, args: RemoteArgs) -> Result<ExitCode> {
    let command = match args.action {
        RemoteAction::Add(a) => ProfileCommand::Add {
            name: a.name,
            url: a.url,
            token: a.token,
            ca_cert: a.ca_cert,
            set_active: a.set_active,
        },
        RemoteAction::Use(a) => ProfileCommand::Use { name: a.name },
        RemoteAction::Ls => ProfileCommand::Ls,
        RemoteAction::Rm(a) => ProfileCommand::Rm { name: a.name },
    };
    execute_profile_command(ctx, ProfileKind::Remote, command)
}

pub(crate) fn execute_profile_command(
    ctx: &CommandContext,
    kind: ProfileKind,
    command: ProfileCommand,
) -> Result<ExitCode> {
    match command {
        ProfileCommand::Add {
            name,
            url,
            token,
            ca_cert,
            set_active,
        } => run_add(ctx, kind, name, &url, token, ca_cert, set_active),
        ProfileCommand::Use { name } => run_use(ctx, kind, name),
        ProfileCommand::Ls => run_ls(ctx, kind),
        ProfileCommand::Rm { name } => run_rm(ctx, kind, name),
    }
}

fn run_add(
    ctx: &CommandContext,
    kind: ProfileKind,
    name: String,
    url: &str,
    token: Option<String>,
    ca_cert: Option<PathBuf>,
    set_active: bool,
) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.upsert_for_kind(kind, &name, url, token, ca_cert, set_active)?;
    cfg.save_to_path(&config_path)?;

    let (active_name, profiles) = kind.select(&cfg);
    let stored = &profiles[&name];
    let active = active_name == Some(name.as_str());

    if ctx.json {
        print_json(&ProfileView::from_stored(name, stored, active))?;
    } else {
        let active_note = if active { " (active)" } else { "" };
        println!(
            "Saved {} profile `{name}` -> {}{} [{}]",
            kind.label(),
            stored.url,
            active_note,
            config_path.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_use(ctx: &CommandContext, kind: ProfileKind, name: String) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    cfg.set_active_for_kind(kind, &name)?;
    cfg.save_to_path(&config_path)?;

    let (_, profiles) = kind.select(&cfg);
    let stored = &profiles[&name];
    if ctx.json {
        print_json(&ProfileView::from_stored(name, stored, true))?;
    } else {
        println!(
            "Active {} profile set to `{name}` ({})",
            kind.label(),
            stored.url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_ls(ctx: &CommandContext, kind: ProfileKind) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    let (active_name, profiles_map) = kind.select(&cfg);

    if ctx.json {
        let profiles = profiles_map
            .iter()
            .map(|(name, profile)| {
                ProfileView::from_stored(name.clone(), profile, active_name == Some(name.as_str()))
            })
            .collect();
        print_json(&ProfileListView {
            config_path,
            active_profile: active_name.map(str::to_owned),
            profiles,
        })?;
        return Ok(ExitCode::SUCCESS);
    }

    if profiles_map.is_empty() {
        println!("No {} profiles configured.", kind.label());
        println!("{}", kind.setup_hint());
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<6} {:<16} {:<32} {:<12} CA_CERT",
        "ACTIVE", "NAME", "URL", "TOKEN"
    );
    for (name, profile) in profiles_map {
        let active = if active_name == Some(name.as_str()) {
            "*"
        } else {
            "-"
        };
        let token_col = if profile.token.is_some() {
            "[REDACTED]"
        } else {
            "-"
        };
        let ca_col = profile
            .ca_cert
            .as_ref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string());
        println!(
            "{active:<6} {name:<16} {:<32} {token_col:<12} {ca_col}",
            profile.url
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rm(ctx: &CommandContext, kind: ProfileKind, name: String) -> Result<ExitCode> {
    let config_path = resolve_config_path()?;
    let mut cfg = ProfileConfig::load_or_default_from_path(&config_path)?;
    let was_active = cfg.remove_for_kind(kind, &name)?;
    cfg.save_to_path(&config_path)?;

    if ctx.json {
        print_json(&ProfileRemoveView {
            name,
            removed: true,
            was_active,
            config_path,
        })?;
    } else {
        println!("Removed {} profile `{name}`", kind.label());
    }
    Ok(ExitCode::SUCCESS)
}

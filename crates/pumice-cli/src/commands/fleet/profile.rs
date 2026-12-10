use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Subcommand};

use crate::commands::CommandContext;
use crate::commands::remote::{ProfileCommand, execute_profile_command};
use crate::profile::ProfileKind;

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

pub fn execute(ctx: &CommandContext, args: FleetProfileArgs) -> Result<ExitCode> {
    let command = match args.action {
        FleetProfileAction::Add(a) => ProfileCommand::Add {
            name: a.name,
            url: a.url,
            token: a.token,
            ca_cert: a.ca_cert,
            set_active: a.set_active,
        },
        FleetProfileAction::Use(a) => ProfileCommand::Use { name: a.name },
        FleetProfileAction::Ls => ProfileCommand::Ls,
        FleetProfileAction::Rm(a) => ProfileCommand::Rm { name: a.name },
    };
    execute_profile_command(ctx, ProfileKind::Hub, command)
}

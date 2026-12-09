//! CLI command tree and dispatcher for `pumice`.

pub mod cache;
pub mod checkpoint;
pub mod config;
pub mod daemon;
pub mod disk;
pub mod doctor;
pub mod fleet;
pub mod image;
pub mod remote;
pub mod sandbox;
pub mod setup;
pub mod token;
pub mod workspace;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::client::resolve_socket_path;
use crate::mcp::{self, McpArgs};

/// Unified CLI and stdio MCP server for the Pumice microVM sandbox engine.
#[derive(Debug, Parser)]
#[command(name = "pumice", version, about)]
pub struct Cli {
    /// Path to the pumiced Unix domain socket.
    #[arg(long, env = "PUMICE_SOCKET", global = true)]
    pub socket: Option<PathBuf>,

    /// Emit machine-readable JSON (or NDJSON for `sandbox run`).
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage the local `pumiced` daemon lifecycle.
    Daemon(daemon::DaemonArgs),
    /// Install/verify offline assets and check host KVM readiness.
    Setup(setup::SetupArgs),
    /// Run host, KVM, Firecracker, asset, and daemon diagnostics.
    Doctor(doctor::DoctorArgs),
    /// Manage microVM sandboxes.
    Sandbox(sandbox::SandboxArgs),
    /// Manage warm baseline checkpoints.
    Checkpoint(checkpoint::CheckpointArgs),
    /// Import and manage offline OCI images.
    Image(image::ImageArgs),
    /// Manage host-side content-addressed (CAS) workspaces.
    Workspace(workspace::WorkspaceArgs),
    /// Manage persistent CoW workspace disks.
    Disk(disk::DiskArgs),
    /// Manage immutable anti-poisoning CoW cache base volumes.
    Cache(cache::CacheArgs),
    /// Manage saved remote `pumiced` gateway profiles.
    Remote(remote::RemoteArgs),
    /// Manage a multi-host microVM fleet via `pumice-hub`.
    Fleet(fleet::FleetArgs),
    /// Mint, list, and revoke scoped agent tokens on a remote `pumiced` gateway.
    Token(token::TokenArgs),
    /// Run the stdio JSON-RPC 2.0 MCP server.
    Mcp(McpArgs),
    /// Generate a starter `pumice.toml` project config.
    Init(config::InitArgs),
    /// Inspect or validate a `pumice.toml` project config.
    Config(config::ConfigArgs),

    /// Alias for `sandbox create`.
    #[command(hide = true)]
    Create(sandbox::CreateArgs),
    /// Alias for `sandbox ls`.
    #[command(hide = true)]
    Ls(sandbox::LsArgs),
    /// Alias for `sandbox get`.
    #[command(hide = true)]
    Get(sandbox::GetArgs),
    /// Alias for `sandbox run`.
    #[command(hide = true)]
    Run(sandbox::RunArgs),
    /// Alias for `sandbox cp`.
    #[command(hide = true)]
    Cp(sandbox::CpArgs),
    /// Alias for `sandbox rm`.
    #[command(hide = true)]
    Rm(sandbox::RmArgs),
    /// Alias for `sandbox fork`.
    #[command(hide = true)]
    Fork(sandbox::ForkArgs),
    /// Alias for `sandbox rollback`.
    #[command(hide = true)]
    Rollback(sandbox::RollbackArgs),
}

/// Shared execution context passed to command handlers.
#[derive(Debug, Clone)]
pub struct CommandContext {
    pub socket_path: PathBuf,
    pub json: bool,
}

/// Parse a `KEY=VAL` CLI argument.
pub fn parse_key_val(raw: &str) -> Result<(String, String)> {
    let Some((key, val)) = raw.split_once('=') else {
        bail!("expected KEY=VAL format, got '{raw}'");
    };
    if key.is_empty() {
        bail!("key cannot be empty in '{raw}'");
    }
    Ok((key.to_string(), val.to_string()))
}

pub(crate) fn resolve_host_path_string(path: &Path) -> Result<String> {
    if path.is_absolute() {
        return Ok(path.display().to_string());
    }
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    Ok(cwd.join(path).display().to_string())
}

/// Dispatch a parsed CLI invocation to its command handler.
pub async fn dispatch(cli: Cli) -> Result<ExitCode> {
    let ctx = CommandContext {
        socket_path: resolve_socket_path(cli.socket.as_deref()),
        json: cli.json,
    };

    match cli.command {
        Command::Daemon(args) => daemon::execute(&ctx, args).await,
        Command::Setup(args) => setup::execute(&ctx, args).await,
        Command::Doctor(args) => doctor::execute(&ctx, args).await,
        Command::Sandbox(args) => sandbox::execute(&ctx, args).await,
        Command::Checkpoint(args) => checkpoint::execute(&ctx, args).await,
        Command::Image(args) => image::execute(&ctx, args).await,
        Command::Workspace(args) => workspace::execute(&ctx, args).await,
        Command::Disk(args) => disk::execute(&ctx, args).await,
        Command::Cache(args) => cache::execute(&ctx, args).await,
        Command::Remote(args) => remote::execute(&ctx, args).await,
        Command::Fleet(args) => fleet::execute(&ctx, args).await,
        Command::Token(args) => token::execute(&ctx, args).await,
        Command::Mcp(args) => mcp::execute(&ctx, args).await,
        Command::Init(args) => config::execute_init(&ctx, args),
        Command::Config(args) => config::execute_config(&ctx, args),
        Command::Create(args) => sandbox::run_create(&ctx, args).await,
        Command::Ls(args) => sandbox::run_ls(&ctx, args).await,
        Command::Get(args) => sandbox::run_get(&ctx, args).await,
        Command::Run(args) => sandbox::run_exec(&ctx, args).await,
        Command::Cp(args) => sandbox::run_cp(&ctx, args).await,
        Command::Rm(args) => sandbox::run_rm(&ctx, args).await,
        Command::Fork(args) => sandbox::run_fork(&ctx, args).await,
        Command::Rollback(args) => sandbox::run_rollback(&ctx, args).await,
    }
}

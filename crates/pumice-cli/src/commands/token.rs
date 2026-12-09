//! First-class scoped agent token management commands (`pumice token mint|ls|revoke`).

use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

use crate::commands::CommandContext;
use crate::output::print_json;
use crate::profile::{
    ca_cert_value_parser, ignore_empty_env_path, ignore_empty_env_str, require_remote_connection,
};
use crate::remote_http::{DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient};

#[derive(Debug, Args)]
pub struct TokenArgs {
    #[command(subcommand)]
    pub action: TokenAction,
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Mint a new scoped agent bearer token on a remote `pumiced` gateway.
    Mint(TokenMintArgs),
    /// List minted agent tokens (metadata only; secrets are never stored or returned).
    #[command(visible_alias = "list")]
    Ls(TokenLsArgs),
    /// Revoke an active agent token by token ID.
    #[command(visible_alias = "rm", visible_alias = "delete")]
    Revoke(TokenRevokeArgs),
}

#[derive(Debug, Args)]
pub struct RemoteTargetArgs {
    /// Remote `pumiced` HTTP/HTTPS gateway URL (e.g. `https://kvm-host:8443`).
    #[arg(long, env = "PUMICE_REMOTE_URL")]
    pub remote: Option<String>,

    /// Operator bearer token for `/v1/agent-tokens` authentication.
    #[arg(long, env = "PUMICE_REMOTE_TOKEN")]
    pub token: Option<String>,

    /// Custom PEM root CA certificate file for `https://` TLS verification.
    #[arg(long, env = "PUMICE_CA_CERT", value_name = "PATH", value_parser = ca_cert_value_parser())]
    pub ca_cert: Option<PathBuf>,

    /// Named remote profile from `pumice remote` config (defaults to active profile if configured).
    #[arg(long, env = "PUMICE_PROFILE")]
    pub profile: Option<String>,
}

#[derive(Debug, Args)]
pub struct TokenMintArgs {
    #[command(flatten)]
    pub target: RemoteTargetArgs,

    /// Optional sandbox ID scope restriction for this agent token.
    #[arg(long)]
    pub sandbox: Option<String>,

    /// Optional workspace branch scope restriction for this agent token.
    #[arg(long)]
    pub branch: Option<String>,

    /// Optional token lifetime in seconds or duration suffix (`3600`, `30s`, `30m`, `1h`, `2d`, `1w`).
    #[arg(long, value_name = "SECS|DURATION", value_parser = parse_ttl_secs)]
    pub ttl: Option<u64>,
}

#[derive(Debug, Args)]
pub struct TokenLsArgs {
    #[command(flatten)]
    pub target: RemoteTargetArgs,
}

#[derive(Debug, Args)]
pub struct TokenRevokeArgs {
    /// Agent token identifier to revoke (e.g. `agtok-0123456789ab`).
    pub token_id: String,

    #[command(flatten)]
    pub target: RemoteTargetArgs,
}

#[derive(Debug, Clone, Serialize)]
struct MintAgentTokenRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
struct MintAgentTokenResponse {
    token_id: String,
    token: String,
    sandbox_id: Option<String>,
    workspace_branch: Option<String>,
    created_at_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
}

impl fmt::Debug for MintAgentTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintAgentTokenResponse")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .field("sandbox_id", &self.sandbox_id)
            .field("workspace_branch", &self.workspace_branch)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentTokenInfo {
    token_id: String,
    sandbox_id: Option<String>,
    workspace_branch: Option<String>,
    created_at_unix_ms: u64,
    expires_at_unix_ms: Option<u64>,
    expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ListAgentTokensResponse {
    tokens: Vec<AgentTokenInfo>,
}

#[derive(Debug, Clone, Deserialize)]
struct DeletedResponse {
    deleted: bool,
}

#[derive(Debug, Serialize)]
struct TokenRevokeView {
    token_id: String,
    deleted: bool,
}

/// Parse a positive TTL in seconds (`3600`) or human duration (`30s`, `30m`, `1h`, `2d`, `1w`).
///
/// # Errors
/// Returns an error if `raw` is empty, zero, malformed, or overflows `u64`.
pub fn parse_ttl_secs(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("TTL must not be empty");
    }

    let (digits, multiplier) = match trimmed.as_bytes().last().copied() {
        Some(b's' | b'S') => (&trimmed[..trimmed.len() - 1], 1_u64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 60_u64),
        Some(b'h' | b'H') => (&trimmed[..trimmed.len() - 1], 3_600_u64),
        Some(b'd' | b'D') => (&trimmed[..trimmed.len() - 1], 86_400_u64),
        Some(b'w' | b'W') => (&trimmed[..trimmed.len() - 1], 604_800_u64),
        Some(b) if b.is_ascii_digit() => (trimmed, 1_u64),
        _ => bail!("invalid TTL `{raw}` (expected seconds or suffix s/m/h/d/w, e.g. 3600 or 1h)"),
    };

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid TTL `{raw}` (expected positive integer with optional s/m/h/d/w suffix)");
    }

    let value: u64 = digits
        .parse()
        .with_context(|| format!("TTL `{raw}` overflows u64"))?;
    let secs = value
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("TTL `{raw}` overflows u64 seconds"))?;
    if secs == 0 {
        bail!("TTL must be greater than 0 seconds");
    }
    Ok(secs)
}

fn validate_token_id(token_id: &str) -> Result<()> {
    if token_id.is_empty() {
        bail!("token ID must not be empty");
    }
    if token_id == "." || token_id.contains("..") {
        bail!("invalid token ID `{token_id}`");
    }
    if !token_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "invalid token ID `{token_id}`: only ASCII letters, digits, `-`, `_`, and `.` are allowed"
        );
    }
    Ok(())
}

fn build_token_client(target: RemoteTargetArgs) -> Result<RemoteHttpClient> {
    let remote = ignore_empty_env_str(target.remote, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(target.token, "PUMICE_REMOTE_TOKEN");
    let ca_cert = ignore_empty_env_path(target.ca_cert, "PUMICE_CA_CERT");
    let profile = ignore_empty_env_str(target.profile, "PUMICE_PROFILE");
    let conn = require_remote_connection(remote, token, ca_cert, profile)?;
    let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
    if !client.is_loopback() && !client.has_token() {
        bail!(
            "refusing unauthenticated token request to non-loopback host `{}`: pass --token, set PUMICE_REMOTE_TOKEN, or store an operator token in your profile",
            client.authority()
        );
    }
    Ok(client)
}

pub async fn execute(ctx: &CommandContext, args: TokenArgs) -> Result<ExitCode> {
    match args.action {
        TokenAction::Mint(a) => run_mint(ctx, a).await,
        TokenAction::Ls(a) => run_ls(ctx, a).await,
        TokenAction::Revoke(a) => run_revoke(ctx, a).await,
    }
}

async fn run_mint(ctx: &CommandContext, args: TokenMintArgs) -> Result<ExitCode> {
    let client = build_token_client(args.target)?;
    let req = MintAgentTokenRequest {
        sandbox_id: args.sandbox,
        workspace_branch: args.branch,
        ttl_secs: args.ttl,
    };
    let resp: MintAgentTokenResponse = client
        .post_json("/v1/agent-tokens", &req, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
    } else {
        println!("Token ID:  {}", resp.token_id);
        println!("Token:     {}", resp.token);
        println!(
            "Sandbox:   {}",
            resp.sandbox_id.as_deref().unwrap_or("(any)")
        );
        println!(
            "Branch:    {}",
            resp.workspace_branch.as_deref().unwrap_or("(any)")
        );
        match resp.expires_at_unix_ms {
            Some(ms) => println!("Expires:   {ms} (unix ms)"),
            None => println!("Expires:   never"),
        }
        println!();
        println!("Save this token now (it cannot be retrieved later):");
        println!("  export PUMICE_AGENT_TOKEN=\"{}\"", resp.token);
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_ls(ctx: &CommandContext, args: TokenLsArgs) -> Result<ExitCode> {
    let client = build_token_client(args.target)?;
    let resp: ListAgentTokensResponse = client
        .get_json("/v1/agent-tokens", DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&resp)?;
        return Ok(ExitCode::SUCCESS);
    }

    if resp.tokens.is_empty() {
        println!("No agent tokens found.");
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "{:<20} {:<16} {:<20} {:<10} EXPIRES_UNIX_MS",
        "TOKEN_ID", "SANDBOX", "BRANCH", "STATUS"
    );
    for t in &resp.tokens {
        let sandbox = t.sandbox_id.as_deref().unwrap_or("-");
        let branch = t.workspace_branch.as_deref().unwrap_or("-");
        let status = if t.expired { "expired" } else { "active" };
        let expires = t
            .expires_at_unix_ms
            .map_or_else(|| "never".to_owned(), |ms| ms.to_string());
        println!(
            "{:<20} {sandbox:<16} {branch:<20} {status:<10} {expires}",
            t.token_id
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn run_revoke(ctx: &CommandContext, args: TokenRevokeArgs) -> Result<ExitCode> {
    validate_token_id(&args.token_id)?;
    let client = build_token_client(args.target)?;
    let endpoint = format!("/v1/agent-tokens/{}", args.token_id);
    let resp: DeletedResponse = client
        .delete_json(&endpoint, DEFAULT_MAX_RESPONSE_BYTES)
        .await?;

    if ctx.json {
        print_json(&TokenRevokeView {
            token_id: args.token_id,
            deleted: resp.deleted,
        })?;
    } else {
        println!("Revoked agent token `{}`", args.token_id);
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_ttl_durations() {
        assert_eq!(parse_ttl_secs("3600").unwrap(), 3600);
        assert_eq!(parse_ttl_secs("30s").unwrap(), 30);
        assert_eq!(parse_ttl_secs("30S").unwrap(), 30);
        assert_eq!(parse_ttl_secs("30m").unwrap(), 1800);
        assert_eq!(parse_ttl_secs("1h").unwrap(), 3600);
        assert_eq!(parse_ttl_secs("2d").unwrap(), 172_800);
        assert_eq!(parse_ttl_secs("1w").unwrap(), 604_800);
        assert_eq!(parse_ttl_secs(" 15m ").unwrap(), 900);

        for invalid in [
            "",
            "   ",
            "0",
            "0s",
            "0h",
            "-5s",
            "1.5h",
            "h",
            "10x",
            "999999999999999999w",
        ] {
            assert!(
                parse_ttl_secs(invalid).is_err(),
                "expected invalid TTL: {invalid:?}"
            );
        }
    }

    #[test]
    fn validates_token_ids() {
        validate_token_id("agtok-0123456789ab").unwrap();
        for bad in ["", ".", "..", "a/b", "a..b", "a b", "a?x=1"] {
            assert!(
                validate_token_id(bad).is_err(),
                "expected invalid id: {bad:?}"
            );
        }
    }

    #[test]
    fn mint_response_debug_redacts_secret() {
        let resp = MintAgentTokenResponse {
            token_id: "agtok-123".to_owned(),
            token: "pm_ag_supersecret".to_owned(),
            sandbox_id: Some("sb-1".to_owned()),
            workspace_branch: None,
            created_at_unix_ms: 1,
            expires_at_unix_ms: None,
        };
        let dbg = format!("{resp:?}");
        assert!(!dbg.contains("pm_ag_supersecret"));
        assert!(dbg.contains("[REDACTED]"));
    }
}

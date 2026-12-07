//! Fleet-backed `pumice mcp --hub` stdio-to-Hub proxy MCP bridge (`POST /v1/fleet/leases/{id}/proxy/mcp`).
//!
//! Stdout hygiene invariant: ZERO logs, warnings, or banners are written to `stdout` when bridging
//! MCP JSON-RPC traffic. Every diagnostic goes exclusively to `stderr`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncWrite};

use crate::commands::CommandContext;
use crate::commands::fleet::validate_path_segment;
use crate::mcp::{McpConfigArgs, McpServerEntry, emit_mcp_config, serve_remote_io};
use crate::profile::require_hub_connection;
use crate::remote_http::{
    DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient, normalize_bearer_token, validate_remote_url,
};

static MCP_LEASE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Runtime options for `pumice mcp --hub` / `pumice mcp config --hub`.
#[derive(Debug, Clone, Default)]
pub struct HubMcpOptions {
    pub hub_url: Option<String>,
    pub hub_token: Option<String>,
    pub hub_ca_cert: Option<PathBuf>,
    pub hub_profile: Option<String>,
    pub lease_id: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub branch: Option<String>,
    pub cache_key: Option<String>,
    pub cache_mount: Option<String>,
    pub vcpu: Option<u32>,
    pub mem_mib: Option<u64>,
    pub ttl_secs: Option<u64>,
    pub keep_lease: bool,
}

#[derive(Debug, Serialize)]
struct CreateHubMcpLeaseReq {
    idempotency_key: String,
    labels: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_mount_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcpu: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mem_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_secs: Option<u64>,
    access_mode: &'static str,
    allow_exec: bool,
    allow_rollback: bool,
    allow_cas_sync: bool,
    allow_mcp: bool,
}

#[derive(Debug, Deserialize)]
struct HubLeaseRecord {
    lease_id: String,
    state: String,
    host_id: Option<String>,
    sandbox_id: Option<String>,
    access_mode: String,
}

#[derive(Debug, Deserialize)]
struct HubCreateLeaseResp {
    lease: HubLeaseRecord,
    proxy_url: Option<String>,
}

fn validate_lease_creation_flags(opts: &HubMcpOptions) -> Result<()> {
    if opts.lease_id.is_some()
        && (!opts.labels.is_empty()
            || opts.branch.is_some()
            || opts.cache_key.is_some()
            || opts.cache_mount.is_some()
            || opts.vcpu.is_some()
            || opts.mem_mib.is_some()
            || opts.ttl_secs.is_some())
    {
        bail!(
            "--lease-id cannot be combined with lease-creation flags (--label, --branch, --cache-key, --cache-mount, --vcpu, --mem-mib, --ttl)"
        );
    }
    Ok(())
}

fn next_idempotency_key() -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = MCP_LEASE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("mcp-{}-{now_ms}-{seq}", std::process::id())
}

struct PreparedHubMcp {
    hub_client: RemoteHttpClient,
    proxy_client: RemoteHttpClient,
    owned_lease_id: Option<String>,
}

async fn prepare_hub_mcp(opts: &HubMcpOptions) -> Result<PreparedHubMcp> {
    validate_lease_creation_flags(opts)?;

    let conn = require_hub_connection(
        opts.hub_url.clone(),
        opts.hub_token.clone(),
        opts.hub_ca_cert.clone(),
        opts.hub_profile.clone(),
    )?;
    let hub_client =
        RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token.clone(), conn.ca_cert.clone())?;
    if !hub_client.is_loopback() && !hub_client.has_token() {
        bail!(
            "refusing unauthenticated Hub MCP connection to non-loopback host `{}`: pass --hub-token or set PUMICE_HUB_TOKEN",
            hub_client.authority()
        );
    }

    let (proxy_path, owned_lease_id) = if let Some(ref raw_id) = opts.lease_id {
        let lease_id = validate_path_segment("lease_id", raw_id)?.to_owned();
        let rec: HubLeaseRecord = hub_client
            .get_json(
                &format!("/v1/fleet/leases/{lease_id}"),
                DEFAULT_MAX_RESPONSE_BYTES,
            )
            .await
            .with_context(|| format!("inspecting Hub lease `{lease_id}`"))?;
        if rec.state != "RUNNING" {
            bail!(
                "Hub lease `{lease_id}` is in state `{}`, expected `RUNNING`",
                rec.state
            );
        }
        if rec.access_mode == "DIRECT" {
            bail!(
                "Hub lease `{lease_id}` has access_mode `DIRECT`; proxy `/mcp` endpoint is disabled"
            );
        }
        eprintln!(
            "pumice mcp: attached to Hub lease {} (host={}, sandbox={})",
            rec.lease_id,
            rec.host_id.as_deref().unwrap_or("-"),
            rec.sandbox_id.as_deref().unwrap_or("-")
        );
        (format!("/v1/fleet/leases/{lease_id}/proxy"), None)
    } else {
        let req = CreateHubMcpLeaseReq {
            idempotency_key: next_idempotency_key(),
            labels: opts.labels.clone(),
            cache_key: opts.cache_key.clone(),
            cache_mount_path: opts.cache_mount.clone(),
            workspace_branch: opts.branch.clone(),
            vcpu: opts.vcpu,
            mem_mib: opts.mem_mib,
            ttl_secs: opts.ttl_secs,
            access_mode: "PROXY",
            allow_exec: true,
            allow_rollback: true,
            allow_cas_sync: opts.branch.is_some(),
            allow_mcp: true,
        };
        let created: HubCreateLeaseResp = hub_client
            .post_json("/v1/fleet/leases", &req, DEFAULT_MAX_RESPONSE_BYTES)
            .await
            .context("acquiring ephemeral Hub MCP lease")?;
        let proxy_path = created.proxy_url.ok_or_else(|| {
            anyhow::anyhow!(
                "Hub lease `{}` did not return a proxy_url",
                created.lease.lease_id
            )
        })?;
        let lid = created.lease.lease_id.clone();
        eprintln!(
            "pumice mcp: acquired ephemeral Hub lease {lid} (host={}, sandbox={})",
            created.lease.host_id.as_deref().unwrap_or("-"),
            created.lease.sandbox_id.as_deref().unwrap_or("-")
        );
        (proxy_path, (!opts.keep_lease).then_some(lid))
    };

    let proxy_base = format!(
        "{}/{}",
        conn.url.trim_end_matches('/'),
        proxy_path.trim_start_matches('/')
    );
    let proxy_client = RemoteHttpClient::new_with_ca_cert(&proxy_base, conn.token, conn.ca_cert)?;
    Ok(PreparedHubMcp {
        hub_client,
        proxy_client,
        owned_lease_id,
    })
}

async fn release_owned_lease(hub_client: &RemoteHttpClient, lease_id: Option<&str>) {
    let Some(lid) = lease_id else {
        return;
    };
    match tokio::time::timeout(
        Duration::from_secs(10),
        hub_client.delete_json::<serde_json::Value>(
            &format!("/v1/fleet/leases/{lid}"),
            DEFAULT_MAX_RESPONSE_BYTES,
        ),
    )
    .await
    {
        Ok(Ok(_)) => eprintln!("pumice mcp: released Hub lease {lid}"),
        Ok(Err(err)) => {
            eprintln!("pumice mcp: warning: failed to release Hub lease {lid}: {err:#}");
        }
        Err(_) => eprintln!("pumice mcp: warning: timed out releasing Hub lease {lid}"),
    }
}

/// Bridge stdio JSON-RPC frames to a `pumice-hub` leased sandbox `/mcp` proxy endpoint.
///
/// Acquires an ephemeral `PROXY` lease (`allow_mcp = true`) when `opts.lease_id` is omitted and
/// releases it upon completion unless `opts.keep_lease` is `true`.
///
/// # Errors
/// Returns an error if Hub config/connection fails, lease acquisition or inspection fails, or
/// JSON-RPC I/O fails.
pub async fn serve_hub_mcp_io<R, W>(opts: HubMcpOptions, reader: R, writer: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_hub_mcp(&opts).await?;
    let bridge_res = serve_remote_io(&prepared.proxy_client, reader, writer).await;
    release_owned_lease(&prepared.hub_client, prepared.owned_lease_id.as_deref()).await;
    bridge_res
}

/// CLI entrypoint for `pumice mcp --hub` supporting graceful Ctrl-C lease cleanup.
///
/// # Errors
/// Propagates Hub lease acquisition, bridge, or signal setup errors.
pub async fn execute_hub_mcp<R, W>(opts: HubMcpOptions, reader: R, writer: W) -> Result<ExitCode>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let prepared = prepare_hub_mcp(&opts).await?;
    let bridge_res = tokio::select! {
        res = serve_remote_io(&prepared.proxy_client, reader, writer) => res,
        sig = tokio::signal::ctrl_c() => {
            if let Err(err) = sig {
                eprintln!("pumice mcp: signal handler error: {err}");
            }
            Ok(())
        }
    };
    release_owned_lease(&prepared.hub_client, prepared.owned_lease_id.as_deref()).await;
    bridge_res?;
    Ok(ExitCode::SUCCESS)
}

/// Generate client MCP configuration snippet targeting `pumice mcp --hub`.
///
/// # Errors
/// Returns an error if Hub configuration resolution fails or `--inline-token` lacks a token.
pub fn execute_hub_mcp_config(
    ctx: &CommandContext,
    args: &McpConfigArgs,
    opts: &HubMcpOptions,
) -> Result<ExitCode> {
    validate_lease_creation_flags(opts)?;
    let conn = require_hub_connection(
        opts.hub_url.clone(),
        opts.hub_token.clone(),
        opts.hub_ca_cert.clone(),
        opts.hub_profile.clone(),
    )?;
    let url = conn.url.trim().to_owned();
    validate_remote_url(&url)?;

    let token_value = if args.inline_token {
        let raw = normalize_bearer_token(conn.token)?.ok_or_else(|| {
            anyhow::anyhow!(
                "--inline-token requires a Hub bearer token (pass --hub-token, set PUMICE_HUB_TOKEN, or store a token in the Hub profile)"
            )
        })?;
        eprintln!(
            "warning: --inline-token embedded a plaintext Hub token in generated MCP config; prefer env var reference `${{PUMICE_HUB_TOKEN}}` instead"
        );
        raw
    } else {
        "${PUMICE_HUB_TOKEN}".to_owned()
    };

    let mut mcp_args = vec!["mcp".to_owned(), "--hub".to_owned(), url];
    if let Some(ref ca) = conn.ca_cert {
        mcp_args.push("--hub-ca-cert".to_owned());
        mcp_args.push(ca.display().to_string());
    }
    if let Some(ref lid) = opts.lease_id {
        mcp_args.push("--lease-id".to_owned());
        mcp_args.push(lid.clone());
    }
    for (k, v) in &opts.labels {
        mcp_args.push("--label".to_owned());
        mcp_args.push(format!("{k}={v}"));
    }
    if let Some(ref branch) = opts.branch {
        mcp_args.push("--branch".to_owned());
        mcp_args.push(branch.clone());
    }
    if let Some(ref ck) = opts.cache_key {
        mcp_args.push("--cache-key".to_owned());
        mcp_args.push(ck.clone());
    }
    if let Some(ref cm) = opts.cache_mount {
        mcp_args.push("--cache-mount".to_owned());
        mcp_args.push(cm.clone());
    }
    if let Some(vcpu) = opts.vcpu {
        mcp_args.push("--vcpu".to_owned());
        mcp_args.push(vcpu.to_string());
    }
    if let Some(mem) = opts.mem_mib {
        mcp_args.push("--mem-mib".to_owned());
        mcp_args.push(mem.to_string());
    }
    if let Some(ttl) = opts.ttl_secs {
        mcp_args.push("--ttl".to_owned());
        mcp_args.push(ttl.to_string());
    }
    if opts.keep_lease {
        mcp_args.push("--keep-lease".to_owned());
    }

    let mut env = BTreeMap::new();
    env.insert("PUMICE_HUB_TOKEN", token_value);
    let entry = McpServerEntry {
        command: "pumice",
        args: mcp_args,
        env,
    };
    emit_mcp_config(ctx, args, &entry)
}

//! Immutable anti-poisoning CoW cache base commands (`pumice cache ...`).

use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use pumice_proto::v1::{
    CacheBaseInfo, DeleteCacheBaseRequest, ListCacheBasesRequest, PromoteCacheBaseRequest,
};
use serde::{Deserialize, Serialize};

use crate::client::connect_uds;
use crate::commands::CommandContext;
use crate::commands::fleet::validate_path_segment;
use crate::commands::token::RemoteTargetArgs;
use crate::output::{format_byte_size, print_json};
use crate::profile::{ignore_empty_env_path, ignore_empty_env_str, require_remote_connection};
use crate::remote_http::{DEFAULT_MAX_RESPONSE_BYTES, RemoteHttpClient};

#[derive(Debug, Args)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub action: CacheAction,
}

#[derive(Debug, Subcommand)]
pub enum CacheAction {
    /// Promote a detached (or RO) persistent disk into an immutable `0o444` cache base.
    Promote(PromoteCacheArgs),
    /// List immutable `0o444` CoW cache base volumes.
    Ls,
    /// Delete an immutable `0o444` CoW cache base volume.
    Rm(RmCacheArgs),
    /// Hydrate an immutable CoW cache base from the daemon's configured S3/R2 artifact store.
    Hydrate(CacheRemoteArgs),
    /// Publish a local immutable CoW cache base to the daemon's configured S3/R2 artifact store.
    Publish(CacheRemoteArgs),
}

#[derive(Debug, Args)]
pub struct PromoteCacheArgs {
    /// Source persistent disk identifier (`pumice disk ls`).
    pub source_disk_id: String,
    /// Destination cache base key (used with `pumice sandbox create --cache <KEY>`).
    pub cache_key: String,
}

#[derive(Debug, Args)]
pub struct RmCacheArgs {
    /// Cache base key to remove.
    pub cache_key: String,
}

#[derive(Debug, Args)]
pub struct CacheRemoteArgs {
    /// Cache base key to hydrate or publish.
    pub cache_key: String,

    #[command(flatten)]
    pub target: RemoteTargetArgs,
}

#[derive(Debug, Deserialize, Serialize)]
struct HydrateCacheResp {
    cache_key: String,
    status: String,
    cache: Option<RemoteCacheInfo>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RemoteCacheInfo {
    key: String,
    digest_sha256: String,
    logical_bytes: u64,
    allocated_bytes: u64,
    block_size: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct PublishCacheResp {
    cache_key: String,
    sha256: String,
    logical_bytes: u64,
    compressed_bytes: u64,
    updated_at_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct CacheBaseView {
    key: String,
    digest_sha256: String,
    logical_bytes: u64,
    allocated_bytes: u64,
    block_size: u64,
}

impl From<&CacheBaseInfo> for CacheBaseView {
    fn from(info: &CacheBaseInfo) -> Self {
        Self {
            key: info.key.clone(),
            digest_sha256: info.digest_sha256.clone(),
            logical_bytes: info.logical_bytes,
            allocated_bytes: info.allocated_bytes,
            block_size: info.block_size,
        }
    }
}

fn build_cache_remote_client(target: RemoteTargetArgs) -> Result<RemoteHttpClient> {
    let remote = ignore_empty_env_str(target.remote, "PUMICE_REMOTE_URL");
    let token = ignore_empty_env_str(target.token, "PUMICE_REMOTE_TOKEN");
    let ca_cert = ignore_empty_env_path(target.ca_cert, "PUMICE_CA_CERT");
    let profile = ignore_empty_env_str(target.profile, "PUMICE_PROFILE");
    let conn = require_remote_connection(remote, token, ca_cert, profile)?;
    let client = RemoteHttpClient::new_with_ca_cert(&conn.url, conn.token, conn.ca_cert)?;
    if !client.is_loopback() && !client.has_token() {
        bail!(
            "refusing unauthenticated cache request to non-loopback host `{}`: pass --token, set PUMICE_REMOTE_TOKEN, or store an operator token in your profile",
            client.authority()
        );
    }
    Ok(client)
}

pub async fn execute(ctx: &CommandContext, args: CacheArgs) -> Result<ExitCode> {
    match args.action {
        CacheAction::Promote(a) => {
            let mut client = connect_uds(&ctx.socket_path).await?;
            let resp = client
                .promote_cache_base(PromoteCacheBaseRequest {
                    source_disk_id: a.source_disk_id,
                    cache_key: a.cache_key,
                })
                .await
                .context("PromoteCacheBase RPC failed")?
                .into_inner();
            let cache = resp
                .cache
                .context("PromoteCacheBase response omitted cache metadata")?;
            if ctx.json {
                print_json(&serde_json::json!({ "cache": CacheBaseView::from(&cache) }))?;
            } else {
                println!(
                    "Promoted cache base {} ({}, sha256:{})",
                    cache.key,
                    format_byte_size(cache.logical_bytes),
                    &cache.digest_sha256[..cache.digest_sha256.len().min(12)]
                );
            }
        }
        CacheAction::Ls => {
            let mut client = connect_uds(&ctx.socket_path).await?;
            let resp = client
                .list_cache_bases(ListCacheBasesRequest {})
                .await
                .context("ListCacheBases RPC failed")?
                .into_inner();
            if ctx.json {
                let views: Vec<CacheBaseView> =
                    resp.caches.iter().map(CacheBaseView::from).collect();
                print_json(&serde_json::json!({ "caches": views }))?;
            } else if resp.caches.is_empty() {
                println!("No cache base volumes found.");
            } else {
                println!("{:<24} {:<10} {:<10} SHA256", "KEY", "LOGICAL", "ALLOCATED");
                for c in &resp.caches {
                    println!(
                        "{:<24} {:<10} {:<10} {}",
                        c.key,
                        format_byte_size(c.logical_bytes),
                        format_byte_size(c.allocated_bytes),
                        c.digest_sha256
                    );
                }
            }
        }
        CacheAction::Rm(a) => {
            let mut client = connect_uds(&ctx.socket_path).await?;
            let resp = client
                .delete_cache_base(DeleteCacheBaseRequest {
                    cache_key: a.cache_key,
                })
                .await
                .context("DeleteCacheBase RPC failed")?
                .into_inner();
            if ctx.json {
                print_json(&serde_json::json!({
                    "cache_key": resp.cache_key,
                    "deleted": resp.deleted,
                }))?;
            } else {
                println!("Deleted cache base {}", resp.cache_key);
            }
        }
        CacheAction::Hydrate(a) => {
            let key = validate_path_segment("cache key", &a.cache_key)?;
            let client = build_cache_remote_client(a.target)?;
            let resp: HydrateCacheResp = client
                .post_empty_json(
                    &format!("/v1/caches/{key}/hydrate"),
                    DEFAULT_MAX_RESPONSE_BYTES,
                )
                .await?;
            if ctx.json {
                print_json(&resp)?;
            } else {
                println!("Cache {} hydrate status: {}", resp.cache_key, resp.status);
            }
        }
        CacheAction::Publish(a) => {
            let key = validate_path_segment("cache key", &a.cache_key)?;
            let client = build_cache_remote_client(a.target)?;
            let resp: PublishCacheResp = client
                .post_empty_json(
                    &format!("/v1/caches/{key}/publish"),
                    DEFAULT_MAX_RESPONSE_BYTES,
                )
                .await?;
            if ctx.json {
                print_json(&resp)?;
            } else {
                println!(
                    "Published cache {} ({} -> {}, sha256:{})",
                    resp.cache_key,
                    format_byte_size(resp.logical_bytes),
                    format_byte_size(resp.compressed_bytes),
                    &resp.sha256[..resp.sha256.len().min(12)]
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

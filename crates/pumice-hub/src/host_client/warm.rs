use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::store::HostRecord;

use super::{HostHttpClient, MAX_CONTROL_RESPONSE_BYTES};

/// Request sent to `pumiced` `POST /v1/sandboxes/{id}/run`.
#[derive(Debug, Clone, Serialize)]
pub struct HostRunCommandReq {
    pub argv: Vec<String>,
    pub timeout_ms: u64,
}

/// Response decoded from `pumiced` `POST /v1/sandboxes/{id}/run`.
#[derive(Debug, Clone, Deserialize)]
pub struct HostRunCommandResp {
    pub exit_code: i32,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub error_message: String,
}

#[derive(Debug, Serialize)]
struct CreateCheckpointReq {
    name: String,
    labels: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct CreateCheckpointResp {
    checkpoint: CheckpointSummary,
}

#[derive(Debug, Deserialize)]
struct CheckpointSummary {
    id: String,
}

#[derive(Debug, Serialize)]
struct CreateDiskReq<'a> {
    id: &'a str,
    size_bytes: u64,
    label: &'a str,
}

/// Response decoded from `pumiced` `POST /v1/caches/{key}/hydrate`.
#[derive(Debug, Clone, Deserialize)]
pub struct HostHydrateCacheResp {
    pub cache_key: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
struct PromoteCacheReq<'a> {
    source_disk_id: &'a str,
    cache_key: &'a str,
}

impl HostHttpClient {
    /// Execute a command inside a host sandbox (`POST /v1/sandboxes/{id}/run`).
    ///
    /// # Errors
    /// Returns an error if HTTP transport fails or returns a non-2xx status.
    pub async fn run_command(
        &self,
        host: &HostRecord,
        sandbox_id: &str,
        argv: Vec<String>,
        timeout_ms: u64,
    ) -> Result<HostRunCommandResp> {
        let body = serde_json::to_vec(&HostRunCommandReq { argv, timeout_ms })?;
        let http_timeout = Duration::from_millis(timeout_ms.saturating_add(30_000));
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                &format!("/v1/sandboxes/{sandbox_id}/run"),
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                http_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/sandboxes/{sandbox_id}/run on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        serde_json::from_slice(&resp.body)
            .with_context(|| format!("decode run response from `{}`", host.host_id))
    }

    /// Capture a checkpoint on a host sandbox (`POST /v1/sandboxes/{id}/checkpoints`).
    ///
    /// # Errors
    /// Returns an error if HTTP transport or JSON decoding fails.
    pub async fn create_checkpoint(
        &self,
        host: &HostRecord,
        sandbox_id: &str,
        name: String,
        labels: BTreeMap<String, String>,
    ) -> Result<String> {
        let body = serde_json::to_vec(&CreateCheckpointReq { name, labels })?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                &format!("/v1/sandboxes/{sandbox_id}/checkpoints"),
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/sandboxes/{sandbox_id}/checkpoints on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        let parsed: CreateCheckpointResp = serde_json::from_slice(&resp.body)
            .with_context(|| format!("decode checkpoint response from `{}`", host.host_id))?;
        Ok(parsed.checkpoint.id)
    }

    /// Create a temporary persistent staging disk on `host` (`POST /v1/disks`).
    ///
    /// # Errors
    /// Returns an error if creation fails.
    pub async fn create_disk(
        &self,
        host: &HostRecord,
        disk_id: &str,
        size_bytes: u64,
        label: &str,
    ) -> Result<()> {
        let body = serde_json::to_vec(&CreateDiskReq {
            id: disk_id,
            size_bytes,
            label,
        })?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                "/v1/disks",
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/disks `{disk_id}` on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }

    /// Delete a staging disk (`DELETE /v1/disks/{id}`), tolerating `404`.
    ///
    /// # Errors
    /// Returns an error if deletion fails with a non-404 status.
    pub async fn delete_disk(&self, host: &HostRecord, disk_id: &str) -> Result<()> {
        let resp = self
            .send_to_host(
                host,
                Method::DELETE,
                &format!("/v1/disks/{disk_id}"),
                None,
                None,
                None,
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
            bail!(
                "DELETE /v1/disks/{disk_id} on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }

    /// Promote a staging disk into an immutable `0o444` cache base (`POST /v1/caches`).
    ///
    /// # Errors
    /// Returns an error if promotion fails.
    pub async fn promote_cache_base(
        &self,
        host: &HostRecord,
        source_disk_id: &str,
        cache_key: &str,
    ) -> Result<()> {
        let body = serde_json::to_vec(&PromoteCacheReq {
            source_disk_id,
            cache_key,
        })?;
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                "/v1/caches",
                None,
                Some("application/json"),
                Some(Bytes::from(body)),
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/caches `{cache_key}` on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }

    /// Delete an immutable cache base (`DELETE /v1/caches/{key}`), tolerating `404`.
    ///
    /// # Errors
    /// Returns an error if deletion fails with a non-404 status.
    pub async fn delete_cache_base(&self, host: &HostRecord, cache_key: &str) -> Result<()> {
        let resp = self
            .send_to_host(
                host,
                Method::DELETE,
                &format!("/v1/caches/{cache_key}"),
                None,
                None,
                None,
                self.request_timeout,
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() && resp.status != StatusCode::NOT_FOUND {
            bail!(
                "DELETE /v1/caches/{cache_key} on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }

    /// Ask a cold host to hydrate `cache_key` lazily from its S3/R2 artifact store
    /// (`POST /v1/caches/{key}/hydrate`).
    ///
    /// # Errors
    /// Returns an error if HTTP/tunnel transport fails or the host returns a non-2xx status.
    pub async fn hydrate_cache_base(
        &self,
        host: &HostRecord,
        cache_key: &str,
    ) -> Result<HostHydrateCacheResp> {
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                &format!("/v1/caches/{cache_key}/hydrate"),
                None,
                None,
                None,
                Duration::from_secs(600),
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/caches/{cache_key}/hydrate on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        serde_json::from_slice(&resp.body).with_context(|| {
            format!(
                "decoding POST /v1/caches/{cache_key}/hydrate response from `{}`",
                host.host_id
            )
        })
    }

    /// Ask a host to compress and publish `cache_key` to its S3/R2 artifact store
    /// (`POST /v1/caches/{key}/publish`).
    ///
    /// # Errors
    /// Returns an error if HTTP/tunnel transport fails or the host returns a non-2xx status.
    pub async fn publish_cache_base(&self, host: &HostRecord, cache_key: &str) -> Result<()> {
        let resp = self
            .send_to_host(
                host,
                Method::POST,
                &format!("/v1/caches/{cache_key}/publish"),
                None,
                None,
                None,
                Duration::from_secs(600),
                MAX_CONTROL_RESPONSE_BYTES,
            )
            .await?;
        if !resp.status.is_success() {
            bail!(
                "POST /v1/caches/{cache_key}/publish on `{}` failed with HTTP {}: {}",
                host.host_id,
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        Ok(())
    }
}

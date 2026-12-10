//! Shared HTTP wire DTOs exchanged between `pumiced` and `pumice-hub`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Default TTL (15 minutes) used when `POST /v1/lease-tokens` omits `ttl_secs`.
pub const DEFAULT_LEASE_TOKEN_TTL_SECS: u64 = 900;

const fn default_lease_ttl_secs() -> u64 {
    DEFAULT_LEASE_TOKEN_TTL_SECS
}

/// Warm checkpoint summary returned inside [`NodeStatusResponse`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmCheckpointSummary {
    pub checkpoint_id: String,
    pub warm_spec_hash: String,
}

/// Typed `GET /v1/node/status` telemetry payload exchanged between `pumiced` and `pumice-hub`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStatusResponse {
    pub node_id: String,
    #[serde(default)]
    pub daemon_version: String,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub kvm_available: bool,
    pub assets_valid: bool,
    #[serde(default)]
    pub rootfs_fs_mode: String,
    pub ficlone_supported: bool,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    #[serde(default)]
    pub warm_checkpoints: Vec<WarmCheckpointSummary>,
    #[serde(default)]
    pub cache_keys: Vec<String>,
    #[serde(default)]
    pub artifact_store_configured: bool,
}

/// Persistent or cache disk attachment included in [`CreateHostSandboxReq`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostSandboxDiskReq {
    pub disk_id: String,
    pub mount_path: String,
    pub read_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_key: Option<String>,
}

/// Network egress policy included in [`CreateHostSandboxReq`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostSandboxNetworkReq {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny_connect: bool,
}

/// Request sent to `pumiced` `POST /v1/sandboxes` or `POST /v1/checkpoints/{id}/fork`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateHostSandboxReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_size_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<HostSandboxNetworkReq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<HostSandboxDiskReq>,
}

/// Request payload for `POST /v1/lease-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintHostLeaseTokenReq {
    pub lease_id: String,
    pub sandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_branch: Option<String>,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default)]
    pub allow_rollback: bool,
    #[serde(default)]
    pub allow_cas_sync: bool,
    #[serde(default)]
    pub allow_mcp: bool,
    #[serde(default = "default_lease_ttl_secs")]
    pub ttl_secs: u64,
}

/// Minted host lease token response decoded from `pumiced` `POST /v1/lease-tokens`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MintHostLeaseTokenResp {
    pub token_id: String,
    pub token: String,
}

impl fmt::Debug for MintHostLeaseTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintHostLeaseTokenResp")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_host_lease_token_resp_debug_redacts_token() {
        let resp = MintHostLeaseTokenResp {
            token_id: "lstok-123".to_owned(),
            token: "pm_ls_super_secret".to_owned(),
        };
        let rendered = format!("{resp:?}");
        assert!(!rendered.contains("pm_ls_super_secret"));
        assert!(rendered.contains("[REDACTED]"));
    }
}

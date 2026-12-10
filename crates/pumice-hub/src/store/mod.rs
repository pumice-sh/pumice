//! Storage abstraction (`FleetStore`) and domain persistence records for `pumice-hub`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::state::{AccessMode, ApiRole, CacheMode, HostState, LeaseState};

pub mod sqlite;

/// Default single-tenant organization ID reserved for future multi-tenant expansion.
pub const DEFAULT_ORG_ID: &str = "default";

/// Persistent store errors mapped to clean HTTP status codes.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid state transition: {0}")]
    InvalidTransition(String),
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("store backend error: {0}")]
    Backend(String),
}

/// Result alias for [`FleetStore`] operations.
pub type StoreResult<T> = std::result::Result<T, StoreError>;

/// Artifact category stored per host in `host_artifacts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArtifactKind {
    WarmC0,
    CacheKey,
}

impl ArtifactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarmC0 => "warm_c0",
            Self::CacheKey => "cache_key",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "warm_c0" => Some(Self::WarmC0),
            "cache_key" => Some(Self::CacheKey),
            _ => None,
        }
    }
}

/// Artifact entry reported by a host in `/v1/node/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostArtifact {
    pub kind: ArtifactKind,
    pub artifact_key: String,
    pub checkpoint_id: Option<String>,
}

/// Enrolled host configuration and latest heartbeat telemetry.
#[derive(Clone)]
pub struct HostRecord {
    pub host_id: String,
    pub org_id: String,
    pub endpoint_url: String,
    pub auth_token_ref: String,
    pub ca_cert_pem: Option<String>,
    pub state: HostState,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    pub ficlone_supported: bool,
    pub last_heartbeat_ms: Option<u64>,
    pub created_at_ms: u64,
}

impl fmt::Debug for HostRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostRecord")
            .field("host_id", &self.host_id)
            .field("org_id", &self.org_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("auth_token_ref", &"[REDACTED]")
            .field("state", &self.state)
            .field("arch", &self.arch)
            .field("labels", &self.labels)
            .field("mem_available_mib", &self.mem_available_mib)
            .field("max_sandboxes", &self.max_sandboxes)
            .finish()
    }
}

/// Parameters for enrolling a new `pumiced` host.
#[derive(Clone)]
pub struct NewHostRecord {
    pub host_id: String,
    pub org_id: String,
    pub endpoint_url: String,
    pub auth_token_ref: String,
    pub ca_cert_pem: Option<String>,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub max_sandboxes: u32,
    pub mem_reserve_mib: u64,
}

impl fmt::Debug for NewHostRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewHostRecord")
            .field("host_id", &self.host_id)
            .field("org_id", &self.org_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("auth_token_ref", &"[REDACTED]")
            .field("arch", &self.arch)
            .finish()
    }
}

/// Telemetry update applied when `/v1/node/status` succeeds.
#[derive(Debug, Clone)]
pub struct HostHeartbeatUpdate {
    pub host_id: String,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    pub ficlone_supported: bool,
    pub artifacts: Vec<HostArtifact>,
    pub ready_for_work: bool,
    pub observed_at_ms: u64,
}

/// Persisted compute lease record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub org_id: String,
    pub idempotency_key: String,
    pub state: LeaseState,
    pub principal_kind: String,
    pub owner_subject: String,
    pub owner_kind: String,
    pub repo: Option<String>,
    pub pr_number: Option<u64>,
    pub host_id: Option<String>,
    pub sandbox_id: Option<String>,
    pub workspace_branch: Option<String>,
    pub host_token_id: Option<String>,
    pub access_mode: AccessMode,
    pub cache_mode: CacheMode,
    pub mem_mib: u64,
    pub vcpu: u32,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// New `PENDING` lease creation request passed into [`FleetStore::create_or_get_lease_with_quota`].
#[derive(Debug, Clone)]
pub struct NewLeaseRecord {
    pub lease_id: String,
    pub org_id: String,
    pub idempotency_key: String,
    pub principal_kind: String,
    pub owner_subject: String,
    pub owner_kind: String,
    pub repo: Option<String>,
    pub pr_number: Option<u64>,
    pub workspace_branch: Option<String>,
    pub access_mode: AccessMode,
    pub cache_mode: CacheMode,
    pub mem_mib: u64,
    pub vcpu: u32,
    pub ttl_secs: u64,
    pub expires_at_ms: u64,
    pub max_concurrent_per_repo: Option<u32>,
    pub max_concurrent_per_pr: Option<u32>,
}

/// Persisted static hub API token metadata + SHA-256 hash.
#[derive(Clone)]
pub struct ApiTokenRecord {
    pub token_id: String,
    pub org_id: String,
    pub name: String,
    pub role: ApiRole,
    pub token_sha256: [u8; 32],
    pub allowed_tiers: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

impl fmt::Debug for ApiTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiTokenRecord")
            .field("token_id", &self.token_id)
            .field("org_id", &self.org_id)
            .field("name", &self.name)
            .field("role", &self.role)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("revoked_at_ms", &self.revoked_at_ms)
            .finish()
    }
}

/// Declarative GitHub OIDC policy rule persisted in SQLite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcPolicyRecord {
    pub policy_id: String,
    pub org_id: String,
    pub name: String,
    pub issuer: String,
    pub audience: String,
    pub repo_pattern: String,
    pub events: Vec<String>,
    pub ref_pattern: Option<String>,
    pub workflow_ref_pattern: Option<String>,
    pub target_tier: String,
    pub egress_profile: String,
    pub cache_mode: CacheMode,
    pub max_concurrent_per_repo: u32,
    pub max_concurrent_per_pr: u32,
    pub max_lease_ttl_secs: u64,
    pub max_vcpu: u32,
    pub max_mem_mib: u64,
    pub enabled: bool,
    pub created_at_ms: u64,
}

/// Current Unix epoch timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Abstract control-plane persistence boundary (SQLite WAL in MVP; Postgres-ready).
pub trait FleetStore: fmt::Debug + Send + Sync + 'static {
    fn enroll_host(&self, host: NewHostRecord) -> StoreResult<HostRecord>;
    fn get_host(&self, host_id: &str) -> StoreResult<HostRecord>;
    fn list_hosts(&self, org_id: Option<&str>) -> StoreResult<Vec<HostRecord>>;
    fn delete_host(&self, host_id: &str) -> StoreResult<()>;
    fn transition_host_state(
        &self,
        host_id: &str,
        expected: HostState,
        next: HostState,
    ) -> StoreResult<HostRecord>;
    fn record_heartbeat(&self, update: HostHeartbeatUpdate) -> StoreResult<HostRecord>;
    fn mark_stale_hosts_offline(&self, cutoff_ms: u64) -> StoreResult<usize>;
    fn list_host_artifacts(&self, host_id: &str) -> StoreResult<Vec<HostArtifact>>;
    fn list_all_host_artifacts(&self) -> StoreResult<BTreeMap<String, Vec<HostArtifact>>>;

    fn create_or_get_lease_with_quota(
        &self,
        req: NewLeaseRecord,
    ) -> StoreResult<(LeaseRecord, bool)>;
    fn get_lease(&self, lease_id: &str) -> StoreResult<LeaseRecord>;
    fn list_leases(&self, org_id: Option<&str>) -> StoreResult<Vec<LeaseRecord>>;
    fn place_lease(&self, lease_id: &str, host_id: &str, mem_mib: u64) -> StoreResult<LeaseRecord>;
    fn mark_lease_running(
        &self,
        lease_id: &str,
        sandbox_id: &str,
        host_token_id: &str,
    ) -> StoreResult<LeaseRecord>;
    fn transition_lease_state(
        &self,
        lease_id: &str,
        expected: LeaseState,
        next: LeaseState,
    ) -> StoreResult<LeaseRecord>;
    fn list_expired_active_leases(&self, now_ms: u64) -> StoreResult<Vec<LeaseRecord>>;
    fn list_placed_lease_loads(&self) -> StoreResult<BTreeMap<String, (u32, u64)>>;

    fn insert_api_token(&self, token: ApiTokenRecord) -> StoreResult<()>;
    fn find_api_token_by_sha256(&self, digest: &[u8; 32]) -> StoreResult<Option<ApiTokenRecord>>;
    fn list_api_tokens(&self, org_id: Option<&str>) -> StoreResult<Vec<ApiTokenRecord>>;
    fn revoke_api_token(
        &self,
        org_id: &str,
        token_id: &str,
        revoked_at_ms: u64,
    ) -> StoreResult<bool>;

    fn insert_oidc_policy(&self, policy: OidcPolicyRecord) -> StoreResult<OidcPolicyRecord>;
    fn list_oidc_policies(&self, org_id: Option<&str>) -> StoreResult<Vec<OidcPolicyRecord>>;
    fn delete_oidc_policy(&self, org_id: &str, policy_id: &str) -> StoreResult<bool>;
}

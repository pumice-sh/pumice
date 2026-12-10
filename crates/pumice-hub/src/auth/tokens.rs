//! Static Org/API bearer token generation and constant-time SHA-256 verification.

use std::fmt;

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::state::ApiRole;
use crate::store::{ApiTokenRecord, DEFAULT_ORG_ID, FleetStore, StoreResult, now_unix_ms};

use super::HubPrincipal;

/// Newly minted static hub API token (plaintext exposed once).
#[derive(Clone, PartialEq, Eq)]
pub struct MintedApiToken {
    pub token_id: String,
    pub token: String,
    pub org_id: String,
    pub name: String,
    pub role: ApiRole,
    pub allowed_tiers: Vec<String>,
    pub expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

impl fmt::Debug for MintedApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedApiToken")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .field("org_id", &self.org_id)
            .field("role", &self.role)
            .finish()
    }
}

/// Compute SHA-256 digest of a raw bearer token.
#[must_use]
pub fn token_sha256(raw: &str) -> [u8; 32] {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time digest comparison across fixed 32-byte SHA-256 hashes.
#[must_use]
pub fn constant_time_hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Mint and persist a new `pm_hub_...` API token.
///
/// # Errors
/// Returns [`crate::store::StoreError`] if persisting fails.
pub fn mint_api_token(
    store: &dyn FleetStore,
    org_id: &str,
    name: String,
    role: ApiRole,
    allowed_tiers: Vec<String>,
    ttl_secs: Option<u64>,
) -> StoreResult<MintedApiToken> {
    let created_at_ms = now_unix_ms();
    let expires_at_ms = ttl_secs.map(|s| created_at_ms.saturating_add(s.saturating_mul(1000)));
    let token_id = format!("hubtok-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let raw_token = format!(
        "pm_hub_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let digest = token_sha256(&raw_token);

    store.insert_api_token(ApiTokenRecord {
        token_id: token_id.clone(),
        org_id: org_id.to_owned(),
        name: name.clone(),
        role,
        token_sha256: digest,
        allowed_tiers: allowed_tiers.clone(),
        expires_at_ms,
        revoked_at_ms: None,
        created_at_ms,
    })?;

    Ok(MintedApiToken {
        token_id,
        token: raw_token,
        org_id: org_id.to_owned(),
        name,
        role,
        allowed_tiers,
        expires_at_ms,
        created_at_ms,
    })
}

/// Authenticate a bearer token against bootstrap admin secret or persisted static API tokens.
#[must_use]
pub fn authenticate_static_token(
    provided: &str,
    bootstrap_digest: Option<&[u8; 32]>,
    store: &dyn FleetStore,
) -> Option<HubPrincipal> {
    let candidate_digest = token_sha256(provided);
    if let Some(expected) = bootstrap_digest
        && constant_time_hash_eq(expected, &candidate_digest)
    {
        return Some(HubPrincipal::FleetAdmin {
            org_id: DEFAULT_ORG_ID.to_owned(),
            token_id: "bootstrap-admin".to_owned(),
            is_bootstrap: true,
        });
    }

    let record = store.find_api_token_by_sha256(&candidate_digest).ok()??;
    if !constant_time_hash_eq(&record.token_sha256, &candidate_digest) {
        return None;
    }
    if record.revoked_at_ms.is_some() {
        return None;
    }
    let now = now_unix_ms();
    if let Some(exp) = record.expires_at_ms
        && now >= exp
    {
        return None;
    }

    match record.role {
        ApiRole::FleetAdmin => Some(HubPrincipal::FleetAdmin {
            org_id: record.org_id,
            token_id: record.token_id,
            is_bootstrap: false,
        }),
        ApiRole::CiRunner | ApiRole::Developer => Some(HubPrincipal::StaticToken {
            org_id: record.org_id,
            token_id: record.token_id,
            role: record.role,
            allowed_tiers: record.allowed_tiers,
        }),
    }
}

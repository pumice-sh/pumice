//! Scoped, short-lived lease bearer token store and HTTP management handlers.

use std::fmt;
use std::time::{Duration, SystemTime};

use anyhow::{Result, bail};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pumice_cas::BranchName;
use serde::{Deserialize, Serialize};

use super::GatewayState;
use super::auth::{ScopedTokenStore, TokenScope, system_time_to_unix_ms};
use super::types::{DeletedResponseJson, HttpGatewayError, JsonBody, JsonResponse};

/// Default TTL (15 minutes) used when `POST /v1/lease-tokens` omits `ttl_secs`.
pub const DEFAULT_LEASE_TOKEN_TTL_SECS: u64 = 900;
/// Hard ceiling (2 hours) for lease bearer token lifetime.
pub const MAX_LEASE_TOKEN_TTL_SECS: u64 = 7200;

/// Parameters for minting a scoped lease bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintLeaseTokenSpec {
    pub lease_id: String,
    pub sandbox_id: String,
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub ttl_secs: u64,
}

/// Confinement scope bound to a minted fleet lease bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseTokenScope {
    pub token_id: String,
    pub lease_id: String,
    pub sandbox_id: String,
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub expires_at: SystemTime,
}

/// Result of minting a lease bearer token (plaintext `token` is exposed only once).
#[derive(Clone, PartialEq, Eq)]
pub struct MintedLeaseToken {
    pub token: String,
    pub scope: LeaseTokenScope,
    pub created_at: SystemTime,
}

impl fmt::Debug for MintedLeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedLeaseToken")
            .field("token", &"[REDACTED]")
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Redacted metadata returned when listing active lease tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseTokenMetadata {
    pub token_id: String,
    pub lease_id: String,
    pub sandbox_id: String,
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
}

impl TokenScope for LeaseTokenScope {
    fn token_id(&self) -> &str {
        &self.token_id
    }

    fn expires_at(&self) -> Option<SystemTime> {
        Some(self.expires_at)
    }
}

/// Thread-safe in-memory store for short-lived, sandbox-confined lease bearer tokens.
#[derive(Debug, Default)]
pub struct LeaseTokenStore {
    inner: ScopedTokenStore<LeaseTokenScope>,
}

impl LeaseTokenStore {
    /// Create an empty lease token store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: ScopedTokenStore::new(),
        }
    }

    /// Mint a new cryptographically random lease bearer token.
    ///
    /// # Errors
    /// Returns an error if scope identifiers, branch name, or TTL bounds are invalid, or if the
    /// store lock is poisoned.
    pub fn mint(&self, spec: MintLeaseTokenSpec) -> Result<MintedLeaseToken> {
        let lease_id = normalize_required_id(&spec.lease_id, "lease_id")?;
        let sandbox_id = normalize_required_id(&spec.sandbox_id, "sandbox_id")?;
        if spec.ttl_secs == 0 || spec.ttl_secs > MAX_LEASE_TOKEN_TTL_SECS {
            bail!(
                "ttl_secs must be between 1 and {MAX_LEASE_TOKEN_TTL_SECS}, got {}",
                spec.ttl_secs
            );
        }

        let workspace_branch = match spec.workspace_branch {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    BranchName::parse(trimmed)?;
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };
        if spec.allow_cas_sync && workspace_branch.is_none() {
            bail!("workspace_branch is required when allow_cas_sync is enabled");
        }

        let now = SystemTime::now();
        let expires_at = now
            .checked_add(Duration::from_secs(spec.ttl_secs))
            .ok_or_else(|| anyhow::anyhow!("ttl_secs {} overflows SystemTime", spec.ttl_secs))?;

        let (raw_token, scope) =
            self.inner
                .mint_with("lstok", "pm_ls_", now, true, |token_id| LeaseTokenScope {
                    token_id,
                    lease_id,
                    sandbox_id,
                    workspace_branch,
                    allow_exec: spec.allow_exec,
                    allow_rollback: spec.allow_rollback,
                    allow_cas_sync: spec.allow_cas_sync,
                    allow_mcp: spec.allow_mcp,
                    expires_at,
                })?;

        Ok(MintedLeaseToken {
            token: raw_token,
            scope,
            created_at: now,
        })
    }

    /// Verify a presented bearer token in constant time across active, unexpired tokens.
    #[must_use]
    pub fn verify(&self, provided: &str) -> Option<LeaseTokenScope> {
        self.inner.verify(provided)
    }

    /// Revoke an active lease token by ID, returning `true` if it existed.
    #[must_use]
    pub fn revoke(&self, token_id: &str) -> bool {
        self.inner.revoke(token_id)
    }

    /// List active (non-expired) lease tokens without exposing raw token secrets.
    #[must_use]
    pub fn list(&self) -> Vec<LeaseTokenMetadata> {
        let mut out = self
            .inner
            .list_mapped(false, |scope, created_at, _| LeaseTokenMetadata {
                token_id: scope.token_id.clone(),
                lease_id: scope.lease_id.clone(),
                sandbox_id: scope.sandbox_id.clone(),
                workspace_branch: scope.workspace_branch.clone(),
                allow_exec: scope.allow_exec,
                allow_rollback: scope.allow_rollback,
                allow_cas_sync: scope.allow_cas_sync,
                allow_mcp: scope.allow_mcp,
                created_at,
                expires_at: scope.expires_at,
            });
        out.sort_by(|a, b| a.token_id.cmp(&b.token_id));
        out
    }
}

fn normalize_required_id(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{field} must not be empty");
    }
    if trimmed.contains('/') || trimmed.contains("..") || trimmed.contains('\0') {
        bail!("{field} contains forbidden path characters");
    }
    Ok(trimmed.to_owned())
}

const fn default_lease_ttl_secs() -> u64 {
    DEFAULT_LEASE_TOKEN_TTL_SECS
}

/// Request payload for `POST /v1/lease-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintLeaseTokenRequestJson {
    pub lease_id: String,
    pub sandbox_id: String,
    #[serde(default)]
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

/// Response payload for `POST /v1/lease-tokens` (includes raw token once at mint time).
#[derive(Clone, Serialize, Deserialize)]
pub struct MintLeaseTokenResponseJson {
    pub token_id: String,
    pub lease_id: String,
    pub token: String,
    pub sandbox_id: String,
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

impl fmt::Debug for MintLeaseTokenResponseJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintLeaseTokenResponseJson")
            .field("token_id", &self.token_id)
            .field("lease_id", &self.lease_id)
            .field("token", &"[REDACTED]")
            .field("sandbox_id", &self.sandbox_id)
            .field("workspace_branch", &self.workspace_branch)
            .field("allow_exec", &self.allow_exec)
            .field("allow_rollback", &self.allow_rollback)
            .field("allow_cas_sync", &self.allow_cas_sync)
            .field("allow_mcp", &self.allow_mcp)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish()
    }
}

/// Redacted metadata entry returned by `GET /v1/lease-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTokenInfoJson {
    pub token_id: String,
    pub lease_id: String,
    pub sandbox_id: String,
    pub workspace_branch: Option<String>,
    pub allow_exec: bool,
    pub allow_rollback: bool,
    pub allow_cas_sync: bool,
    pub allow_mcp: bool,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
}

/// Response payload for `GET /v1/lease-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListLeaseTokensResponseJson {
    pub tokens: Vec<LeaseTokenInfoJson>,
}

pub(super) async fn handle_mint_lease_token(
    State(state): State<GatewayState>,
    JsonBody(body): JsonBody<MintLeaseTokenRequestJson>,
) -> Result<(StatusCode, JsonResponse<MintLeaseTokenResponseJson>), HttpGatewayError> {
    let minted = state
        .lease_tokens
        .mint(MintLeaseTokenSpec {
            lease_id: body.lease_id,
            sandbox_id: body.sandbox_id,
            workspace_branch: body.workspace_branch,
            allow_exec: body.allow_exec,
            allow_rollback: body.allow_rollback,
            allow_cas_sync: body.allow_cas_sync,
            allow_mcp: body.allow_mcp,
            ttl_secs: body.ttl_secs,
        })
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;

    Ok((
        StatusCode::CREATED,
        JsonResponse(MintLeaseTokenResponseJson {
            token_id: minted.scope.token_id,
            lease_id: minted.scope.lease_id,
            token: minted.token,
            sandbox_id: minted.scope.sandbox_id,
            workspace_branch: minted.scope.workspace_branch,
            allow_exec: minted.scope.allow_exec,
            allow_rollback: minted.scope.allow_rollback,
            allow_cas_sync: minted.scope.allow_cas_sync,
            allow_mcp: minted.scope.allow_mcp,
            created_at_unix_ms: system_time_to_unix_ms(minted.created_at),
            expires_at_unix_ms: system_time_to_unix_ms(minted.scope.expires_at),
        }),
    ))
}

pub(super) async fn handle_list_lease_tokens(
    State(state): State<GatewayState>,
) -> JsonResponse<ListLeaseTokensResponseJson> {
    let tokens = state
        .lease_tokens
        .list()
        .into_iter()
        .map(|meta| LeaseTokenInfoJson {
            token_id: meta.token_id,
            lease_id: meta.lease_id,
            sandbox_id: meta.sandbox_id,
            workspace_branch: meta.workspace_branch,
            allow_exec: meta.allow_exec,
            allow_rollback: meta.allow_rollback,
            allow_cas_sync: meta.allow_cas_sync,
            allow_mcp: meta.allow_mcp,
            created_at_unix_ms: system_time_to_unix_ms(meta.created_at),
            expires_at_unix_ms: system_time_to_unix_ms(meta.expires_at),
        })
        .collect();
    JsonResponse(ListLeaseTokensResponseJson { tokens })
}

pub(super) async fn handle_revoke_lease_token(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<DeletedResponseJson>, HttpGatewayError> {
    if state.lease_tokens.revoke(&id) {
        if let Ok(mut uploaded) = state.lease_uploaded_blobs.write() {
            uploaded.remove(&id);
        }
        Ok(JsonResponse(DeletedResponseJson { deleted: true }))
    } else {
        Err(HttpGatewayError::not_found(format!(
            "lease token '{id}' not found"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_spec(ttl_secs: u64) -> MintLeaseTokenSpec {
        MintLeaseTokenSpec {
            lease_id: "lease-001".to_owned(),
            sandbox_id: "sb-123".to_owned(),
            workspace_branch: Some("pr/42".to_owned()),
            allow_exec: true,
            allow_rollback: true,
            allow_cas_sync: true,
            allow_mcp: false,
            ttl_secs,
        }
    }

    #[test]
    fn mint_verify_list_revoke_and_redaction() {
        let store = LeaseTokenStore::new();
        let minted = store.mint(valid_spec(60)).unwrap();
        assert!(minted.token.starts_with("pm_ls_"));
        assert!(!format!("{minted:?}").contains(&minted.token));

        let resp_debug = format!(
            "{:?}",
            MintLeaseTokenResponseJson {
                token_id: minted.scope.token_id.clone(),
                lease_id: minted.scope.lease_id.clone(),
                token: minted.token.clone(),
                sandbox_id: minted.scope.sandbox_id.clone(),
                workspace_branch: minted.scope.workspace_branch.clone(),
                allow_exec: true,
                allow_rollback: true,
                allow_cas_sync: true,
                allow_mcp: false,
                created_at_unix_ms: 1,
                expires_at_unix_ms: 2,
            }
        );
        assert!(!resp_debug.contains(&minted.token));
        assert!(resp_debug.contains("[REDACTED]"));

        let verified = store.verify(&minted.token).expect("valid token");
        assert_eq!(verified.lease_id, "lease-001");
        assert_eq!(verified.sandbox_id, "sb-123");
        assert_eq!(verified.workspace_branch.as_deref(), Some("pr/42"));
        assert!(store.verify("pm_ls_wrong").is_none());

        assert_eq!(store.list().len(), 1);
        assert!(store.revoke(&minted.scope.token_id));
        assert!(!store.revoke(&minted.scope.token_id));
        assert!(store.verify(&minted.token).is_none());
        assert!(store.list().is_empty());
    }

    #[test]
    fn mint_validates_scope_and_ttl_and_rejects_expired_tokens() {
        let store = LeaseTokenStore::new();

        let mut bad = valid_spec(60);
        bad.lease_id = "  ".to_owned();
        let _ = store.mint(bad).unwrap_err();

        let mut bad = valid_spec(60);
        bad.sandbox_id = "../escape".to_owned();
        let _ = store.mint(bad).unwrap_err();

        let mut bad = valid_spec(60);
        bad.workspace_branch = None;
        let _ = store.mint(bad).unwrap_err();

        let mut bad = valid_spec(0);
        bad.allow_cas_sync = false;
        let _ = store.mint(bad).unwrap_err();

        let _ = store
            .mint(valid_spec(MAX_LEASE_TOKEN_TTL_SECS + 1))
            .unwrap_err();

        let mut expired = valid_spec(1);
        expired.allow_cas_sync = false;
        expired.workspace_branch = None;
        let minted = store.mint(expired).unwrap();
        store
            .inner
            .mutate_scope_for_test(&minted.scope.token_id, |scope| {
                scope.expires_at = SystemTime::now()
                    .checked_sub(Duration::from_secs(1))
                    .unwrap();
            });
        assert!(store.verify(&minted.token).is_none());
        assert!(store.list().is_empty());
    }
}

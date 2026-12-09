//! Dual-role bearer authentication and scoped agent token store for the HTTP gateway.

use std::collections::HashMap;
use std::fmt;
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pumice_cas::BranchName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::GatewayState;
use super::lease_auth::LeaseTokenScope;
use super::types::{DeletedResponseJson, HttpGatewayError, JsonResponse, OptionalJsonBody};

/// Authenticated principal resolved by the HTTP gateway auth middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPrincipal {
    /// Full control-plane operator access (`/v1/**`, `/openapi.json`, and `POST /mcp`).
    Operator,
    /// Scoped agent access restricted exclusively to `POST /mcp`.
    Agent(AgentTokenScope),
    /// Scoped lease access restricted to one sandbox and optional workspace branch across REST & MCP.
    Lease(LeaseTokenScope),
}

/// Optional confinement scope bound to an issued agent bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTokenScope {
    /// Stable identifier for auditing, listing, and revoking this token.
    pub token_id: String,
    /// Optional sandbox ID this agent token is confined to.
    pub sandbox_id: Option<String>,
    /// Optional CAS workspace branch this agent token is confined to.
    pub workspace_branch: Option<String>,
    /// Optional absolute expiration timestamp.
    pub expires_at: Option<SystemTime>,
}

/// Result of minting a new agent bearer token (raw token is exposed only once here).
#[derive(Clone, PartialEq, Eq)]
pub struct MintedAgentToken {
    /// Plaintext bearer token to hand to the agent client once at mint time.
    pub token: String,
    /// Resolved token metadata and scope.
    pub scope: AgentTokenScope,
    /// Creation timestamp.
    pub created_at: SystemTime,
}

impl fmt::Debug for MintedAgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedAgentToken")
            .field("token", &"[REDACTED]")
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Redacted metadata returned when listing issued agent tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTokenMetadata {
    /// Stable identifier for this token.
    pub token_id: String,
    /// Optional bound sandbox ID.
    pub sandbox_id: Option<String>,
    /// Optional bound workspace branch.
    pub workspace_branch: Option<String>,
    /// Creation timestamp.
    pub created_at: SystemTime,
    /// Optional expiration timestamp.
    pub expires_at: Option<SystemTime>,
    /// Whether the token is currently expired.
    pub expired: bool,
}

#[derive(Clone)]
struct StoredAgentToken {
    digest: [u8; 32],
    token_len: usize,
    scope: AgentTokenScope,
    created_at: SystemTime,
}

impl fmt::Debug for StoredAgentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredAgentToken")
            .field("digest", &"[REDACTED]")
            .field("token_len", &self.token_len)
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Thread-safe in-memory store of SHA-256 hashed agent bearer tokens.
#[derive(Debug, Default)]
pub struct AgentTokenStore {
    tokens: RwLock<HashMap<String, StoredAgentToken>>,
}

impl AgentTokenStore {
    /// Create an empty [`AgentTokenStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-seed a static agent token (e.g. from `--http-agent-token`) hashed at rest.
    ///
    /// # Errors
    /// Returns an error if `raw_token` or `scope.token_id` is empty or the lock is poisoned.
    pub fn seed_static_token(&self, raw_token: &str, scope: AgentTokenScope) -> Result<()> {
        if raw_token.is_empty() {
            bail!("agent token must not be empty");
        }
        if scope.token_id.is_empty() {
            bail!("agent token_id must not be empty");
        }
        let (digest, token_len) = token_digest(raw_token);
        let stored = StoredAgentToken {
            digest,
            token_len,
            scope: scope.clone(),
            created_at: SystemTime::now(),
        };
        let mut guard = self
            .tokens
            .write()
            .map_err(|_| anyhow::anyhow!("agent token store lock poisoned"))?;
        guard.insert(scope.token_id, stored);
        Ok(())
    }

    /// Mint a new cryptographically random agent token with optional confinement scope and TTL.
    ///
    /// The raw token is returned once in [`MintedAgentToken`] and never stored or returned again.
    ///
    /// # Errors
    /// Returns an error if `ttl_secs` overflows [`SystemTime`] or the store lock is poisoned.
    pub fn mint(
        &self,
        sandbox_id: Option<String>,
        workspace_branch: Option<String>,
        ttl_secs: Option<u64>,
    ) -> Result<MintedAgentToken> {
        let now = SystemTime::now();
        let expires_at = match ttl_secs {
            Some(secs) => Some(
                now.checked_add(Duration::from_secs(secs))
                    .ok_or_else(|| anyhow::anyhow!("ttl_secs {secs} overflows SystemTime"))?,
            ),
            None => None,
        };

        let token_id = format!("agtok-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let raw_token = format!(
            "pm_ag_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let (digest, token_len) = token_digest(&raw_token);

        let scope = AgentTokenScope {
            token_id: token_id.clone(),
            sandbox_id,
            workspace_branch,
            expires_at,
        };
        let stored = StoredAgentToken {
            digest,
            token_len,
            scope: scope.clone(),
            created_at: now,
        };

        let mut guard = self
            .tokens
            .write()
            .map_err(|_| anyhow::anyhow!("agent token store lock poisoned"))?;
        guard.insert(token_id, stored);

        Ok(MintedAgentToken {
            token: raw_token,
            scope,
            created_at: now,
        })
    }

    /// Verify a presented bearer token using constant-time SHA-256 comparison.
    ///
    /// Returns `None` if no token matches or if the matching token has expired.
    #[must_use]
    pub fn verify(&self, provided: &str) -> Option<AgentTokenScope> {
        if provided.is_empty() {
            return None;
        }
        let (provided_digest, provided_len) = token_digest(provided);
        let now = SystemTime::now();
        let guard = self.tokens.read().ok()?;
        let mut matched: Option<AgentTokenScope> = None;

        for entry in guard.values() {
            if constant_time_hash_eq(
                &entry.digest,
                entry.token_len,
                &provided_digest,
                provided_len,
            ) {
                let expired = entry.scope.expires_at.is_some_and(|exp| now >= exp);
                if !expired {
                    matched = Some(entry.scope.clone());
                }
            }
        }
        matched
    }

    /// Revoke an issued agent token by `token_id`, returning `true` if it existed.
    #[must_use]
    pub fn revoke(&self, token_id: &str) -> bool {
        let Ok(mut guard) = self.tokens.write() else {
            return false;
        };
        guard.remove(token_id).is_some()
    }

    /// List redacted metadata for all currently stored agent tokens (never returns raw tokens).
    #[must_use]
    pub fn list(&self) -> Vec<AgentTokenMetadata> {
        let Ok(guard) = self.tokens.read() else {
            return Vec::new();
        };
        let now = SystemTime::now();
        let mut out: Vec<AgentTokenMetadata> = guard
            .values()
            .map(|entry| AgentTokenMetadata {
                token_id: entry.scope.token_id.clone(),
                sandbox_id: entry.scope.sandbox_id.clone(),
                workspace_branch: entry.scope.workspace_branch.clone(),
                created_at: entry.created_at,
                expires_at: entry.scope.expires_at,
                expired: entry.scope.expires_at.is_some_and(|exp| now >= exp),
            })
            .collect();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.token_id.cmp(&b.token_id))
        });
        out
    }
}

#[must_use]
pub(crate) fn token_digest(token: &str) -> ([u8; 32], usize) {
    (Sha256::digest(token.as_bytes()).into(), token.len())
}

#[must_use]
pub(crate) fn constant_time_hash_eq(
    expected_digest: &[u8; 32],
    expected_len: usize,
    provided_digest: &[u8; 32],
    provided_len: usize,
) -> bool {
    let mut diff = 0u8;
    for (a, b) in expected_digest.iter().zip(provided_digest.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0 && expected_len == provided_len
}

#[must_use]
pub(crate) fn constant_time_digest_eq(
    expected_digest: &[u8; 32],
    expected_len: usize,
    provided: &str,
) -> bool {
    let (provided_digest, provided_len) = token_digest(provided);
    constant_time_hash_eq(
        expected_digest,
        expected_len,
        &provided_digest,
        provided_len,
    )
}

pub(crate) fn system_time_to_unix_ms(time: SystemTime) -> u64 {
    let millis = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn normalize_optional_scope(
    raw: Option<String>,
    field: &str,
) -> Result<Option<String>, HttpGatewayError> {
    match raw {
        None => Ok(None),
        Some(s) if s.is_empty() => Ok(None),
        Some(s) if s.trim().is_empty() => Err(HttpGatewayError::invalid_argument(format!(
            "`{field}` must not be whitespace-only"
        ))),
        Some(s) => Ok(Some(s)),
    }
}

/// Request payload for `POST /v1/agent-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MintAgentTokenRequestJson {
    #[serde(default)]
    pub sandbox_id: Option<String>,
    #[serde(default)]
    pub workspace_branch: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Response payload for `POST /v1/agent-tokens` (includes raw token once at mint time).
#[derive(Clone, Serialize, Deserialize)]
pub struct MintAgentTokenResponseJson {
    pub token_id: String,
    pub token: String,
    pub sandbox_id: Option<String>,
    pub workspace_branch: Option<String>,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: Option<u64>,
}

impl fmt::Debug for MintAgentTokenResponseJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintAgentTokenResponseJson")
            .field("token_id", &self.token_id)
            .field("token", &"[REDACTED]")
            .field("sandbox_id", &self.sandbox_id)
            .field("workspace_branch", &self.workspace_branch)
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .finish()
    }
}

/// Redacted metadata entry returned by `GET /v1/agent-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentTokenInfoJson {
    pub token_id: String,
    pub sandbox_id: Option<String>,
    pub workspace_branch: Option<String>,
    pub created_at_unix_ms: u64,
    pub expires_at_unix_ms: Option<u64>,
    pub expired: bool,
}

/// Response payload for `GET /v1/agent-tokens`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListAgentTokensResponseJson {
    pub tokens: Vec<AgentTokenInfoJson>,
}

pub(super) async fn handle_mint_agent_token(
    State(state): State<GatewayState>,
    OptionalJsonBody(body): OptionalJsonBody<MintAgentTokenRequestJson>,
) -> Result<(StatusCode, JsonResponse<MintAgentTokenResponseJson>), HttpGatewayError> {
    let sandbox_id = normalize_optional_scope(body.sandbox_id, "sandbox_id")?;
    let workspace_branch = normalize_optional_scope(body.workspace_branch, "workspace_branch")?;
    if let Some(ref branch) = workspace_branch {
        BranchName::parse(branch)
            .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;
    }

    let minted = state
        .agent_tokens
        .mint(sandbox_id, workspace_branch, body.ttl_secs)
        .map_err(|err| HttpGatewayError::invalid_argument(err.to_string()))?;

    Ok((
        StatusCode::CREATED,
        JsonResponse(MintAgentTokenResponseJson {
            token_id: minted.scope.token_id,
            token: minted.token,
            sandbox_id: minted.scope.sandbox_id,
            workspace_branch: minted.scope.workspace_branch,
            created_at_unix_ms: system_time_to_unix_ms(minted.created_at),
            expires_at_unix_ms: minted.scope.expires_at.map(system_time_to_unix_ms),
        }),
    ))
}

pub(super) async fn handle_list_agent_tokens(
    State(state): State<GatewayState>,
) -> JsonResponse<ListAgentTokensResponseJson> {
    let tokens = state
        .agent_tokens
        .list()
        .into_iter()
        .map(|meta| AgentTokenInfoJson {
            token_id: meta.token_id,
            sandbox_id: meta.sandbox_id,
            workspace_branch: meta.workspace_branch,
            created_at_unix_ms: system_time_to_unix_ms(meta.created_at),
            expires_at_unix_ms: meta.expires_at.map(system_time_to_unix_ms),
            expired: meta.expired,
        })
        .collect();
    JsonResponse(ListAgentTokensResponseJson { tokens })
}

pub(super) async fn handle_revoke_agent_token(
    State(state): State<GatewayState>,
    Path(id): Path<String>,
) -> Result<JsonResponse<DeletedResponseJson>, HttpGatewayError> {
    if state.agent_tokens.revoke(&id) {
        Ok(JsonResponse(DeletedResponseJson { deleted: true }))
    } else {
        Err(HttpGatewayError::not_found(format!(
            "agent token '{id}' not found"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_token_store_mint_verify_list_revoke_and_expiry() {
        let store = AgentTokenStore::new();
        let minted = store
            .mint(
                Some("sb-123".to_string()),
                Some("agent/work".to_string()),
                Some(60),
            )
            .expect("mint token");
        assert!(minted.token.starts_with("pm_ag_"));
        assert!(!format!("{minted:?}").contains(&minted.token));

        let verified = store.verify(&minted.token).expect("valid token verifies");
        assert_eq!(verified.token_id, minted.scope.token_id);
        assert_eq!(verified.sandbox_id.as_deref(), Some("sb-123"));
        assert_eq!(verified.workspace_branch.as_deref(), Some("agent/work"));
        assert!(store.verify("wrong-token").is_none());

        let listed = store.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].token_id, minted.scope.token_id);
        assert!(!listed[0].expired);

        assert!(store.revoke(&minted.scope.token_id));
        assert!(!store.revoke(&minted.scope.token_id));
        assert!(store.verify(&minted.token).is_none());

        let expired = store.mint(None, None, Some(0)).expect("mint ttl=0");
        assert!(store.verify(&expired.token).is_none());
        let list_after = store.list();
        assert_eq!(list_after.len(), 1);
        assert!(list_after[0].expired);
    }

    #[test]
    fn seed_static_token_verifies_and_rejects_empty() {
        let store = AgentTokenStore::new();
        assert!(
            store
                .seed_static_token(
                    "",
                    AgentTokenScope {
                        token_id: "static".to_string(),
                        sandbox_id: None,
                        workspace_branch: None,
                        expires_at: None,
                    },
                )
                .is_err()
        );
        store
            .seed_static_token(
                "static-agent-secret-token",
                AgentTokenScope {
                    token_id: "static".to_string(),
                    sandbox_id: None,
                    workspace_branch: None,
                    expires_at: None,
                },
            )
            .expect("seed static");
        let scope = store
            .verify("static-agent-secret-token")
            .expect("static verifies");
        assert_eq!(scope.token_id, "static");
        assert!(scope.sandbox_id.is_none());
    }
}

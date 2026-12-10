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

/// Trait implemented by distinct token scope types stored in [`ScopedTokenStore`].
pub(crate) trait TokenScope: Clone + fmt::Debug {
    fn token_id(&self) -> &str;
    fn expires_at(&self) -> Option<SystemTime>;
}

#[derive(Clone)]
struct StoredToken<S> {
    digest: [u8; 32],
    token_len: usize,
    scope: S,
    created_at: SystemTime,
}

impl<S: TokenScope> StoredToken<S> {
    fn is_expired(&self, now: SystemTime) -> bool {
        self.scope.expires_at().is_some_and(|exp| now >= exp)
    }
}

impl<S: fmt::Debug> fmt::Debug for StoredToken<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredToken")
            .field("digest", &"[REDACTED]")
            .field("token_len", &self.token_len)
            .field("scope", &self.scope)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Shared thread-safe in-memory store of SHA-256 hashed scoped bearer tokens.
#[derive(Debug)]
pub(crate) struct ScopedTokenStore<S> {
    tokens: RwLock<HashMap<String, StoredToken<S>>>,
}

impl<S> Default for ScopedTokenStore<S> {
    fn default() -> Self {
        Self {
            tokens: RwLock::new(HashMap::new()),
        }
    }
}

impl<S: TokenScope> ScopedTokenStore<S> {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(
        &self,
        raw_token: &str,
        scope: S,
        created_at: SystemTime,
        prune_expired: bool,
    ) -> Result<()> {
        if raw_token.is_empty() {
            bail!("token must not be empty");
        }
        if scope.token_id().is_empty() {
            bail!("token_id must not be empty");
        }
        let (digest, token_len) = token_digest(raw_token);
        let token_id = scope.token_id().to_owned();
        let stored = StoredToken {
            digest,
            token_len,
            scope,
            created_at,
        };
        let mut guard = self
            .tokens
            .write()
            .map_err(|_| anyhow::anyhow!("token store lock poisoned"))?;
        if prune_expired {
            guard.retain(|_, existing| !existing.is_expired(created_at));
        }
        guard.insert(token_id, stored);
        Ok(())
    }

    pub(crate) fn mint_with<F>(
        &self,
        id_prefix: &str,
        token_prefix: &str,
        now: SystemTime,
        prune_expired: bool,
        build_scope: F,
    ) -> Result<(String, S)>
    where
        F: FnOnce(String) -> S,
    {
        let token_id = format!("{id_prefix}-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let raw_token = format!(
            "{token_prefix}{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let scope = build_scope(token_id);
        self.insert(&raw_token, scope.clone(), now, prune_expired)?;
        Ok((raw_token, scope))
    }

    #[must_use]
    pub(crate) fn verify(&self, provided: &str) -> Option<S> {
        if provided.is_empty() {
            return None;
        }
        let (provided_digest, provided_len) = token_digest(provided);
        let now = SystemTime::now();
        let guard = self.tokens.read().ok()?;
        let mut matched: Option<S> = None;

        for entry in guard.values() {
            if constant_time_hash_eq(
                &entry.digest,
                entry.token_len,
                &provided_digest,
                provided_len,
            ) && !entry.is_expired(now)
            {
                matched = Some(entry.scope.clone());
            }
        }
        matched
    }

    #[must_use]
    pub(crate) fn revoke(&self, token_id: &str) -> bool {
        let Ok(mut guard) = self.tokens.write() else {
            return false;
        };
        guard.remove(token_id).is_some()
    }

    #[must_use]
    pub(crate) fn list_mapped<T, F>(&self, include_expired: bool, map: F) -> Vec<T>
    where
        F: Fn(&S, SystemTime, bool) -> T,
    {
        let Ok(guard) = self.tokens.read() else {
            return Vec::new();
        };
        let now = SystemTime::now();
        guard
            .values()
            .filter_map(|entry| {
                let expired = entry.is_expired(now);
                if !include_expired && expired {
                    return None;
                }
                Some(map(&entry.scope, entry.created_at, expired))
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn mutate_scope_for_test(&self, token_id: &str, f: impl FnOnce(&mut S)) {
        let mut guard = self.tokens.write().expect("token store lock poisoned");
        let entry = guard
            .get_mut(token_id)
            .expect("token_id not found in store");
        f(&mut entry.scope);
    }
}

impl TokenScope for AgentTokenScope {
    fn token_id(&self) -> &str {
        &self.token_id
    }

    fn expires_at(&self) -> Option<SystemTime> {
        self.expires_at
    }
}

/// Thread-safe in-memory store of SHA-256 hashed agent bearer tokens.
#[derive(Debug, Default)]
pub struct AgentTokenStore {
    inner: ScopedTokenStore<AgentTokenScope>,
}

impl AgentTokenStore {
    /// Create an empty [`AgentTokenStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: ScopedTokenStore::new(),
        }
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
        self.inner
            .insert(raw_token, scope, SystemTime::now(), false)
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

        let (raw_token, scope) =
            self.inner
                .mint_with("agtok", "pm_ag_", now, false, |token_id| AgentTokenScope {
                    token_id,
                    sandbox_id,
                    workspace_branch,
                    expires_at,
                })?;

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
        self.inner.verify(provided)
    }

    /// Revoke an issued agent token by `token_id`, returning `true` if it existed.
    #[must_use]
    pub fn revoke(&self, token_id: &str) -> bool {
        self.inner.revoke(token_id)
    }

    /// List redacted metadata for all currently stored agent tokens (never returns raw tokens).
    #[must_use]
    pub fn list(&self) -> Vec<AgentTokenMetadata> {
        let mut out =
            self.inner
                .list_mapped(true, |scope, created_at, expired| AgentTokenMetadata {
                    token_id: scope.token_id.clone(),
                    sandbox_id: scope.sandbox_id.clone(),
                    workspace_branch: scope.workspace_branch.clone(),
                    created_at,
                    expires_at: scope.expires_at,
                    expired,
                });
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

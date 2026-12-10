//! Bearer authentication principals, static Org/API tokens, and GitHub OIDC policy verification.

pub mod oidc;
pub mod tokens;

use crate::state::{ApiRole, CacheMode};

/// Resolved authenticated caller identity inside `pumice-hub`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubPrincipal {
    /// Bootstrap admin or persisted `FleetAdmin` API token.
    FleetAdmin {
        org_id: String,
        token_id: String,
        is_bootstrap: bool,
    },
    /// Static CI or Developer API token constrained to `org_id` and `allowed_tiers`.
    StaticToken {
        org_id: String,
        token_id: String,
        role: ApiRole,
        allowed_tiers: Vec<String>,
    },
    /// Keyless GitHub Actions OIDC workflow granted a bounded declarative policy.
    OidcWorkflow(oidc::ResolvedOidcGrant),
}

impl HubPrincipal {
    /// Organization boundary owned by this caller.
    #[must_use]
    pub fn org_id(&self) -> &str {
        match self {
            Self::FleetAdmin { org_id, .. } | Self::StaticToken { org_id, .. } => org_id,
            Self::OidcWorkflow(grant) => &grant.org_id,
        }
    }

    /// Return `true` if caller holds fleet administrative privileges.
    #[must_use]
    pub const fn is_admin(&self) -> bool {
        matches!(self, Self::FleetAdmin { .. })
    }

    /// Return `true` only when authenticated via the server's bootstrap admin token.
    #[must_use]
    pub const fn is_bootstrap_admin(&self) -> bool {
        matches!(
            self,
            Self::FleetAdmin {
                is_bootstrap: true,
                ..
            }
        )
    }

    /// Deterministic principal identity used to scope lease ownership and idempotency keys.
    #[must_use]
    pub fn owner_subject(&self) -> String {
        match self {
            Self::FleetAdmin {
                is_bootstrap: true, ..
            } => "bootstrap-admin".to_owned(),
            Self::FleetAdmin { token_id, .. } => format!("admin:{token_id}"),
            Self::StaticToken { token_id, .. } => format!("token:{token_id}"),
            Self::OidcWorkflow(grant) => match grant.pr_number {
                Some(pr) => format!("oidc:{}:pr:{pr}", grant.subject),
                None => format!("oidc:{}", grant.subject),
            },
        }
    }

    /// Coarse owner category persisted alongside [`Self::owner_subject`].
    #[must_use]
    pub const fn owner_kind(&self) -> &'static str {
        match self {
            Self::FleetAdmin { .. } => "admin",
            Self::StaticToken { .. } => "api_token",
            Self::OidcWorkflow(_) => "oidc",
        }
    }

    /// Stable non-secret caller label for structured audit logs.
    #[must_use]
    pub fn audit_actor(&self) -> String {
        match self {
            Self::FleetAdmin { token_id, .. } => format!("admin:{token_id}"),
            Self::StaticToken { token_id, .. } => format!("token:{token_id}"),
            Self::OidcWorkflow(grant) => format!("oidc:{}", grant.repository),
        }
    }

    /// Return `true` if caller may request `tier` and what limits apply.
    #[must_use]
    pub fn default_cache_mode(&self) -> Option<CacheMode> {
        match self {
            Self::OidcWorkflow(grant) => Some(grant.cache_mode),
            Self::FleetAdmin { .. } | Self::StaticToken { .. } => None,
        }
    }
}

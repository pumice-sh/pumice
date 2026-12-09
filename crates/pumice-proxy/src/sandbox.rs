use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::error::PolicyError;
use crate::policy::EgressPolicy;
use crate::secret::SecretVault;
use crate::tls::SandboxTlsPolicy;

/// Validated identifier for a sandbox managed by `pumiced` or a standalone proxy instance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SandboxId(String);

impl SandboxId {
    /// Validate and construct a [`SandboxId`].
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidSandboxId`] if empty, longer than 128 bytes, or containing
    /// characters outside `[A-Za-z0-9._-]`.
    pub fn try_new(id: impl Into<String>) -> Result<Self, PolicyError> {
        let s = id.into();
        if s.is_empty() || s.len() > 128 {
            return Err(PolicyError::InvalidSandboxId {
                input: s,
                reason: "sandbox id must be 1..=128 bytes",
            });
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(PolicyError::InvalidSandboxId {
                input: s,
                reason: "sandbox id may contain only ASCII alphanumeric, `-`, `_`, or `.`",
            });
        }
        Ok(Self(s))
    }

    /// Borrow the sandbox identifier as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SandboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SandboxId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Complete egress, secret-injection, and TLS/MITM security profile for one sandbox.
#[derive(Debug, Clone, Default)]
pub struct SandboxProfile {
    policy: EgressPolicy,
    vault: SecretVault,
    tls: SandboxTlsPolicy,
}

impl SandboxProfile {
    /// Create a strict default-deny profile with zero allowlist rules, no secrets, and no TLS
    /// upgrade or MITM enabled.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            policy: EgressPolicy::deny_all(),
            vault: SecretVault::empty(),
            tls: SandboxTlsPolicy::disabled(),
        }
    }

    /// Construct a [`SandboxProfile`] from an [`EgressPolicy`] and a [`SecretVault`].
    #[must_use]
    pub fn new(policy: EgressPolicy, vault: SecretVault) -> Self {
        Self {
            policy,
            vault,
            tls: SandboxTlsPolicy::disabled(),
        }
    }

    /// Construct a [`SandboxProfile`] with explicit [`SandboxTlsPolicy`] (Mode 1 TLS upgrade
    /// and/or Mode 2 opt-in MITM).
    #[must_use]
    pub fn with_tls(policy: EgressPolicy, vault: SecretVault, tls: SandboxTlsPolicy) -> Self {
        Self { policy, vault, tls }
    }

    /// Attach or replace the [`SandboxTlsPolicy`] on this profile.
    #[must_use]
    pub fn with_tls_policy(mut self, tls: SandboxTlsPolicy) -> Self {
        self.tls = tls;
        self
    }

    /// Borrow the egress policy.
    #[must_use]
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Borrow the secret vault.
    #[must_use]
    pub fn vault(&self) -> &SecretVault {
        &self.vault
    }

    /// Borrow the TLS upgrade and opt-in MITM policy.
    #[must_use]
    pub fn tls(&self) -> &SandboxTlsPolicy {
        &self.tls
    }

    /// Return the guest-safe `{ secret_name -> placeholder }` environment map.
    #[must_use]
    pub fn guest_env(&self) -> BTreeMap<String, String> {
        self.vault.guest_env()
    }
}

/// Thread-safe registry of per-sandbox [`SandboxProfile`]s supporting atomic hot-updates and
/// revocation without restarting active proxy listeners.
#[derive(Debug, Clone, Default)]
pub struct SandboxRegistry {
    inner: Arc<RwLock<BTreeMap<SandboxId, Arc<SandboxProfile>>>>,
}

impl SandboxRegistry {
    /// Create an empty [`SandboxRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or atomically replace the [`SandboxProfile`] for `sandbox_id`.
    pub fn upsert(&self, sandbox_id: SandboxId, profile: SandboxProfile) {
        let mut guard = self.inner.write().expect("sandbox registry lock poisoned");
        guard.insert(sandbox_id, Arc::new(profile));
    }

    /// Remove and revoke a sandbox's profile. Subsequent requests for this sandbox fail closed.
    pub fn remove(&self, sandbox_id: &SandboxId) -> bool {
        let mut guard = self.inner.write().expect("sandbox registry lock poisoned");
        guard.remove(sandbox_id).is_some()
    }

    /// Look up the current immutable snapshot of a sandbox's profile.
    #[must_use]
    pub fn get(&self, sandbox_id: &SandboxId) -> Option<Arc<SandboxProfile>> {
        let guard = self.inner.read().expect("sandbox registry lock poisoned");
        guard.get(sandbox_id).cloned()
    }

    /// Return the number of currently registered sandboxes.
    #[must_use]
    pub fn len(&self) -> usize {
        let guard = self.inner.read().expect("sandbox registry lock poisoned");
        guard.len()
    }

    /// Return `true` if no sandboxes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// List all registered sandbox IDs in deterministic sorted order.
    #[must_use]
    pub fn list_ids(&self) -> Vec<SandboxId> {
        let guard = self.inner.read().expect("sandbox registry lock poisoned");
        guard.keys().cloned().collect()
    }
}

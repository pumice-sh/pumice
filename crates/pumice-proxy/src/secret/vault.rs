use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use zeroize::Zeroize;

use super::scrub::{json_escape_secret, percent_encode_rfc3986};
use super::types::{PlaceholderMismatchAction, ScrubEntry, SecretBinding};
use crate::error::SecretError;
use crate::policy::normalize_host;

/// Compiled host-side secret vault performing O(n) placeholder injection and response scrubbing.
#[derive(Clone)]
pub struct SecretVault {
    pub(super) bindings: Vec<SecretBinding>,
    pub(super) placeholder_matcher: Option<AhoCorasick>,
    pub(super) secret_matcher: Option<AhoCorasick>,
    pub(super) scrub_entries: Vec<ScrubEntry>,
    pub(super) mismatch_action: PlaceholderMismatchAction,
}

impl Default for SecretVault {
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for SecretVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretVault")
            .field("binding_count", &self.bindings.len())
            .field(
                "secret_names",
                &self
                    .bindings
                    .iter()
                    .map(SecretBinding::name)
                    .collect::<Vec<_>>(),
            )
            .field("mismatch_action", &self.mismatch_action)
            .finish()
    }
}

impl SecretVault {
    /// Create an empty vault with no registered secrets.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            bindings: Vec::new(),
            placeholder_matcher: None,
            secret_matcher: None,
            scrub_entries: Vec::new(),
            mismatch_action: PlaceholderMismatchAction::RejectRequest,
        }
    }

    /// Start building a [`SecretVault`].
    #[must_use]
    pub fn builder() -> SecretVaultBuilder {
        SecretVaultBuilder::default()
    }

    /// Return the number of registered secret bindings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    /// Return `true` if no secrets are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    /// Return the configured [`PlaceholderMismatchAction`].
    #[must_use]
    pub const fn mismatch_action(&self) -> PlaceholderMismatchAction {
        self.mismatch_action
    }

    /// Return a map of `{ secret_name -> opaque_placeholder }` suitable for exporting into guest
    /// environment variables. Real credential values are NEVER included.
    #[must_use]
    pub fn guest_env(&self) -> BTreeMap<String, String> {
        self.bindings
            .iter()
            .map(|b| (b.name.clone(), b.placeholder.as_str().to_owned()))
            .collect()
    }

    /// Return `true` if any secret binding in this vault authorizes `target_host`.
    #[must_use]
    pub fn has_secrets_for_host(&self, target_host: &str) -> bool {
        if self.bindings.is_empty() {
            return false;
        }
        let normalized_host =
            normalize_host(target_host).unwrap_or_else(|_| target_host.to_ascii_lowercase());
        self.bindings
            .iter()
            .any(|binding| binding.allows_host(&normalized_host))
    }
}

/// Builder for [`SecretVault`].
#[derive(Debug, Default)]
pub struct SecretVaultBuilder {
    bindings: Vec<SecretBinding>,
    mismatch_action: PlaceholderMismatchAction,
}

impl SecretVaultBuilder {
    /// Add a [`SecretBinding`] to the vault.
    pub fn add_binding(&mut self, binding: SecretBinding) -> &mut Self {
        self.bindings.push(binding);
        self
    }

    /// Configure how mismatched placeholder scopes are handled.
    pub fn mismatch_action(&mut self, action: PlaceholderMismatchAction) -> &mut Self {
        self.mismatch_action = action;
        self
    }

    /// Validate all bindings and compile the Aho-Corasick substitution & scrubbing automatons.
    ///
    /// # Errors
    /// Returns [`SecretError`] on duplicate secret names, duplicate or overlapping placeholder
    /// tokens, or automaton compilation failure.
    pub fn build(self) -> Result<SecretVault, SecretError> {
        let mut seen_names = BTreeSet::new();
        for binding in &self.bindings {
            if !seen_names.insert(binding.name.as_str()) {
                return Err(SecretError::DuplicateName {
                    name: binding.name.clone(),
                });
            }
        }

        for (i, a) in self.bindings.iter().enumerate() {
            for b in self.bindings.iter().skip(i + 1) {
                let pa = a.placeholder.as_str();
                let pb = b.placeholder.as_str();
                if pa == pb {
                    return Err(SecretError::ConflictingPlaceholder {
                        name: b.name.clone(),
                        reason: "duplicate placeholder token",
                    });
                }
                if pa.contains(pb) || pb.contains(pa) {
                    return Err(SecretError::ConflictingPlaceholder {
                        name: b.name.clone(),
                        reason: "placeholder token overlaps as a substring of another placeholder",
                    });
                }
            }
        }

        if self.bindings.is_empty() {
            return Ok(SecretVault {
                bindings: Vec::new(),
                placeholder_matcher: None,
                secret_matcher: None,
                scrub_entries: Vec::new(),
                mismatch_action: self.mismatch_action,
            });
        }

        let placeholder_patterns: Vec<&[u8]> = self
            .bindings
            .iter()
            .map(|b| b.placeholder.as_str().as_bytes())
            .collect();
        let placeholder_matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&placeholder_patterns)
            .map_err(|e| SecretError::MatcherBuild(e.to_string()))?;

        let mut secret_patterns: Vec<Vec<u8>> = Vec::new();
        let mut scrub_entries: Vec<ScrubEntry> = Vec::new();
        for binding in &self.bindings {
            let mut raw = binding.secret.as_bytes().to_vec();
            let candidates = [
                raw.clone(),
                percent_encode_rfc3986(&raw, true),
                percent_encode_rfc3986(&raw, false),
                json_escape_secret(&raw),
            ];
            raw.zeroize();
            for mut pattern in candidates {
                if !secret_patterns.contains(&pattern) {
                    secret_patterns.push(pattern);
                    scrub_entries.push(ScrubEntry {
                        secret_name: binding.name.clone(),
                        placeholder: binding.placeholder.as_str().to_owned(),
                    });
                } else {
                    pattern.zeroize();
                }
            }
        }

        let secret_matcher = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&secret_patterns)
            .map_err(|e| SecretError::MatcherBuild(e.to_string()))?;

        for pat in &mut secret_patterns {
            pat.zeroize();
        }

        Ok(SecretVault {
            bindings: self.bindings,
            placeholder_matcher: Some(placeholder_matcher),
            secret_matcher: Some(secret_matcher),
            scrub_entries,
            mismatch_action: self.mismatch_action,
        })
    }
}

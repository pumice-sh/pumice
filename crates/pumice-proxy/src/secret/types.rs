use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::SecretError;
use crate::policy::{
    HostPattern, normalize_and_validate_http_method, normalize_and_validate_methods,
    normalize_http_path, path_matches_prefix, validate_path_prefixes,
};

/// Minimum length in bytes for a caller-provided placeholder token to prevent accidental
/// matching of short common words.
pub const MIN_PLACEHOLDER_LEN: usize = 8;

/// Prefix used for auto-generated high-entropy opaque placeholder tokens.
pub const GENERATED_PLACEHOLDER_PREFIX: &str = "pumice_secret_";

/// Host-side real credential material that is zeroized on drop and always redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Wrap a raw secret string after validating it is non-empty and contains no CR/LF/NUL bytes.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidSecretValue`] if the value is empty or contains `\r`, `\n`,
    /// or `\0`.
    pub fn try_new(name: &str, value: impl Into<String>) -> Result<Self, SecretError> {
        let inner = value.into();
        if inner.is_empty() {
            return Err(SecretError::InvalidSecretValue {
                name: name.to_owned(),
                reason: "secret value cannot be empty",
            });
        }
        if inner.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(SecretError::InvalidSecretValue {
                name: name.to_owned(),
                reason: "secret value cannot contain CR, LF, or NUL bytes",
            });
        }
        Ok(Self { inner })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([REDACTED])")
    }
}

/// Opaque placeholder token safe to inject into guest environment variables and snapshots.
///
/// Generated tokens use the prefix `pumice_secret_` followed by 32 CSPRNG hex characters
/// (unreserved ASCII characters that survive URL and header transport intact).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PlaceholderToken(String);

impl PlaceholderToken {
    /// Generate a fresh high-entropy opaque placeholder token.
    #[must_use]
    pub fn generate() -> Self {
        Self(format!(
            "{GENERATED_PLACEHOLDER_PREFIX}{}",
            Uuid::new_v4().simple()
        ))
    }

    /// Validate a caller-supplied placeholder token.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidPlaceholder`] if shorter than [`MIN_PLACEHOLDER_LEN`],
    /// non-ASCII, or containing whitespace/control characters.
    pub fn try_new(token: impl Into<String>) -> Result<Self, SecretError> {
        let s = token.into();
        if s.len() < MIN_PLACEHOLDER_LEN {
            return Err(SecretError::InvalidPlaceholder {
                reason: "placeholder token must be at least 8 bytes",
            });
        }
        if !s.is_ascii()
            || s.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(SecretError::InvalidPlaceholder {
                reason: "placeholder token must contain only printable non-whitespace ASCII",
            });
        }
        Ok(Self(s))
    }

    /// Borrow the token string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for PlaceholderToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlaceholderToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for PlaceholderToken {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<PlaceholderToken> for String {
    fn from(value: PlaceholderToken) -> Self {
        value.0
    }
}

/// Request components where a secret's placeholder may be substituted on allowlisted hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectionTargets {
    #[serde(default)]
    headers: bool,
    #[serde(default)]
    query: bool,
    #[serde(default)]
    body: bool,
}

impl Default for InjectionTargets {
    fn default() -> Self {
        Self::headers_only()
    }
}

impl InjectionTargets {
    /// Permit substitution only in HTTP headers (including decoded `Authorization: Basic`
    /// credentials). Recommended default to keep secrets out of URLs and bodies.
    #[must_use]
    pub const fn headers_only() -> Self {
        Self {
            headers: true,
            query: false,
            body: false,
        }
    }

    /// Permit substitution in HTTP headers and request bodies.
    #[must_use]
    pub const fn headers_and_body() -> Self {
        Self {
            headers: true,
            query: false,
            body: true,
        }
    }

    /// Permit substitution in HTTP headers, URL path/query, and request bodies.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            headers: true,
            query: true,
            body: true,
        }
    }

    /// Enable header substitution (including `Authorization: Basic`).
    #[must_use]
    pub const fn with_headers(mut self) -> Self {
        self.headers = true;
        self
    }

    /// Enable URL path/query substitution.
    #[must_use]
    pub const fn with_query(mut self) -> Self {
        self.query = true;
        self
    }

    /// Enable request body substitution.
    #[must_use]
    pub const fn with_body(mut self) -> Self {
        self.body = true;
        self
    }

    /// Return whether header substitution is enabled.
    #[must_use]
    pub const fn allows_headers(&self) -> bool {
        self.headers
    }

    /// Return whether query substitution is enabled.
    #[must_use]
    pub const fn allows_query(&self) -> bool {
        self.query
    }

    /// Return whether body substitution is enabled.
    #[must_use]
    pub const fn allows_body(&self) -> bool {
        self.body
    }

    pub(super) const fn allows_location(&self, location: RequestLocation) -> bool {
        match location {
            RequestLocation::Headers => self.headers,
            RequestLocation::Query => self.query,
            RequestLocation::Body => self.body,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestLocation {
    Headers,
    Query,
    Body,
}

impl RequestLocation {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::Query => "query",
            Self::Body => "body",
        }
    }
}

/// Action taken when a registered placeholder appears on a request whose destination host or
/// request component is not authorized for that secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderMismatchAction {
    /// Reject the outbound request with `403 Forbidden` (recommended zero-trust default).
    #[default]
    RejectRequest,
    /// Leave the opaque placeholder untouched and forward the request without substituting the
    /// real secret.
    LeaveOpaque,
}

/// Binding between a logical secret name, an opaque guest placeholder, the host-side real
/// credential, and the exact host/method/path allowlist where injection is permitted.
#[derive(Clone)]
pub struct SecretBinding {
    pub(super) name: String,
    pub(super) placeholder: PlaceholderToken,
    pub(super) secret: SecretValue,
    allowed_hosts: Vec<HostPattern>,
    pub(super) targets: InjectionTargets,
    pub(super) allowed_methods: Vec<String>,
    pub(super) allowed_path_prefixes: Vec<String>,
}

impl SecretBinding {
    /// Construct a validated [`SecretBinding`].
    ///
    /// # Errors
    /// Returns [`SecretError`] if `name` is invalid, `secret` is invalid, or `allowed_hosts` is
    /// empty.
    pub fn try_new(
        name: impl Into<String>,
        placeholder: PlaceholderToken,
        secret: SecretValue,
        allowed_hosts: Vec<HostPattern>,
        targets: InjectionTargets,
    ) -> Result<Self, SecretError> {
        let name = name.into();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(SecretError::InvalidName {
                name,
                reason: "secret name must be non-empty ASCII alphanumeric, `_`, `-`, or `.`",
            });
        }
        if allowed_hosts.is_empty() {
            return Err(SecretError::EmptyAllowedHosts { name });
        }
        Ok(Self {
            name,
            placeholder,
            secret,
            allowed_hosts,
            targets,
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
        })
    }

    /// Construct a validated [`SecretBinding`] scoped to explicit HTTP methods and URL path
    /// prefixes.
    ///
    /// Empty `allowed_methods` permits all HTTP methods; empty `allowed_path_prefixes` permits all
    /// paths.
    ///
    /// # Errors
    /// Returns [`SecretError`] if `name`, `allowed_hosts`, `allowed_methods`, or
    /// `allowed_path_prefixes` are invalid.
    pub fn try_new_scoped(
        name: impl Into<String>,
        placeholder: PlaceholderToken,
        secret: SecretValue,
        allowed_hosts: Vec<HostPattern>,
        targets: InjectionTargets,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Result<Self, SecretError> {
        Self::try_new(name, placeholder, secret, allowed_hosts, targets)?
            .with_scope(allowed_methods, allowed_path_prefixes)
    }

    /// Restrict this [`SecretBinding`] to specific HTTP methods (normalized to uppercase ASCII)
    /// and URL path prefixes (each starting with `/`).
    ///
    /// Empty `allowed_methods` permits any HTTP method; empty `allowed_path_prefixes` permits any
    /// URL path.
    ///
    /// # Errors
    /// Returns [`SecretError::InvalidScope`] if any method token or path prefix is invalid.
    pub fn with_scope(
        mut self,
        allowed_methods: Vec<String>,
        allowed_path_prefixes: Vec<String>,
    ) -> Result<Self, SecretError> {
        let normalized_methods =
            normalize_and_validate_methods(&allowed_methods).map_err(|(_, reason)| {
                SecretError::InvalidScope {
                    name: self.name.clone(),
                    reason,
                }
            })?;
        let validated_prefixes =
            validate_path_prefixes(&allowed_path_prefixes).map_err(|(_, reason)| {
                SecretError::InvalidScope {
                    name: self.name.clone(),
                    reason,
                }
            })?;
        self.allowed_methods = normalized_methods;
        self.allowed_path_prefixes = validated_prefixes;
        Ok(self)
    }

    /// Logical name of this secret (for example `OPENAI_API_KEY`).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Opaque guest-visible placeholder token.
    #[must_use]
    pub fn placeholder(&self) -> &PlaceholderToken {
        &self.placeholder
    }

    /// Allowed destination host patterns for this secret.
    #[must_use]
    pub fn allowed_hosts(&self) -> &[HostPattern] {
        &self.allowed_hosts
    }

    /// Request components where this secret may be substituted.
    #[must_use]
    pub const fn targets(&self) -> InjectionTargets {
        self.targets
    }

    /// Allowed HTTP methods for this secret (empty = all methods).
    #[must_use]
    pub fn allowed_methods(&self) -> &[String] {
        &self.allowed_methods
    }

    /// Allowed URL path prefixes for this secret (empty = all paths).
    #[must_use]
    pub fn allowed_path_prefixes(&self) -> &[String] {
        &self.allowed_path_prefixes
    }

    /// Return `true` if this secret is authorized for injection on `target_host`.
    #[must_use]
    pub fn allows_host(&self, target_host: &str) -> bool {
        self.allowed_hosts
            .iter()
            .any(|pattern| pattern.matches_host(target_host))
    }

    /// Return `true` if this secret is authorized for HTTP `method`.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.allows_method_opt(Some(method))
    }

    /// Return `true` if this secret is authorized for request `path` (query string stripped).
    #[must_use]
    pub fn allows_path(&self, path: &str) -> bool {
        if self.allowed_path_prefixes.is_empty() {
            return true;
        }
        let Ok(norm_path) = normalize_http_path(path) else {
            return false;
        };
        self.allowed_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(&norm_path, prefix))
    }

    fn allows_method_opt(&self, method: Option<&str>) -> bool {
        if self.allowed_methods.is_empty() {
            return true;
        }
        let Some(raw_method) = method else {
            return false;
        };
        let Ok(upper) = normalize_and_validate_http_method(raw_method) else {
            return false;
        };
        self.allowed_methods.iter().any(|m| m == &upper)
    }

    pub(super) fn allows_scope_opt(&self, method: Option<&str>, path: &str) -> bool {
        self.allows_method_opt(method) && self.allows_path(path)
    }
}

impl fmt::Debug for SecretBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBinding")
            .field("name", &self.name)
            .field("placeholder", &self.placeholder)
            .field("secret", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("targets", &self.targets)
            .field("allowed_methods", &self.allowed_methods)
            .field("allowed_path_prefixes", &self.allowed_path_prefixes)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct EncodedScrubPair {
    pub(super) secret_names: Vec<String>,
    pub(super) encoded_real: SecretValue,
    pub(super) encoded_placeholder: String,
}

impl fmt::Debug for EncodedScrubPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncodedScrubPair")
            .field("secret_names", &self.secret_names)
            .field("encoded_real", &"[REDACTED]")
            .finish()
    }
}

/// Summary of secrets injected into an outbound HTTP request (names only — never values).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectionReport {
    /// Deduplicated names of secrets substituted into the outbound request.
    pub injected_secret_names: Vec<String>,
    pub(super) encoded_pairs: Vec<EncodedScrubPair>,
}

/// Summary of real secret values scrubbed out of an inbound HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScrubReport {
    /// Deduplicated names of secrets scrubbed from the response.
    pub scrubbed_secret_names: Vec<String>,
    /// Total number of secret occurrences replaced with opaque placeholders.
    pub occurrences: usize,
}

#[derive(Clone)]
pub(super) struct ScrubEntry {
    pub(super) secret_name: String,
    pub(super) placeholder: String,
}

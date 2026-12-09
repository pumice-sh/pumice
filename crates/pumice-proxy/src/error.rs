use std::net::IpAddr;
use std::path::PathBuf;

use thiserror::Error;

use crate::ssrf::ForbiddenIpReason;

/// Errors returned when parsing or validating egress policies, hosts, CIDRs, or ports.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// A host pattern string was empty or structurally invalid.
    #[error("invalid host pattern `{input}`: {reason}")]
    InvalidHostPattern {
        /// Original caller-provided host pattern.
        input: String,
        /// Human-readable reason the pattern was rejected.
        reason: &'static str,
    },

    /// A CIDR specification was malformed or had an out-of-range prefix length.
    #[error("invalid CIDR `{input}`: {reason}")]
    InvalidCidr {
        /// Original caller-provided CIDR string.
        input: String,
        /// Human-readable reason the CIDR was rejected.
        reason: &'static str,
    },

    /// A port or port specification was invalid (for example port 0 or non-numeric).
    #[error("invalid port specification `{input}`: {reason}")]
    InvalidPort {
        /// Original caller-provided port specification.
        input: String,
        /// Human-readable reason the port was rejected.
        reason: &'static str,
    },

    /// A sandbox identifier was empty or contained disallowed characters.
    #[error("invalid sandbox id `{input}`: {reason}")]
    InvalidSandboxId {
        /// Original caller-provided sandbox ID.
        input: String,
        /// Human-readable reason the ID was rejected.
        reason: &'static str,
    },

    /// An L7 HTTP capability rule was malformed (for example empty methods or invalid path prefix).
    #[error("invalid HTTP capability rule `{input}`: {reason}")]
    InvalidCapabilityRule {
        /// Original caller-provided method or path prefix.
        input: String,
        /// Human-readable reason the rule was rejected.
        reason: &'static str,
    },

    /// An outbound HTTP request violated the configured L7 capability or read-only host policy.
    #[error("HTTP capability denied for `{method} {host}{path}`: {reason}")]
    CapabilityDenied {
        /// Normalized destination host.
        host: String,
        /// Normalized HTTP method.
        method: String,
        /// Normalized request path (query string stripped).
        path: String,
        /// Human-readable reason the capability check failed.
        reason: &'static str,
    },
}

/// Errors returned when constructing or registering secrets and placeholders.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretError {
    /// Secret name was empty or contained invalid characters.
    #[error("invalid secret name `{name}`: {reason}")]
    InvalidName {
        /// Caller-provided secret name.
        name: String,
        /// Human-readable reason the name was rejected.
        reason: &'static str,
    },

    /// Secret value was empty or contained forbidden characters.
    #[error("invalid secret value for `{name}`: {reason}")]
    InvalidSecretValue {
        /// Secret name (never the secret value).
        name: String,
        /// Human-readable reason the value was rejected.
        reason: &'static str,
    },

    /// Placeholder token was empty, too short, or contained forbidden characters.
    #[error("invalid placeholder token: {reason}")]
    InvalidPlaceholder {
        /// Human-readable reason the placeholder was rejected.
        reason: &'static str,
    },

    /// Secret binding had no allowed host patterns.
    #[error("secret `{name}` must specify at least one allowed host pattern")]
    EmptyAllowedHosts {
        /// Secret name.
        name: String,
    },

    /// Two bindings in the same vault used the same secret name.
    #[error("duplicate secret name `{name}`")]
    DuplicateName {
        /// Duplicate secret name.
        name: String,
    },

    /// Two bindings in the same vault used identical or overlapping placeholder tokens.
    #[error("conflicting placeholder token for secret `{name}`: {reason}")]
    ConflictingPlaceholder {
        /// Secret name whose placeholder conflicted.
        name: String,
        /// Description of the conflict.
        reason: &'static str,
    },

    /// Failed to compile the multi-pattern substitution automaton.
    #[error("failed to build secret matcher: {0}")]
    MatcherBuild(String),

    /// Secret method or path prefix scope configuration was invalid.
    #[error("invalid scope for secret `{name}`: {reason}")]
    InvalidScope {
        /// Secret name.
        name: String,
        /// Human-readable reason the scope was rejected.
        reason: &'static str,
    },
}

/// Errors returned when inspecting or rewriting an outbound HTTP request for secret injection.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretInjectionError {
    /// A registered placeholder appeared on a request targeting a host outside that secret's
    /// allowlist.
    #[error("secret `{secret_name}` is not authorized for host `{target_host}`")]
    HostMismatch {
        /// Name of the secret whose placeholder was detected.
        secret_name: String,
        /// Normalized destination host of the outbound request.
        target_host: String,
    },

    /// A registered placeholder appeared on a request whose HTTP method or path fell outside that
    /// secret's configured scope.
    #[error(
        "secret `{secret_name}` is not authorized for `{method} {target_host}{path}`: {reason}"
    )]
    ScopeDenied {
        /// Name of the secret whose placeholder was detected.
        secret_name: String,
        /// Normalized destination host of the outbound request.
        target_host: String,
        /// Normalized HTTP method of the outbound request.
        method: String,
        /// Normalized request path (query string stripped).
        path: String,
        /// Human-readable reason the scope rejected the request.
        reason: &'static str,
    },

    /// A registered placeholder appeared in a request component (such as query or body) not
    /// enabled in that secret's injection targets.
    #[error("secret `{secret_name}` is not permitted in request {location}")]
    TargetDisallowed {
        /// Name of the secret whose placeholder was detected.
        secret_name: String,
        /// Request component (`headers`, `query`, or `body`).
        location: &'static str,
    },

    /// Substituting the real secret produced an invalid HTTP header value or URI.
    #[error("substituting secret `{secret_name}` produced an invalid HTTP {location}")]
    InvalidRewrittenHttp {
        /// Name of the secret.
        secret_name: String,
        /// Request component (`header` or `uri`).
        location: &'static str,
    },
}

/// Errors returned by DNS resolution and IP validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolveError {
    /// DNS lookup failed at the OS or resolver layer.
    #[error("dns lookup failed for `{host}`: {reason}")]
    LookupFailed {
        /// Hostname that failed to resolve.
        host: String,
        /// Underlying failure message.
        reason: String,
    },

    /// DNS lookup timed out.
    #[error("dns lookup timed out for `{host}`")]
    TimedOut {
        /// Hostname that timed out.
        host: String,
    },

    /// DNS lookup succeeded but returned zero IP addresses.
    #[error("dns lookup returned no addresses for `{host}`")]
    NoAddresses {
        /// Hostname with empty resolution result.
        host: String,
    },
}

/// Reason a target was rejected during host policy evaluation or resolved-IP SSRF validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValidationError {
    /// Target host or port was denied by the default-deny egress policy.
    #[error("egress policy denied `{host}:{port}`: {reason}")]
    PolicyDenied {
        /// Normalized host.
        host: String,
        /// Destination port.
        port: u16,
        /// Reason the policy denied the target.
        reason: &'static str,
    },

    /// Target IP or resolved IP was blocked by the SSRF / private-IP guard.
    #[error("ssrf guard blocked `{host}` resolved to `{ip}` ({reason})")]
    SsrfBlocked {
        /// Normalized host.
        host: String,
        /// Blocked IP address.
        ip: IpAddr,
        /// Classification of the forbidden IP range.
        reason: ForbiddenIpReason,
    },

    /// Hostname failed DNS resolution.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
}

/// Errors returned when configuring upstream TLS trust stores or generating MITM certificates.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsError {
    /// Failed to read a custom root CA certificate file.
    #[error("failed to read CA certificate file `{path}`: {source}")]
    Io {
        /// Filesystem path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },

    /// Failed to parse PEM or DER X.509 certificate material.
    #[error("invalid X.509 certificate data: {0}")]
    InvalidCertificate(String),

    /// Upstream TLS root trust store ended up empty.
    #[error("upstream TLS root certificate store cannot be empty")]
    EmptyRootStore,

    /// Failed to construct rustls client or server configuration.
    #[error("failed to build TLS configuration: {0}")]
    RustlsConfig(String),

    /// Upstream or guest TLS handshake failed or timed out.
    #[error("TLS handshake failed: {0}")]
    Handshake(String),

    /// Failed to generate or sign an ephemeral CA or leaf X.509 certificate.
    #[error("certificate generation failed: {0}")]
    CertGeneration(String),

    /// Target host could not be represented as a valid TLS SNI/SAN server name.
    #[error("invalid TLS server name `{host}`")]
    InvalidServerName {
        /// Normalized host string.
        host: String,
    },
}

/// Top-level errors for proxy configuration, startup, and lifecycle operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// Policy parsing or validation error.
    #[error(transparent)]
    Policy(#[from] PolicyError),

    /// Secret vault configuration error.
    #[error(transparent)]
    Secret(#[from] SecretError),

    /// TLS or certificate authority configuration error.
    #[error(transparent)]
    Tls(#[from] TlsError),

    /// Configuration file or secret source loading error.
    #[error("configuration error: {0}")]
    Config(String),

    /// Sandbox was not found in the registry.
    #[error("sandbox `{0}` not registered")]
    SandboxNotFound(String),

    /// Network listener or I/O error.
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
}

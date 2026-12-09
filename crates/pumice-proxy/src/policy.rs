use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::PolicyError;
use crate::ssrf::{
    ForbiddenIpReason, canonicalize_ip, classify_forbidden_ip, is_cloud_metadata_ip,
    is_loopback_canonical,
};

/// IPv4 or IPv6 CIDR block with canonical masked network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNet {
    /// IPv4 network prefix (`0..=32`).
    V4 {
        /// Masked network address (`addr & mask`).
        network: Ipv4Addr,
        /// Prefix length in bits (`0..=32`).
        prefix_len: u8,
    },
    /// IPv6 network prefix (`0..=128`).
    V6 {
        /// Masked network address (`addr & mask`).
        network: Ipv6Addr,
        /// Prefix length in bits (`0..=128`).
        prefix_len: u8,
    },
}

impl IpNet {
    /// Construct a new IPv4 CIDR, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCidr`] if `prefix_len > 32`.
    pub fn new_v4(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, PolicyError> {
        if prefix_len > 32 {
            return Err(PolicyError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv4 prefix length must be <= 32",
            });
        }
        let mask = ipv4_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self::V4 {
            network,
            prefix_len,
        })
    }

    /// Construct a new IPv6 CIDR, masking host bits to zero.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCidr`] if `prefix_len > 128`.
    pub fn new_v6(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, PolicyError> {
        if prefix_len > 128 {
            return Err(PolicyError::InvalidCidr {
                input: format!("{addr}/{prefix_len}"),
                reason: "IPv6 prefix length must be <= 128",
            });
        }
        let mask = ipv6_mask(prefix_len);
        let network = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self::V6 {
            network,
            prefix_len,
        })
    }

    /// Return `true` if `ip` (after IPv4-mapped canonicalization) falls inside this CIDR.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        match (self, canonical) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(*prefix_len)) == u32::from(*network),
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(*prefix_len)) == u128::from(*network),
            _ => false,
        }
    }
}

impl FromStr for IpNet {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        let Some((addr_str, prefix_str)) = trimmed.split_once('/') else {
            return Err(PolicyError::InvalidCidr {
                input: s.to_owned(),
                reason: "missing `/prefix` length",
            });
        };
        let prefix_len: u8 = prefix_str.parse().map_err(|_| PolicyError::InvalidCidr {
            input: s.to_owned(),
            reason: "prefix length is not a valid unsigned integer",
        })?;
        let addr: IpAddr = addr_str.parse().map_err(|_| PolicyError::InvalidCidr {
            input: s.to_owned(),
            reason: "invalid IP address before `/`",
        })?;
        match addr {
            IpAddr::V4(v4) => Self::new_v4(v4, prefix_len),
            IpAddr::V6(v6) => Self::new_v6(v6, prefix_len),
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{network}/{prefix_len}"),
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

/// Host matching pattern in an egress or per-secret allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HostPattern {
    /// Exact ASCII lowercase hostname (e.g. `api.openai.com`).
    ExactDomain(String),
    /// Subdomain wildcard (e.g. `*.github.com` matches `api.github.com` and `a.b.github.com`,
    /// but does NOT match the apex `github.com`).
    WildcardSubdomain(String),
    /// Exact IP address (canonicalized: `::ffff:a.b.c.d` becomes `a.b.c.d`).
    Ip(IpAddr),
    /// IPv4 or IPv6 CIDR block (e.g. `93.184.216.0/24`).
    Cidr(IpNet),
}

impl HostPattern {
    /// Return `true` if `host` (normalized domain or IP literal) matches this pattern.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        let Ok(normalized) = normalize_host(host) else {
            return false;
        };
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return self.matches_ip(ip);
        }
        match self {
            Self::ExactDomain(domain) => normalized == *domain,
            Self::WildcardSubdomain(suffix) => {
                normalized.len() > suffix.len() + 1
                    && normalized.ends_with(suffix.as_str())
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.'
            }
            Self::Ip(_) | Self::Cidr(_) => false,
        }
    }

    /// Return `true` if `ip` matches an explicit [`HostPattern::Ip`] or [`HostPattern::Cidr`].
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        match self {
            Self::Ip(allowed) => canonical == *allowed,
            Self::Cidr(net) => net.contains(canonical),
            Self::ExactDomain(_) | Self::WildcardSubdomain(_) => false,
        }
    }
}

impl FromStr for HostPattern {
    type Err = PolicyError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "host pattern cannot be empty",
            });
        }
        if trimmed == "*" {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "bare `*` wildcard is forbidden under default-deny policy",
            });
        }

        if trimmed.starts_with('[') || trimmed.ends_with(']') {
            let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "mismatched `[` / `]` brackets in host pattern",
                });
            };
            if inner.contains('/') {
                let net: IpNet = inner.parse()?;
                return match net {
                    IpNet::V6 { prefix_len: 0, .. } => Err(PolicyError::InvalidCidr {
                        input: raw.to_owned(),
                        reason: "`/0` global CIDR is forbidden under default-deny policy",
                    }),
                    IpNet::V6 { .. } => Ok(Self::Cidr(net)),
                    IpNet::V4 { .. } => Err(PolicyError::InvalidHostPattern {
                        input: raw.to_owned(),
                        reason: "square brackets are only valid for IPv6 literals or CIDRs",
                    }),
                };
            }
            let v6: Ipv6Addr = inner.parse().map_err(|_| PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "square brackets must contain a valid IPv6 address or CIDR",
            })?;
            return Ok(Self::Ip(canonicalize_ip(IpAddr::V6(v6))));
        }

        if trimmed.contains('/') {
            let net: IpNet = trimmed.parse()?;
            if matches!(
                net,
                IpNet::V4 { prefix_len: 0, .. } | IpNet::V6 { prefix_len: 0, .. }
            ) {
                return Err(PolicyError::InvalidCidr {
                    input: raw.to_owned(),
                    reason: "`/0` global CIDR is forbidden under default-deny policy",
                });
            }
            return Ok(Self::Cidr(net));
        }

        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Self::Ip(canonicalize_ip(ip)));
        }

        if let Some(rest) = trimmed.strip_prefix("*.") {
            if rest.contains('*') {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "only a single leading `*.` wildcard is permitted",
                });
            }
            let normalized = validate_domain_name(rest, raw)?;
            if !normalized.contains('.') {
                return Err(PolicyError::InvalidHostPattern {
                    input: raw.to_owned(),
                    reason: "wildcard pattern must include at least a second-level domain",
                });
            }
            return Ok(Self::WildcardSubdomain(normalized));
        }

        if trimmed.contains('*') {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "wildcards are only valid as a leading `*.` subdomain prefix",
            });
        }

        let normalized = validate_domain_name(trimmed, raw)?;
        Ok(Self::ExactDomain(normalized))
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExactDomain(d) => f.write_str(d),
            Self::WildcardSubdomain(suffix) => write!(f, "*.{suffix}"),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Cidr(net) => write!(f, "{net}"),
        }
    }
}

impl Serialize for HostPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for HostPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// # Errors
/// Returns [`PolicyError::InvalidHostPattern`] if the host is empty or syntactically invalid.
pub(crate) fn normalize_host(raw: &str) -> Result<String, PolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "host cannot be empty",
        });
    }

    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.contains('%') {
            return Err(PolicyError::InvalidHostPattern {
                input: raw.to_owned(),
                reason: "IPv6 zone identifiers are not permitted",
            });
        }
        let ip: Ipv6Addr = inner.parse().map_err(|_| PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "invalid bracketed IPv6 address",
        })?;
        return Ok(canonicalize_ip(IpAddr::V6(ip)).to_string());
    }

    if trimmed.contains('%') {
        return Err(PolicyError::InvalidHostPattern {
            input: raw.to_owned(),
            reason: "IPv6 zone identifiers are not permitted",
        });
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(canonicalize_ip(ip).to_string());
    }

    validate_domain_name(trimmed, raw)
}

fn validate_domain_name(candidate: &str, original: &str) -> Result<String, PolicyError> {
    if !candidate.is_ascii() {
        return Err(PolicyError::InvalidHostPattern {
            input: original.to_owned(),
            reason: "non-ASCII hostnames must be punycode-encoded",
        });
    }

    let without_trailing = candidate.strip_suffix('.').unwrap_or(candidate);
    if without_trailing.is_empty() || without_trailing.len() > 253 {
        return Err(PolicyError::InvalidHostPattern {
            input: original.to_owned(),
            reason: "hostname length out of bounds (1..=253)",
        });
    }

    for label in without_trailing.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "empty or overlong DNS label",
            });
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "DNS label cannot start or end with `-`",
            });
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(PolicyError::InvalidHostPattern {
                input: original.to_owned(),
                reason: "DNS label contains disallowed character",
            });
        }
    }

    Ok(without_trailing.to_ascii_lowercase())
}

/// Allowed destination ports for an [`AllowRule`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PortFilter {
    /// Standard HTTP and HTTPS ports (`80` and `443`).
    #[default]
    DefaultWeb,
    /// One specific non-zero port.
    Exact(u16),
    /// Explicit set of allowed non-zero ports.
    Set(BTreeSet<u16>),
    /// Any non-zero port (`1..=65535`).
    Any,
}

impl PortFilter {
    /// Construct a [`PortFilter::Exact`] after validating `port != 0`.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if `port == 0`.
    pub fn exact(port: u16) -> Result<Self, PolicyError> {
        if port == 0 {
            return Err(PolicyError::InvalidPort {
                input: "0".to_owned(),
                reason: "port 0 is not valid",
            });
        }
        Ok(Self::Exact(port))
    }

    /// Construct a [`PortFilter::Set`] from an iterator of non-zero ports.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if empty or contains port 0.
    pub fn from_ports(ports: impl IntoIterator<Item = u16>) -> Result<Self, PolicyError> {
        let set: BTreeSet<u16> = ports.into_iter().collect();
        if set.is_empty() {
            return Err(PolicyError::InvalidPort {
                input: String::new(),
                reason: "port set cannot be empty",
            });
        }
        if set.contains(&0) {
            return Err(PolicyError::InvalidPort {
                input: "0".to_owned(),
                reason: "port 0 is not valid",
            });
        }
        Ok(Self::Set(set))
    }

    /// Return `true` if `port` is permitted by this filter.
    #[must_use]
    pub fn allows(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        match self {
            Self::DefaultWeb => matches!(port, 80 | 443),
            Self::Exact(p) => *p == port,
            Self::Set(set) => set.contains(&port),
            Self::Any => true,
        }
    }
}

/// Single allowlist rule pairing a [`HostPattern`] with a [`PortFilter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowRule {
    /// Allowed host or CIDR pattern.
    pub pattern: HostPattern,
    /// Allowed destination port(s).
    pub ports: PortFilter,
}

impl AllowRule {
    /// Create a rule allowing `pattern` on default web ports (`80`, `443`).
    #[must_use]
    pub fn new(pattern: HostPattern) -> Self {
        Self {
            pattern,
            ports: PortFilter::DefaultWeb,
        }
    }

    /// Create a rule allowing `pattern` on explicit `ports`.
    #[must_use]
    pub fn with_ports(pattern: HostPattern, ports: PortFilter) -> Self {
        Self { pattern, ports }
    }

    /// Parse a compact allowlist spec such as `"api.openai.com"`, `"*.github.com:443"`,
    /// `"93.184.216.0/24"`, `"[2606:4700:4700::1111]:443"`, or `"api.example.com:*"`.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if the host, CIDR, or port portion is invalid.
    pub fn parse_spec(spec: &str) -> Result<Self, PolicyError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidHostPattern {
                input: spec.to_owned(),
                reason: "allow rule spec cannot be empty",
            });
        }

        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((ip_part, after)) = rest.split_once(']') else {
                return Err(PolicyError::InvalidHostPattern {
                    input: spec.to_owned(),
                    reason: "unclosed `[` in IPv6 host spec",
                });
            };
            let pattern: HostPattern = format!("[{ip_part}]").parse()?;
            if after.is_empty() {
                return Ok(Self::new(pattern));
            }
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(PolicyError::InvalidPort {
                    input: spec.to_owned(),
                    reason: "expected `:port` after bracketed IPv6 address",
                });
            };
            let ports = parse_port_spec(port_str)?;
            return Ok(Self::with_ports(pattern, ports));
        }

        if trimmed.matches(':').count() > 1 {
            let pattern: HostPattern = trimmed.parse()?;
            return Ok(Self::new(pattern));
        }

        if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
            let pattern: HostPattern = host_part.parse()?;
            let ports = parse_port_spec(port_part)?;
            return Ok(Self::with_ports(pattern, ports));
        }

        let pattern: HostPattern = trimmed.parse()?;
        Ok(Self::new(pattern))
    }

    /// Return `true` if this rule permits `host` on `port`.
    #[must_use]
    pub fn matches_host_and_port(&self, host: &str, port: u16) -> bool {
        self.ports.allows(port) && self.pattern.matches_host(host)
    }

    /// Return `true` if this rule explicitly matches `ip` (via [`HostPattern::Ip`] or
    /// [`HostPattern::Cidr`]) and `port`.
    #[must_use]
    pub fn matches_explicit_ip_and_port(&self, ip: IpAddr, port: u16) -> bool {
        self.ports.allows(port) && self.pattern.matches_ip(ip)
    }
}

fn parse_port_spec(spec: &str) -> Result<PortFilter, PolicyError> {
    if spec == "*" {
        return Ok(PortFilter::Any);
    }
    let port: u16 = spec.parse().map_err(|_| PolicyError::InvalidPort {
        input: spec.to_owned(),
        reason: "port must be 1..=65535 or `*`",
    })?;
    PortFilter::exact(port)
}

/// Controls how private, loopback, link-local, and reserved IPs are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PrivateIpPolicy {
    /// Block all non-globally-routable IPs (loopback, RFC 1918, metadata, CGNAT, reserved),
    /// even if an allowlist rule mentions them. Recommended production default.
    #[default]
    BlockAll,
    /// Allow loopback (`127.0.0.0/8`, `::1`) when matched by an allowlist rule (for local test
    /// harnesses or local inference servers), while still blocking RFC 1918, cloud metadata,
    /// CGNAT, and all other non-public ranges.
    AllowLoopbackOnly,
    /// Allow a non-public IP only when explicitly matched by an `Ip` or `Cidr` allowlist rule.
    /// Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) remain blocked
    /// unless matched by an exact `/32` or `/128` or exact `Ip` rule. Domain-resolved private IPs
    /// remain blocked to prevent DNS rebinding.
    AllowExplicitCidrs,
}

/// Controls whether HTTP `CONNECT` tunneling is permitted for allowlisted targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectMode {
    /// Allow `CONNECT` tunnels to targets permitted by the egress policy.
    #[default]
    Allowed,
    /// Reject all `CONNECT` tunneling requests.
    Denied,
}

/// Outcome of evaluating an egress request against [`EgressPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Request is permitted by policy.
    Allow,
    /// Request is denied because no allowlist rule matched or tunneling is disabled.
    DenyPolicy {
        /// Human-readable reason for the denial.
        reason: &'static str,
    },
    /// Request is denied because the target or resolved IP fell into a forbidden range.
    DenySsrf {
        /// Blocked IP address.
        ip: IpAddr,
        /// Reason the IP was blocked.
        reason: ForbiddenIpReason,
    },
}

/// L7 HTTP capability rule restricting allowed HTTP methods and URL path prefixes for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HttpCapabilityRule {
    /// Target host or CIDR pattern to which this capability rule applies.
    pub host: HostPattern,
    /// Non-empty list of allowed HTTP methods (normalized to uppercase ASCII, e.g. `GET`, `HEAD`).
    pub methods: Vec<String>,
    /// Allowed URL path prefixes (each starting with `/`). Empty permits any path on the host.
    #[serde(default)]
    pub path_prefixes: Vec<String>,
}

impl HttpCapabilityRule {
    /// Construct and validate an [`HttpCapabilityRule`], normalizing `methods` to uppercase ASCII.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCapabilityRule`] if `methods` is empty, contains an invalid
    /// HTTP method token, or any entry in `path_prefixes` does not start with `/`.
    pub fn try_new(
        host: HostPattern,
        methods: Vec<String>,
        path_prefixes: Vec<String>,
    ) -> Result<Self, PolicyError> {
        Self {
            host,
            methods,
            path_prefixes,
        }
        .validated()
    }

    /// Validate and normalize an existing [`HttpCapabilityRule`].
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCapabilityRule`] if `methods` is empty, contains an invalid
    /// HTTP method token, or any entry in `path_prefixes` is invalid.
    pub fn validated(self) -> Result<Self, PolicyError> {
        if self.methods.is_empty() {
            return Err(PolicyError::InvalidCapabilityRule {
                input: self.host.to_string(),
                reason: "capability rule must specify at least one HTTP method",
            });
        }
        let normalized_methods = normalize_and_validate_methods(&self.methods)
            .map_err(|(input, reason)| PolicyError::InvalidCapabilityRule { input, reason })?;
        let validated_prefixes = validate_path_prefixes(&self.path_prefixes)
            .map_err(|(input, reason)| PolicyError::InvalidCapabilityRule { input, reason })?;
        Ok(Self {
            host: self.host,
            methods: normalized_methods,
            path_prefixes: validated_prefixes,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttpCapabilityRule {
    host: HostPattern,
    methods: Vec<String>,
    #[serde(default)]
    path_prefixes: Vec<String>,
}

impl<'de> Deserialize<'de> for HttpCapabilityRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawHttpCapabilityRule::deserialize(deserializer)?;
        Self::try_new(raw.host, raw.methods, raw.path_prefixes).map_err(serde::de::Error::custom)
    }
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

pub(crate) fn normalize_and_validate_http_method(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("HTTP method cannot be empty");
    }
    if !raw.bytes().all(is_http_token_byte) {
        return Err("HTTP method contains invalid token characters");
    }
    Ok(raw.to_ascii_uppercase())
}

pub(crate) fn normalize_and_validate_methods(
    methods: &[String],
) -> Result<Vec<String>, (String, &'static str)> {
    let mut normalized = Vec::with_capacity(methods.len());
    for m in methods {
        let upper = normalize_and_validate_http_method(m).map_err(|reason| (m.clone(), reason))?;
        if !normalized.contains(&upper) {
            normalized.push(upper);
        }
    }
    Ok(normalized)
}

pub(crate) fn validate_path_prefix(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err("path prefix must start with `/`");
    }
    if raw.bytes().any(|b| {
        b == b'\\' || b == b'?' || b == b'#' || b.is_ascii_control() || b.is_ascii_whitespace()
    }) {
        return Err("path prefix contains disallowed characters");
    }
    if raw.contains("//") {
        return Err("path prefix must not contain empty `//` segments");
    }
    for seg in raw.split('/').skip(1) {
        if seg == "." || seg == ".." {
            return Err("path prefix must be normalized without `.` or `..` segments");
        }
    }
    Ok(raw.to_owned())
}

pub(crate) fn validate_path_prefixes(
    prefixes: &[String],
) -> Result<Vec<String>, (String, &'static str)> {
    let mut validated = Vec::with_capacity(prefixes.len());
    for prefix in prefixes {
        let p = validate_path_prefix(prefix).map_err(|reason| (prefix.clone(), reason))?;
        if !validated.contains(&p) {
            validated.push(p);
        }
    }
    Ok(validated)
}

pub(crate) fn sanitize_path_for_error(raw: &str) -> String {
    raw.split(['?', '#']).next().unwrap_or("/").to_owned()
}

pub(crate) fn normalize_http_path(raw: &str) -> Result<String, &'static str> {
    let path_only = raw.split(['?', '#']).next().unwrap_or(raw);
    if path_only.is_empty() || !path_only.starts_with('/') {
        return Err("request path must start with `/`");
    }
    if path_only
        .bytes()
        .any(|b| b == b'\\' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("request path contains disallowed characters");
    }

    let mut segments: Vec<&str> = Vec::new();
    let mut trailing_slash = path_only.ends_with('/');

    for seg in path_only.split('/') {
        if seg.is_empty() {
            continue;
        }
        let lower = seg.to_ascii_lowercase();
        if (lower.contains("%2f") || lower.contains("%5c"))
            && (lower.contains('.') || lower.contains("%2e"))
        {
            return Err("request path contains encoded traversal sequence");
        }
        let dot_decoded = lower.replace("%2e", ".");
        if dot_decoded.contains(';') || dot_decoded.contains("%3b") {
            let matrix_base = dot_decoded
                .split(';')
                .next()
                .unwrap_or("")
                .split("%3b")
                .next()
                .unwrap_or("");
            if dot_decoded != matrix_base && (matrix_base == "." || matrix_base == "..") {
                return Err("request path contains matrix-parameter traversal sequence");
            }
        }
        if dot_decoded == "." {
            trailing_slash = true;
            continue;
        }
        if dot_decoded == ".." {
            if segments.pop().is_none() {
                return Err("request path traverses above root");
            }
            trailing_slash = true;
            continue;
        }
        segments.push(seg);
        trailing_slash = path_only.ends_with('/');
    }

    if segments.is_empty() {
        return Ok("/".to_owned());
    }
    let mut out = String::with_capacity(path_only.len());
    for seg in &segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}

pub(crate) fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return normalized_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        normalized_path.starts_with(prefix)
    } else {
        normalized_path == prefix
            || normalized_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Default-deny outbound egress policy for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    rules: Vec<AllowRule>,
    private_ip_policy: PrivateIpPolicy,
    connect_mode: ConnectMode,
    capabilities: Vec<HttpCapabilityRule>,
    read_only_hosts: Vec<HostPattern>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl EgressPolicy {
    /// Create a strict default-deny policy that permits zero outbound destinations.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            rules: Vec::new(),
            private_ip_policy: PrivateIpPolicy::BlockAll,
            connect_mode: ConnectMode::Allowed,
            capabilities: Vec::new(),
            read_only_hosts: Vec::new(),
        }
    }

    /// Start building an [`EgressPolicy`].
    #[must_use]
    pub fn builder() -> EgressPolicyBuilder {
        EgressPolicyBuilder::default()
    }

    /// Return the configured allowlist rules.
    #[must_use]
    pub fn rules(&self) -> &[AllowRule] {
        &self.rules
    }

    /// Return the configured [`PrivateIpPolicy`].
    #[must_use]
    pub fn private_ip_policy(&self) -> PrivateIpPolicy {
        self.private_ip_policy
    }

    /// Return the configured [`ConnectMode`].
    #[must_use]
    pub fn connect_mode(&self) -> ConnectMode {
        self.connect_mode
    }

    /// Return the configured L7 HTTP capability rules.
    #[must_use]
    pub fn capabilities(&self) -> &[HttpCapabilityRule] {
        &self.capabilities
    }

    /// Return the configured read-only host patterns (restricted to `GET` and `HEAD`).
    #[must_use]
    pub fn read_only_hosts(&self) -> &[HostPattern] {
        &self.read_only_hosts
    }

    /// Enforce L7 HTTP capability restrictions (`read_only_hosts` and `capabilities`) for an
    /// outbound HTTP or MITM HTTPS request.
    ///
    /// If neither `read_only_hosts` nor `capabilities` matches `host`, existing host-allowlist
    /// behavior is preserved and `Ok(())` is returned.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidHostPattern`] if `host` is malformed, or
    /// [`PolicyError::CapabilityDenied`] if the request violates `read_only_hosts` or a matching
    /// [`HttpCapabilityRule`].
    pub fn check_http_capability(
        &self,
        host: &str,
        method: &str,
        path: &str,
    ) -> Result<(), PolicyError> {
        let normalized_host = normalize_host(host)?;
        let normalized_method = normalize_and_validate_http_method(method).map_err(|reason| {
            PolicyError::CapabilityDenied {
                host: normalized_host.clone(),
                method: method.to_owned(),
                path: sanitize_path_for_error(path),
                reason,
            }
        })?;

        if self
            .read_only_hosts
            .iter()
            .any(|pattern| pattern.matches_host(&normalized_host))
            && !matches!(normalized_method.as_str(), "GET" | "HEAD")
        {
            return Err(PolicyError::CapabilityDenied {
                host: normalized_host,
                method: normalized_method,
                path: sanitize_path_for_error(path),
                reason: "host is restricted to read-only methods (GET, HEAD)",
            });
        }

        let matching_rules: Vec<&HttpCapabilityRule> = self
            .capabilities
            .iter()
            .filter(|rule| rule.host.matches_host(&normalized_host))
            .collect();
        if matching_rules.is_empty() {
            return Ok(());
        }

        let method_rules: Vec<&&HttpCapabilityRule> = matching_rules
            .iter()
            .filter(|rule| rule.methods.iter().any(|m| m == &normalized_method))
            .collect();
        if method_rules.is_empty() {
            return Err(PolicyError::CapabilityDenied {
                host: normalized_host,
                method: normalized_method,
                path: sanitize_path_for_error(path),
                reason: "HTTP method not permitted by capability policy",
            });
        }

        if method_rules
            .iter()
            .any(|rule| rule.path_prefixes.is_empty())
        {
            return Ok(());
        }

        let norm_path =
            normalize_http_path(path).map_err(|reason| PolicyError::CapabilityDenied {
                host: normalized_host.clone(),
                method: normalized_method.clone(),
                path: sanitize_path_for_error(path),
                reason,
            })?;

        let path_allowed = method_rules.iter().any(|rule| {
            rule.path_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(&norm_path, prefix))
        });
        if path_allowed {
            Ok(())
        } else {
            Err(PolicyError::CapabilityDenied {
                host: normalized_host,
                method: normalized_method,
                path: norm_path,
                reason: "request path not permitted by capability policy",
            })
        }
    }

    /// Evaluate a requested host and port BEFORE performing DNS resolution.
    ///
    /// Denying non-allowlisted domains here prevents compromised guests from using the proxy as a
    /// DNS exfiltration oracle.
    #[must_use]
    pub fn evaluate_host(&self, host: &str, port: u16) -> PolicyDecision {
        let Ok(normalized) = normalize_host(host) else {
            return PolicyDecision::DenyPolicy {
                reason: "malformed destination host",
            };
        };
        if port == 0 {
            return PolicyDecision::DenyPolicy {
                reason: "destination port 0 is forbidden",
            };
        }

        let matched = self
            .rules
            .iter()
            .any(|rule| rule.matches_host_and_port(&normalized, port));
        if !matched {
            return PolicyDecision::DenyPolicy {
                reason: "host or port not in allowlist",
            };
        }

        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return self.evaluate_resolved_ip(&normalized, ip, port);
        }

        PolicyDecision::Allow
    }

    /// Evaluate a resolved IP address for a previously allowlisted `host` and `port`.
    #[must_use]
    pub fn evaluate_resolved_ip(&self, host: &str, ip: IpAddr, port: u16) -> PolicyDecision {
        let canonical = canonicalize_ip(ip);
        let Some(reason) = classify_forbidden_ip(canonical) else {
            return PolicyDecision::Allow;
        };

        match self.private_ip_policy {
            PrivateIpPolicy::BlockAll => PolicyDecision::DenySsrf {
                ip: canonical,
                reason,
            },
            PrivateIpPolicy::AllowLoopbackOnly => {
                if is_loopback_canonical(canonical) && !is_cloud_metadata_ip(canonical) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    }
                }
            }
            PrivateIpPolicy::AllowExplicitCidrs => {
                let host_is_matching_ip = normalize_host(host)
                    .ok()
                    .and_then(|h| h.parse::<IpAddr>().ok())
                    .map(canonicalize_ip)
                    == Some(canonical);
                if !host_is_matching_ip {
                    return PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    };
                }

                let explicitly_matched = self.rules.iter().any(|rule| {
                    if !rule.matches_explicit_ip_and_port(canonical, port) {
                        return false;
                    }
                    if is_cloud_metadata_ip(canonical) {
                        matches!(
                            rule.pattern,
                            HostPattern::Ip(_)
                                | HostPattern::Cidr(IpNet::V4 { prefix_len: 32, .. })
                                | HostPattern::Cidr(IpNet::V6 {
                                    prefix_len: 128,
                                    ..
                                })
                        )
                    } else {
                        true
                    }
                });
                if explicitly_matched {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::DenySsrf {
                        ip: canonical,
                        reason,
                    }
                }
            }
        }
    }
}

/// Builder for [`EgressPolicy`].
#[derive(Debug, Default)]
pub struct EgressPolicyBuilder {
    rules: Vec<AllowRule>,
    private_ip_policy: PrivateIpPolicy,
    connect_mode: ConnectMode,
    capabilities: Vec<HttpCapabilityRule>,
    read_only_hosts: Vec<HostPattern>,
}

impl EgressPolicyBuilder {
    /// Add a pre-constructed [`AllowRule`].
    pub fn allow_rule(&mut self, rule: AllowRule) -> &mut Self {
        self.rules.push(rule);
        self
    }

    /// Parse and add a compact allowlist spec (e.g. `"api.openai.com"`, `"*.github.com:443"`,
    /// `"93.184.216.0/24"`).
    ///
    /// # Errors
    /// Returns [`PolicyError`] if `spec` is invalid.
    pub fn allow_spec(&mut self, spec: &str) -> Result<&mut Self, PolicyError> {
        self.rules.push(AllowRule::parse_spec(spec)?);
        Ok(self)
    }

    /// Parse and add multiple compact allowlist specs.
    ///
    /// # Errors
    /// Returns [`PolicyError`] on the first invalid spec.
    pub fn allow_specs<I, S>(&mut self, specs: I) -> Result<&mut Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in specs {
            self.allow_spec(spec.as_ref())?;
        }
        Ok(self)
    }

    /// Configure how private/loopback/metadata IPs are handled.
    pub fn private_ip_policy(&mut self, policy: PrivateIpPolicy) -> &mut Self {
        self.private_ip_policy = policy;
        self
    }

    /// Configure whether HTTP `CONNECT` tunneling is allowed.
    pub fn connect_mode(&mut self, mode: ConnectMode) -> &mut Self {
        self.connect_mode = mode;
        self
    }

    /// Restrict a host pattern to read-only HTTP methods (`GET` and `HEAD`).
    pub fn read_only_host(&mut self, host: HostPattern) -> &mut Self {
        self.read_only_hosts.push(host);
        self
    }

    /// Restrict multiple host patterns to read-only HTTP methods (`GET` and `HEAD`).
    pub fn read_only_hosts<I>(&mut self, hosts: I) -> &mut Self
    where
        I: IntoIterator<Item = HostPattern>,
    {
        self.read_only_hosts.extend(hosts);
        self
    }

    /// Validate and add an L7 [`HttpCapabilityRule`].
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCapabilityRule`] if the rule is invalid.
    pub fn capability(&mut self, rule: HttpCapabilityRule) -> Result<&mut Self, PolicyError> {
        self.capabilities.push(rule.validated()?);
        Ok(self)
    }

    /// Validate and add multiple L7 [`HttpCapabilityRule`]s.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidCapabilityRule`] on the first invalid rule.
    pub fn capabilities<I>(&mut self, rules: I) -> Result<&mut Self, PolicyError>
    where
        I: IntoIterator<Item = HttpCapabilityRule>,
    {
        for rule in rules {
            self.capability(rule)?;
        }
        Ok(self)
    }

    /// Finalize the [`EgressPolicy`].
    #[must_use]
    pub fn build(&self) -> EgressPolicy {
        EgressPolicy {
            rules: self.rules.clone(),
            private_ip_policy: self.private_ip_policy,
            connect_mode: self.connect_mode,
            capabilities: self.capabilities.clone(),
            read_only_hosts: self.read_only_hosts.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_denies_everything() {
        let policy = EgressPolicy::deny_all();
        assert!(matches!(
            policy.evaluate_host("api.openai.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("1.1.1.1", 80),
            PolicyDecision::DenyPolicy { .. }
        ));
    }

    #[test]
    fn exact_and_wildcard_domain_matching_is_case_insensitive_and_strict() {
        let mut builder = EgressPolicy::builder();
        builder
            .allow_spec("API.OpenAI.com")
            .expect("valid exact domain")
            .allow_spec("*.github.com:443")
            .expect("valid wildcard");
        let policy = builder.build();

        assert_eq!(
            policy.evaluate_host("api.openai.com", 443),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate_host("API.OPENAI.COM.", 80),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("api.openai.com", 8443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("sub.api.openai.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));

        assert_eq!(
            policy.evaluate_host("api.github.com", 443),
            PolicyDecision::Allow
        );
        assert_eq!(
            policy.evaluate_host("uploads.api.github.com", 443),
            PolicyDecision::Allow
        );
        assert!(matches!(
            policy.evaluate_host("github.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("evilgithub.com", 443),
            PolicyDecision::DenyPolicy { .. }
        ));
        assert!(matches!(
            policy.evaluate_host("api.github.com", 80),
            PolicyDecision::DenyPolicy { .. }
        ));
    }

    #[test]
    fn rejects_global_wildcards_and_malformed_patterns() {
        for bad in [
            "",
            "*",
            "*.com",
            "*.*.example.com",
            "foo.*.example.com",
            "0.0.0.0/0",
            "::/0",
            "bad..host.com",
            "-leading.com",
            "trailing-.com",
            "user@api.openai.com",
            "api.openai.com/path",
            "fe80::1%eth0",
            "api.openai.com:0",
        ] {
            assert!(
                AllowRule::parse_spec(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn cidr_and_private_ip_policies_enforce_ssrf_boundaries() {
        let mut strict = EgressPolicy::builder();
        strict
            .allow_spec("93.184.216.0/24:443")
            .expect("valid CIDR")
            .allow_spec("127.0.0.1:8080")
            .expect("valid loopback spec");
        let strict_policy = strict.build();

        assert_eq!(
            strict_policy.evaluate_host("93.184.216.34", 443),
            PolicyDecision::Allow
        );
        assert!(matches!(
            strict_policy.evaluate_host("127.0.0.1", 8080),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::Loopback,
                ..
            }
        ));
        assert!(matches!(
            strict_policy.evaluate_host("[::ffff:127.0.0.1]", 8080),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::Loopback,
                ..
            }
        ));

        let mut explicit = EgressPolicy::builder();
        explicit
            .allow_spec("10.10.0.0/16:8080")
            .expect("valid private CIDR")
            .allow_spec("internal.example.com:8080")
            .expect("valid domain")
            .private_ip_policy(PrivateIpPolicy::AllowExplicitCidrs);
        let explicit_policy = explicit.build();

        assert_eq!(
            explicit_policy.evaluate_host("10.10.1.5", 8080),
            PolicyDecision::Allow
        );
        assert!(matches!(
            explicit_policy.evaluate_resolved_ip(
                "internal.example.com",
                "169.254.169.254".parse().expect("valid IP"),
                8080
            ),
            PolicyDecision::DenySsrf {
                reason: ForbiddenIpReason::LinkLocalOrMetadata,
                ..
            }
        ));
    }

    #[test]
    fn http_capability_rule_validates_and_normalizes_methods_and_prefixes() {
        let rule = HttpCapabilityRule::try_new(
            "api.github.com".parse().expect("valid host"),
            vec!["get".into(), "head".into(), "GET".into()],
            vec!["/repos/org".into()],
        )
        .expect("valid rule");
        assert_eq!(rule.methods, vec!["GET", "HEAD"]);
        assert_eq!(rule.path_prefixes, vec!["/repos/org"]);

        let parsed: HttpCapabilityRule = serde_json::from_value(serde_json::json!({
            "host": "*.github.com",
            "methods": ["get", "post"],
            "path_prefixes": ["/repos/myorg"]
        }))
        .expect("deserialize capability rule");
        assert_eq!(parsed.methods, vec!["GET", "POST"]);

        assert!(matches!(
            HttpCapabilityRule::try_new(
                "api.github.com".parse().expect("host"),
                vec![],
                vec!["/repos".into()],
            ),
            Err(PolicyError::InvalidCapabilityRule { .. })
        ));

        for bad_methods in [
            vec!["".into()],
            vec!["GET POST".into()],
            vec!["G\nET".into()],
        ] {
            HttpCapabilityRule::try_new(
                "api.github.com".parse().expect("host"),
                bad_methods,
                vec![],
            )
            .expect_err("invalid method must be rejected");
        }
        for bad_prefix in [
            "",
            "repos/org",
            "/repos?x=1",
            "/repos/../admin",
            "/repos//org",
        ] {
            HttpCapabilityRule::try_new(
                "api.github.com".parse().expect("host"),
                vec!["GET".into()],
                vec![bad_prefix.into()],
            )
            .expect_err(&format!("expected bad prefix `{bad_prefix}` to fail"));
        }
    }

    #[test]
    fn check_http_capability_enforces_read_only_hosts_capabilities_and_path_boundaries() {
        let mut builder = EgressPolicy::builder();
        builder
            .allow_spec("docs.example.com")
            .expect("docs")
            .allow_spec("api.github.com")
            .expect("github")
            .allow_spec("unrestricted.example.com")
            .expect("unrestricted")
            .read_only_host("docs.example.com".parse().expect("host"))
            .capability(
                HttpCapabilityRule::try_new(
                    "api.github.com".parse().expect("host"),
                    vec!["get".into()],
                    vec!["/repos/foo".into()],
                )
                .expect("cap 1"),
            )
            .expect("add cap 1")
            .capability(
                HttpCapabilityRule::try_new(
                    "api.github.com".parse().expect("host"),
                    vec!["post".into()],
                    vec!["/repos/foo/issues".into()],
                )
                .expect("cap 2"),
            )
            .expect("add cap 2");
        let policy = builder.build();

        policy
            .check_http_capability("DOCS.EXAMPLE.COM.", "get", "/guide")
            .expect("GET on read_only_host");
        policy
            .check_http_capability("docs.example.com", "HEAD", "/guide")
            .expect("HEAD on read_only_host");
        assert!(matches!(
            policy.check_http_capability("docs.example.com", "POST", "/guide"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            policy.check_http_capability("docs.example.com", "DELETE", "/guide"),
            Err(PolicyError::CapabilityDenied { .. })
        ));

        policy
            .check_http_capability("api.github.com", "GET", "/repos/foo?x=1")
            .expect("GET with query");
        policy
            .check_http_capability("api.github.com", "get", "/repos/foo/pulls?state=open")
            .expect("lowercase get with subpath and query");
        policy
            .check_http_capability("api.github.com", "POST", "/repos/foo/issues?a=1")
            .expect("POST /repos/foo/issues");
        assert!(matches!(
            policy.check_http_capability("api.github.com", "GET", "/repos/foobar"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            policy.check_http_capability("api.github.com", "GET", "/repos/foo/../admin"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            policy.check_http_capability("api.github.com", "GET", "/repos/foo/%2e%2e/admin"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            policy.check_http_capability("api.github.com", "POST", "/repos/foo"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            policy.check_http_capability("api.github.com", "DELETE", "/repos/foo/issues"),
            Err(PolicyError::CapabilityDenied { .. })
        ));

        policy
            .check_http_capability("unrestricted.example.com", "DELETE", "/anything")
            .expect("unrestricted host allows DELETE");

        for bad_path in [
            "/repos/foo/..;v=1/admin",
            "/repos/foo/%2e%2e%3b/admin",
            "/repos/foo/.;v=1/bar",
            "/repos/foo%2Fbar",
            "/repos/foo/..",
            "/repos/foo/%2f..%2fadmin",
        ] {
            assert!(
                matches!(
                    policy.check_http_capability("api.github.com", "GET", bad_path),
                    Err(PolicyError::CapabilityDenied { .. })
                ),
                "expected `{bad_path}` to be denied"
            );
        }

        let mut both_builder = EgressPolicy::builder();
        both_builder
            .read_only_host("dual.example.com".parse().expect("host"))
            .capability(
                HttpCapabilityRule::try_new(
                    "dual.example.com".parse().expect("host"),
                    vec!["GET".into(), "POST".into(), "OPTIONS".into()],
                    vec![],
                )
                .expect("cap"),
            )
            .expect("add cap");
        let both_policy = both_builder.build();
        both_policy
            .check_http_capability("dual.example.com", "GET", "/anything")
            .expect("GET allowed");
        assert!(matches!(
            both_policy.check_http_capability("dual.example.com", "HEAD", "/anything"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            both_policy.check_http_capability("dual.example.com", "POST", "/anything"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            both_policy.check_http_capability("dual.example.com", "OPTIONS", "*"),
            Err(PolicyError::CapabilityDenied { .. })
        ));

        let mut opts_empty = EgressPolicy::builder();
        opts_empty
            .capability(
                HttpCapabilityRule::try_new(
                    "opts.example.com".parse().expect("host"),
                    vec!["OPTIONS".into()],
                    vec![],
                )
                .expect("cap"),
            )
            .expect("add");
        opts_empty
            .build()
            .check_http_capability("opts.example.com", "OPTIONS", "*")
            .expect("OPTIONS * allowed with empty path_prefixes");

        let mut opts_prefixed = EgressPolicy::builder();
        opts_prefixed
            .capability(
                HttpCapabilityRule::try_new(
                    "opts.example.com".parse().expect("host"),
                    vec!["OPTIONS".into()],
                    vec!["/repos/".into()],
                )
                .expect("cap"),
            )
            .expect("add");
        let opts_prefixed_policy = opts_prefixed.build();
        assert!(matches!(
            opts_prefixed_policy.check_http_capability("opts.example.com", "OPTIONS", "*"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        assert!(matches!(
            opts_prefixed_policy.check_http_capability("opts.example.com", "OPTIONS", "/repos"),
            Err(PolicyError::CapabilityDenied { .. })
        ));
        opts_prefixed_policy
            .check_http_capability("opts.example.com", "OPTIONS", "/repos/foo")
            .expect("trailing slash prefix matches subpath");
    }
}

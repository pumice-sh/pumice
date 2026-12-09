use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::error::{ResolveError, ValidationError};
use crate::policy::{EgressPolicy, PolicyDecision, normalize_host};
use crate::ssrf::canonicalize_ip;

const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Asynchronous hostname resolver abstraction so tests and callers can supply deterministic
/// resolution without hitting public DNS.
pub trait DnsResolver: Send + Sync + std::fmt::Debug {
    /// Resolve `host` for `port` into one or more IP addresses.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'a>>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with a configurable timeout.
#[derive(Debug, Clone)]
pub struct SystemResolver {
    timeout: Duration,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_TIMEOUT)
    }
}

impl SystemResolver {
    /// Create a [`SystemResolver`] with an explicit lookup timeout.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl DnsResolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'a>> {
        let wait = self.timeout;
        Box::pin(async move {
            let normalized = normalize_host(host).map_err(|err| ResolveError::LookupFailed {
                host: host.to_owned(),
                reason: err.to_string(),
            })?;
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                return Ok(vec![canonicalize_ip(ip)]);
            }

            let resolved = timeout(wait, lookup_host((normalized.as_str(), port)))
                .await
                .map_err(|_| ResolveError::TimedOut {
                    host: normalized.clone(),
                })?
                .map_err(|err| ResolveError::LookupFailed {
                    host: normalized.clone(),
                    reason: err.to_string(),
                })?;

            let mut ips = Vec::new();
            for sock in resolved {
                let ip = canonicalize_ip(sock.ip());
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            if ips.is_empty() {
                return Err(ResolveError::NoAddresses { host: normalized });
            }
            Ok(ips)
        })
    }
}

/// Deterministic in-memory resolver mapping hostnames to fixed IP lists (ideal for tests and
/// hermetic sandboxes).
#[derive(Debug, Clone, Default)]
pub struct StaticResolver {
    entries: BTreeMap<String, Vec<IpAddr>>,
}

impl StaticResolver {
    /// Create an empty [`StaticResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace the IP addresses returned for `host` (normalized to lowercase ASCII).
    pub fn insert(&mut self, host: impl AsRef<str>, ips: impl IntoIterator<Item = IpAddr>) {
        let key = normalize_host(host.as_ref())
            .unwrap_or_else(|_| host.as_ref().trim().to_ascii_lowercase());
        let canonical_ips: Vec<IpAddr> = ips.into_iter().map(canonicalize_ip).collect();
        self.entries.insert(key, canonical_ips);
    }
}

impl DnsResolver for StaticResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'a>> {
        Box::pin(async move {
            let normalized = normalize_host(host).map_err(|err| ResolveError::LookupFailed {
                host: host.to_owned(),
                reason: err.to_string(),
            })?;
            if let Ok(ip) = normalized.parse::<IpAddr>() {
                return Ok(vec![canonicalize_ip(ip)]);
            }
            match self.entries.get(&normalized) {
                Some(ips) if !ips.is_empty() => Ok(ips.clone()),
                Some(_) => Err(ResolveError::NoAddresses { host: normalized }),
                None => Err(ResolveError::LookupFailed {
                    host: normalized,
                    reason: "hostname not present in static resolver".to_owned(),
                }),
            }
        })
    }
}

/// Evaluate `policy` for `(host, port)`, resolve the host once via `resolver`, validate every
/// returned IP against `policy` / SSRF rules, and return pinned [`SocketAddr`] targets.
///
/// Callers MUST connect directly to the returned [`SocketAddr`]s without re-resolving `host`,
/// eliminating TOCTOU DNS-rebinding windows.
///
/// # Errors
/// Returns [`ValidationError::PolicyDenied`] before DNS lookup if `host:port` is not allowlisted,
/// [`ValidationError::Resolve`] on DNS failure, or [`ValidationError::SsrfBlocked`] if any
/// resolved IP is forbidden.
pub async fn resolve_and_validate(
    resolver: &dyn DnsResolver,
    policy: &EgressPolicy,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, ValidationError> {
    let normalized = normalize_host(host).map_err(|_| ValidationError::PolicyDenied {
        host: host.to_owned(),
        port,
        reason: "malformed destination host",
    })?;

    match policy.evaluate_host(&normalized, port) {
        PolicyDecision::Allow => {}
        PolicyDecision::DenyPolicy { reason } => {
            return Err(ValidationError::PolicyDenied {
                host: normalized,
                port,
                reason,
            });
        }
        PolicyDecision::DenySsrf { ip, reason } => {
            return Err(ValidationError::SsrfBlocked {
                host: normalized,
                ip,
                reason,
            });
        }
    }

    let ips = resolver.resolve(&normalized, port).await?;
    if ips.is_empty() {
        return Err(ValidationError::Resolve(ResolveError::NoAddresses {
            host: normalized,
        }));
    }

    let mut validated = Vec::with_capacity(ips.len());
    for ip in ips {
        let canonical = canonicalize_ip(ip);
        match policy.evaluate_resolved_ip(&normalized, canonical, port) {
            PolicyDecision::Allow => validated.push(SocketAddr::new(canonical, port)),
            PolicyDecision::DenySsrf { ip, reason } => {
                return Err(ValidationError::SsrfBlocked {
                    host: normalized,
                    ip,
                    reason,
                });
            }
            PolicyDecision::DenyPolicy { reason } => {
                return Err(ValidationError::PolicyDenied {
                    host: normalized,
                    port,
                    reason,
                });
            }
        }
    }

    Ok(validated)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::ssrf::ForbiddenIpReason;

    #[tokio::test]
    async fn blocks_dns_rebinding_to_metadata_or_loopback() {
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_spec("rebind.example.com:443")
            .expect("valid domain");
        let policy = policy_builder.build();

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "rebind.example.com",
            [
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            ],
        );

        let err = resolve_and_validate(&resolver, &policy, "rebind.example.com", 443)
            .await
            .expect_err("dual-record DNS rebinding must be blocked");
        assert!(matches!(
            err,
            ValidationError::SsrfBlocked {
                reason: ForbiddenIpReason::LinkLocalOrMetadata,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn denies_unlisted_domain_without_consulting_resolver() {
        let policy = EgressPolicy::deny_all();
        let mut resolver = StaticResolver::new();
        resolver.insert(
            "secret.attacker.com",
            [IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        );

        let err = resolve_and_validate(&resolver, &policy, "secret.attacker.com", 443)
            .await
            .expect_err("unlisted domain must be denied before resolution");
        assert!(matches!(err, ValidationError::PolicyDenied { .. }));
    }

    #[tokio::test]
    async fn allows_allowlisted_public_domain_and_pins_socket_addrs() {
        let mut policy_builder = EgressPolicy::builder();
        policy_builder
            .allow_spec("api.openai.com:443")
            .expect("valid domain");
        let policy = policy_builder.build();

        let mut resolver = StaticResolver::new();
        resolver.insert(
            "api.openai.com",
            [IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );

        let addrs = resolve_and_validate(&resolver, &policy, "API.OPENAI.COM", 443)
            .await
            .expect("allowlisted public domain should validate");
        assert_eq!(
            addrs,
            vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                443
            )]
        );
    }
}

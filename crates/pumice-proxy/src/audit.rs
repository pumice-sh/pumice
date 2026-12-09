use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// Decision recorded for an outbound proxy request or tunnel attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditDecision {
    /// HTTP forward request was allowed and forwarded upstream.
    AllowedHttp {
        /// Upstream HTTP status code returned to the guest.
        status_code: u16,
        /// Names of secrets substituted in-flight (never values).
        injected_secrets: Vec<String>,
        /// Names of secrets scrubbed out of the upstream response.
        scrubbed_secrets: Vec<String>,
    },
    /// HTTPS `CONNECT` tunnel was allowed and established as opaque TCP passthrough.
    AllowedConnect {
        /// Pinned upstream IP address dialed for the tunnel.
        resolved_ip: IpAddr,
    },
    /// HTTPS `CONNECT` tunnel was allowed and established with opt-in local-CA TLS MITM.
    AllowedMitmConnect {
        /// Pinned upstream IP address dialed for the MITM tunnel.
        resolved_ip: IpAddr,
    },
    /// Inner HTTPS request inside an opt-in MITM tunnel was allowed and forwarded upstream.
    AllowedMitmHttp {
        /// Upstream HTTP status code returned to the guest.
        status_code: u16,
        /// Names of secrets substituted in-flight (never values).
        injected_secrets: Vec<String>,
        /// Names of secrets scrubbed out of the upstream response.
        scrubbed_secrets: Vec<String>,
    },
    /// Request or tunnel was denied by the default-deny egress policy.
    DeniedPolicy {
        /// Short denial reason.
        reason: String,
    },
    /// Request or tunnel was denied by the SSRF / private-IP guard.
    DeniedSsrf {
        /// Blocked IP address.
        blocked_ip: IpAddr,
        /// Classification of the forbidden range.
        reason: String,
    },
    /// Request was denied because a registered secret placeholder violated host or component scope.
    DeniedSecretLeak {
        /// Secret name whose placeholder was caught.
        secret_name: String,
        /// Short denial reason.
        reason: String,
    },
    /// Request was denied by L7 HTTP capability policy (method/path or read-only host).
    CapabilityDenied {
        /// Normalized request path (query string stripped).
        path: String,
        /// Short denial reason.
        reason: String,
    },
    /// Request was denied because a registered secret placeholder violated method or path scope.
    SecretScopeDenied {
        /// Secret name whose placeholder was caught.
        secret_name: String,
        /// Normalized request path (query string stripped).
        path: String,
        /// Short denial reason.
        reason: String,
    },
    /// Request was malformed (for example Host-header smuggling or unsupported scheme).
    RejectedMalformed {
        /// Short validation failure reason.
        reason: String,
    },
    /// Upstream DNS, connect, or HTTP forwarding failed.
    UpstreamError {
        /// Short error description (never includes secret values).
        reason: String,
    },
}

/// Single structured audit record emitted for every proxy request or tunnel attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// UNIX timestamp in milliseconds when the event was recorded.
    pub timestamp_ms: u64,
    /// Sandbox identifier associated with the listener/connection.
    pub sandbox_id: String,
    /// HTTP method (`GET`, `POST`, `CONNECT`, etc.).
    pub method: String,
    /// Normalized target host (or raw host if malformed).
    pub target_host: String,
    /// Target destination port (`0` if missing/malformed).
    pub target_port: u16,
    /// Outcome of the request.
    pub decision: AuditDecision,
}

impl AuditEvent {
    /// Construct a new [`AuditEvent`] stamped with the current UNIX wall-clock time.
    #[must_use]
    pub fn now(
        sandbox_id: impl Into<String>,
        method: impl Into<String>,
        target_host: impl Into<String>,
        target_port: u16,
        decision: AuditDecision,
    ) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            timestamp_ms,
            sandbox_id: sandbox_id.into(),
            method: method.into(),
            target_host: target_host.into(),
            target_port,
            decision,
        }
    }
}

/// Sink receiving [`AuditEvent`] records from the proxy server.
pub trait AuditSink: Send + Sync + std::fmt::Debug {
    /// Record a completed proxy decision.
    fn record(&self, event: AuditEvent);
}

/// Default [`AuditSink`] emitting structured `tracing` events.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingAuditSink;

impl AuditSink for TracingAuditSink {
    fn record(&self, event: AuditEvent) {
        match &event.decision {
            AuditDecision::AllowedHttp {
                status_code,
                injected_secrets,
                scrubbed_secrets,
            } => {
                info!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    status_code,
                    injected_secrets = ?injected_secrets,
                    scrubbed_secrets = ?scrubbed_secrets,
                    "proxy allowed http request"
                );
            }
            AuditDecision::AllowedConnect { resolved_ip } => {
                info!(
                    sandbox_id = %event.sandbox_id,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    resolved_ip = %resolved_ip,
                    "proxy established CONNECT tunnel"
                );
            }
            AuditDecision::AllowedMitmConnect { resolved_ip } => {
                info!(
                    sandbox_id = %event.sandbox_id,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    resolved_ip = %resolved_ip,
                    "proxy established opt-in MITM CONNECT tunnel"
                );
            }
            AuditDecision::AllowedMitmHttp {
                status_code,
                injected_secrets,
                scrubbed_secrets,
            } => {
                info!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    status_code,
                    injected_secrets = ?injected_secrets,
                    scrubbed_secrets = ?scrubbed_secrets,
                    "proxy allowed MITM HTTPS request"
                );
            }
            AuditDecision::DeniedPolicy { reason } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    reason = %reason,
                    "proxy denied request by egress policy"
                );
            }
            AuditDecision::DeniedSsrf { blocked_ip, reason } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    blocked_ip = %blocked_ip,
                    reason = %reason,
                    "proxy blocked SSRF/private IP"
                );
            }
            AuditDecision::DeniedSecretLeak {
                secret_name,
                reason,
            } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    secret_name = %secret_name,
                    reason = %reason,
                    "proxy blocked secret exfiltration attempt"
                );
            }
            AuditDecision::CapabilityDenied { path, reason } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    path = %path,
                    reason = %reason,
                    "proxy denied request by L7 HTTP capability policy"
                );
            }
            AuditDecision::SecretScopeDenied {
                secret_name,
                path,
                reason,
            } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    secret_name = %secret_name,
                    path = %path,
                    reason = %reason,
                    "proxy blocked secret injection outside allowed method/path scope"
                );
            }
            AuditDecision::RejectedMalformed { reason } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    reason = %reason,
                    "proxy rejected malformed request"
                );
            }
            AuditDecision::UpstreamError { reason } => {
                warn!(
                    sandbox_id = %event.sandbox_id,
                    method = %event.method,
                    target_host = %event.target_host,
                    target_port = event.target_port,
                    reason = %reason,
                    "proxy upstream error"
                );
            }
        }
    }
}

/// Bounded in-memory ring-buffer [`AuditSink`] for daemon inspection and integration tests.
#[derive(Debug)]
pub struct MemoryAuditSink {
    capacity: usize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl MemoryAuditSink {
    /// Create a bounded in-memory audit sink retaining the most recent `capacity` events.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            events: Mutex::new(VecDeque::with_capacity(cap)),
        }
    }

    /// Return a snapshot of all retained [`AuditEvent`]s in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        let guard = self.events.lock().expect("audit ring mutex poisoned");
        guard.iter().cloned().collect()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: AuditEvent) {
        let mut guard = self.events.lock().expect("audit ring mutex poisoned");
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(event);
    }
}

#[derive(Debug, Default)]
pub(crate) struct ProxyMetrics {
    pub(crate) requests_total: AtomicU64,
    pub(crate) http_allowed: AtomicU64,
    pub(crate) connect_allowed: AtomicU64,
    pub(crate) denied_policy: AtomicU64,
    pub(crate) denied_ssrf: AtomicU64,
    pub(crate) denied_secret_leak: AtomicU64,
    pub(crate) rejected_malformed: AtomicU64,
    pub(crate) upstream_errors: AtomicU64,
    pub(crate) secrets_injected: AtomicU64,
    pub(crate) responses_scrubbed: AtomicU64,
    pub(crate) tls_upgrades: AtomicU64,
    pub(crate) mitm_connects: AtomicU64,
    pub(crate) mitm_requests: AtomicU64,
    pub(crate) tls_errors: AtomicU64,
}

impl ProxyMetrics {
    #[must_use]
    pub(crate) fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            http_allowed: self.http_allowed.load(Ordering::Relaxed),
            connect_allowed: self.connect_allowed.load(Ordering::Relaxed),
            denied_policy: self.denied_policy.load(Ordering::Relaxed),
            denied_ssrf: self.denied_ssrf.load(Ordering::Relaxed),
            denied_secret_leak: self.denied_secret_leak.load(Ordering::Relaxed),
            rejected_malformed: self.rejected_malformed.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            secrets_injected: self.secrets_injected.load(Ordering::Relaxed),
            responses_scrubbed: self.responses_scrubbed.load(Ordering::Relaxed),
            tls_upgrades: self.tls_upgrades.load(Ordering::Relaxed),
            mitm_connects: self.mitm_connects.load(Ordering::Relaxed),
            mitm_requests: self.mitm_requests.load(Ordering::Relaxed),
            tls_errors: self.tls_errors.load(Ordering::Relaxed),
        }
    }
}

/// Serializable point-in-time view of internal proxy metrics counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Total HTTP and `CONNECT` requests processed.
    pub requests_total: u64,
    /// HTTP forward requests allowed and forwarded.
    pub http_allowed: u64,
    /// `CONNECT` tunnels established.
    pub connect_allowed: u64,
    /// Requests denied by default-deny egress policy.
    pub denied_policy: u64,
    /// Requests denied by SSRF / private-IP checks.
    pub denied_ssrf: u64,
    /// Requests blocked due to cross-host or disallowed-target secret placeholder exfiltration.
    pub denied_secret_leak: u64,
    /// Malformed or Host-header-smuggling requests rejected with `400`.
    pub rejected_malformed: u64,
    /// Upstream DNS/TCP/HTTP errors (`502`).
    pub upstream_errors: u64,
    /// Total count of secret injections performed across allowed requests.
    pub secrets_injected: u64,
    /// Total count of responses where leaked real secrets were scrubbed back to placeholders.
    pub responses_scrubbed: u64,
    /// Plain HTTP requests upgraded transparently to upstream HTTPS (Mode 1).
    pub tls_upgrades: u64,
    /// `CONNECT` tunnels handled via opt-in local-CA TLS MITM (Mode 2).
    pub mitm_connects: u64,
    /// Inner HTTPS requests inspected and forwarded inside Mode 2 MITM tunnels.
    pub mitm_requests: u64,
    /// Upstream or guest TLS handshake / verification errors.
    pub tls_errors: u64,
}

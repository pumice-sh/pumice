use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use pumice_proto::v1::{NetworkConfig, SandboxNetworkInfo};
use pumice_proxy::{
    DnsResolver, EphemeralMitmCa, MetricsSnapshot, MitmCaConfig, PrivateIpPolicy, ProxyLimits,
    ProxyServer, SandboxId, SandboxRegistry, SystemResolver, TcpProxyHandle, UpstreamTlsConfig,
};
use tracing::{debug, info};

use super::spec::{
    DEFAULT_MITM_CA_GUEST_PATH, ProxyRegistration, ValidatedNetworkSpec, build_proxy_registration,
    format_proxy_url,
};
use crate::sandbox_state::SandboxError;

/// Default loopback address with ephemeral port for per-sandbox host egress proxies.
pub const DEFAULT_PROXY_BIND_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

/// Guest-side loopback proxy URL multiplexed over `VirtioConsole` Port 1 (ADR-0004).
pub const GUEST_LOOPBACK_PROXY_URL: &str = "http://127.0.0.1:3128";

#[derive(Debug)]
pub(super) struct ActiveSandboxProxy {
    pub(super) proxy_id: SandboxId,
    pub(super) handle: TcpProxyHandle,
    pub(super) info: SandboxNetworkInfo,
    pub(super) config: NetworkConfig,
    pub(super) mitm_ca_cert_pem: Option<String>,
    pub(super) last_metrics: std::sync::Mutex<MetricsSnapshot>,
}

impl ActiveSandboxProxy {
    pub(super) fn flush_metrics_delta(&self, metrics: &crate::metrics::DaemonMetrics) {
        let curr = self.handle.metrics();
        if let Ok(mut prev) = self.last_metrics.lock() {
            metrics.observe_proxy_snapshot_delta(&prev, &curr);
            *prev = curr;
        }
    }
}

/// Manages per-sandbox `pumice-proxy` listeners and dynamic [`SandboxRegistry`] profiles.
pub struct ProxyManager {
    pub(super) registry: SandboxRegistry,
    pub(super) bind_addr: SocketAddr,
    pub(super) advertise_host: Option<String>,
    pub(super) private_ip_policy: PrivateIpPolicy,
    pub(super) limits: ProxyLimits,
    pub(super) resolver: Arc<dyn DnsResolver>,
    pub(super) upstream_tls: Option<UpstreamTlsConfig>,
    pub(super) active: RwLock<HashMap<String, ActiveSandboxProxy>>,
    pub(super) update_lock: tokio::sync::Mutex<()>,
    pub(super) sandbox_op_locks: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for ProxyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active_count = self.active.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ProxyManager")
            .field("bind_addr", &self.bind_addr)
            .field("advertise_host", &self.advertise_host)
            .field("private_ip_policy", &self.private_ip_policy)
            .field("active_proxies", &active_count)
            .finish()
    }
}

impl ProxyManager {
    /// Create a production [`ProxyManager`] enforcing [`PrivateIpPolicy::BlockAll`].
    #[must_use]
    pub fn new(bind_addr: SocketAddr, advertise_host: Option<String>) -> Self {
        Self::with_options(
            bind_addr,
            advertise_host,
            PrivateIpPolicy::BlockAll,
            ProxyLimits::default(),
            Arc::new(SystemResolver::default()),
        )
    }

    /// Create a [`ProxyManager`] with custom [`PrivateIpPolicy`], limits, and DNS resolver
    /// (intended for local integration tests with loopback mock upstream servers).
    #[must_use]
    pub fn with_options(
        bind_addr: SocketAddr,
        advertise_host: Option<String>,
        private_ip_policy: PrivateIpPolicy,
        limits: ProxyLimits,
        resolver: Arc<dyn DnsResolver>,
    ) -> Self {
        Self {
            registry: SandboxRegistry::new(),
            bind_addr,
            advertise_host,
            private_ip_policy,
            limits,
            resolver,
            upstream_tls: None,
            active: RwLock::new(HashMap::new()),
            update_lock: tokio::sync::Mutex::new(()),
            sandbox_op_locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Override upstream TLS trust configuration (for custom enterprise or test CAs).
    #[must_use]
    pub fn with_upstream_tls(mut self, upstream_tls: UpstreamTlsConfig) -> Self {
        self.upstream_tls = Some(upstream_tls);
        self
    }

    /// Borrow the underlying [`SandboxRegistry`].
    #[must_use]
    pub const fn registry(&self) -> &SandboxRegistry {
        &self.registry
    }

    /// Return the configured [`PrivateIpPolicy`].
    #[must_use]
    pub const fn private_ip_policy(&self) -> PrivateIpPolicy {
        self.private_ip_policy
    }

    /// Validate a [`NetworkConfig`] against this manager's [`PrivateIpPolicy`].
    pub fn validate_config(
        &self,
        cfg: &NetworkConfig,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<Option<ValidatedNetworkSpec>, SandboxError> {
        ValidatedNetworkSpec::from_proto(cfg, self.private_ip_policy, caller_env)
    }

    /// Register `spec` for `sandbox_id`, spawn its dedicated host-side proxy listener, and return
    /// guest-safe proxy environment variables and placeholder metadata.
    pub async fn register(
        &self,
        sandbox_id: &str,
        spec: ValidatedNetworkSpec,
    ) -> Result<ProxyRegistration, SandboxError> {
        let _guard = self.update_lock.lock().await;
        self.register_locked(sandbox_id, spec).await
    }

    pub(super) async fn register_locked(
        &self,
        sandbox_id: &str,
        spec: ValidatedNetworkSpec,
    ) -> Result<ProxyRegistration, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;

        let secret_placeholders = spec.secret_placeholders();

        let mut builder =
            ProxyServer::builder_with_registry(proxy_id.clone(), self.registry.clone());
        builder
            .limits(self.limits)
            .resolver(Arc::clone(&self.resolver));
        if let Some(ref upstream_tls) = self.upstream_tls {
            builder.upstream_tls(upstream_tls.clone());
        }

        let (mitm_ca_cert_pem, mitm_ca_guest_path) = if spec.mitm_enabled {
            let ca = EphemeralMitmCa::generate(MitmCaConfig::default()).map_err(|err| {
                SandboxError::Internal(format!(
                    "failed to generate ephemeral MITM CA for sandbox `{sandbox_id}`: {err}"
                ))
            })?;
            let cert_pem = ca.root_cert_pem().to_string();
            builder.mitm_ca(ca);
            (
                cert_pem,
                spec.mitm_ca_guest_path
                    .unwrap_or_else(|| DEFAULT_MITM_CA_GUEST_PATH.to_string()),
            )
        } else {
            (String::new(), String::new())
        };

        let handle = match builder.build().spawn_tcp(self.bind_addr).await {
            Ok(h) => h,
            Err(err) => {
                return Err(SandboxError::Internal(format!(
                    "failed to bind egress proxy for sandbox `{sandbox_id}` on {}: {err}",
                    self.bind_addr
                )));
            }
        };

        let local_addr = handle.local_addr();
        let proxy_url = format_proxy_url(local_addr, self.advertise_host.as_deref());
        let listener_mitm_ca_pem = spec.mitm_enabled.then(|| mitm_ca_cert_pem.clone());
        let reg = build_proxy_registration(
            proxy_url,
            spec.allowed_hosts,
            spec.secret_names,
            secret_placeholders,
            spec.deny_connect,
            spec.upstream_tls_mode,
            spec.mitm_enabled,
            mitm_ca_cert_pem,
            mitm_ca_guest_path,
            spec.mitm_hosts,
        );

        self.registry.upsert(proxy_id.clone(), spec.profile);

        let insert_res = {
            if let Ok(mut guard) = self.active.write() {
                Ok(guard.insert(
                    sandbox_id.to_string(),
                    ActiveSandboxProxy {
                        proxy_id: proxy_id.clone(),
                        handle,
                        info: reg.info.clone(),
                        config: spec.config,
                        mitm_ca_cert_pem: listener_mitm_ca_pem,
                        last_metrics: std::sync::Mutex::new(MetricsSnapshot::default()),
                    },
                ))
            } else {
                Err(handle)
            }
        };

        let previous = match insert_res {
            Ok(prev) => prev,
            Err(handle) => {
                self.registry.remove(&proxy_id);
                handle.shutdown().await;
                return Err(SandboxError::Internal(
                    "proxy registry lock poisoned".to_string(),
                ));
            }
        };

        if let Some(prev) = previous {
            prev.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            prev.handle.shutdown().await;
        }

        info!(
            sandbox_id,
            proxy_url = %reg.info.proxy_url,
            allow_rules = reg.info.allowed_hosts.len(),
            secrets = reg.info.secret_names.len(),
            "registered per-sandbox host egress proxy"
        );

        Ok(reg)
    }

    /// Acquire a per-sandbox async lock serializing multi-step network/secret hot-reload
    /// operations across [`ProxyManager`] and guest state updates.
    pub async fn lock_sandbox_op(&self, sandbox_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut guard = self
                .sandbox_op_locks
                .lock()
                .expect("sandbox_op_locks mutex poisoned");
            Arc::clone(
                guard
                    .entry(sandbox_id.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        mutex.lock_owned().await
    }

    /// Synchronously revoke `sandbox_id`'s profile from [`SandboxRegistry`] so all subsequent
    /// requests fail closed with `403` even before async listener teardown completes.
    pub fn revoke_profile_sync(&self, sandbox_id: &str) {
        if let Ok(proxy_id) = SandboxId::try_new(sandbox_id) {
            self.registry.remove(&proxy_id);
        }
    }

    /// Flush incremental proxy counters from all active listeners into `metrics`.
    pub fn sync_metrics(&self, metrics: &crate::metrics::DaemonMetrics) {
        if let Ok(guard) = self.active.read() {
            for active in guard.values() {
                active.flush_metrics_delta(metrics);
            }
        }
    }

    /// Atomically revoke `sandbox_id`'s proxy profile and shut down its listener.
    ///
    /// Safe to call even if the sandbox had networking disabled.
    pub async fn unregister(&self, sandbox_id: &str) {
        let _guard = self.update_lock.lock().await;
        self.unregister_locked(sandbox_id).await;
    }

    pub(super) async fn unregister_locked(&self, sandbox_id: &str) {
        let removed = self
            .active
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(sandbox_id));
        if let Some(active) = removed {
            self.registry.remove(&active.proxy_id);
            active.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            active.handle.shutdown().await;
            debug!(sandbox_id, "revoked per-sandbox host egress proxy");
        } else if let Ok(proxy_id) = SandboxId::try_new(sandbox_id) {
            self.registry.remove(&proxy_id);
        }
        if let Ok(mut locks) = self.sandbox_op_locks.lock()
            && let Some(lock) = locks.get(sandbox_id)
            && Arc::strong_count(lock) == 1
        {
            locks.remove(sandbox_id);
        }
    }

    /// Revoke all profiles and shut down every active per-sandbox proxy listener.
    pub async fn shutdown_all(&self) {
        let _guard = self.update_lock.lock().await;
        let drained: Vec<ActiveSandboxProxy> = self
            .active
            .write()
            .ok()
            .map(|mut guard| guard.drain().map(|(_, v)| v).collect())
            .unwrap_or_default();

        for active in drained {
            self.registry.remove(&active.proxy_id);
            active.flush_metrics_delta(crate::metrics::DaemonMetrics::global());
            active.handle.shutdown().await;
        }
        if let Ok(mut locks) = self.sandbox_op_locks.lock() {
            locks.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
    }

    /// Return the current [`SandboxNetworkInfo`] for `sandbox_id`, if networking is active.
    #[must_use]
    pub fn get_info(&self, sandbox_id: &str) -> Option<SandboxNetworkInfo> {
        self.active
            .read()
            .ok()
            .and_then(|guard| guard.get(sandbox_id).map(|p| p.info.clone()))
    }

    /// Return the number of currently active per-sandbox proxy listeners.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Check whether `sandbox_id` currently has an active profile in [`SandboxRegistry`].
    #[must_use]
    pub fn is_registered(&self, sandbox_id: &str) -> bool {
        SandboxId::try_new(sandbox_id)
            .ok()
            .is_some_and(|id| self.registry.get(&id).is_some())
    }

    /// Return the host-side `pumice-proxy` listener socket address for `sandbox_id` iff its
    /// profile is currently registered in [`SandboxRegistry`] and active (fail-closed).
    #[must_use]
    pub fn proxy_addr(&self, sandbox_id: &str) -> Option<SocketAddr> {
        if !self.is_registered(sandbox_id) {
            return None;
        }
        self.active
            .read()
            .ok()
            .and_then(|guard| guard.get(sandbox_id).map(|p| p.handle.local_addr()))
    }

    /// Build a dynamic `NetOpen` target resolver for `sandbox_id` that fails closed (`None`)
    /// as soon as the sandbox profile is revoked or unregistered.
    #[must_use]
    pub fn net_open_handler(
        self: &Arc<Self>,
        sandbox_id: &str,
    ) -> Arc<dyn Fn() -> Option<SocketAddr> + Send + Sync> {
        let proxies = Arc::clone(self);
        let id = sandbox_id.to_string();
        Arc::new(move || proxies.proxy_addr(&id))
    }
}

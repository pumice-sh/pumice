use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use pumice_proto::v1::{NetworkConfig, ProxyUpstreamTlsMode, SecretPlaceholderConfig};
use pumice_proxy::{
    MetricsSnapshot, PlaceholderMismatchAction, ProxyServer, SandboxId, SandboxProfile, SecretVault,
};
use tracing::info;

use super::manager::{ActiveSandboxProxy, ProxyManager};
use super::spec::{
    DEFAULT_MITM_CA_GUEST_PATH, NetworkRollbackSnapshot, ProxyRegistration, ProxyUpdateOutcome,
    ValidatedNetworkSpec, build_proxy_registration, build_secret_binding, format_proxy_url,
};
use crate::sandbox_state::SandboxError;

impl ProxyManager {
    /// Capture the current proxy state for `sandbox_id` so a multi-step hot-update can be rolled
    /// back if guest CA installation fails.
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] if `sandbox_id` is invalid, or
    /// [`SandboxError::Internal`] if internal locks are poisoned.
    pub fn snapshot_network(
        &self,
        sandbox_id: &str,
    ) -> Result<Option<NetworkRollbackSnapshot>, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let guard = self
            .active
            .read()
            .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
        let Some(active) = guard.get(sandbox_id) else {
            return Ok(None);
        };
        let Some(profile) = self.registry.get(&proxy_id) else {
            return Ok(None);
        };
        Ok(Some(NetworkRollbackSnapshot {
            profile: (*profile).clone(),
            config: active.config.clone(),
            info: active.info.clone(),
            listener_mitm_ca_pem: active.mitm_ca_cert_pem.clone(),
        }))
    }

    /// Restore `sandbox_id`'s proxy state from a [`NetworkRollbackSnapshot`] captured prior to a
    /// failed hot-update.
    ///
    /// Returns `Ok(Some(reg))` if the listener had to be re-bound (so `reg.info.proxy_url`
    /// changed), or `Ok(None)` if restored in place or unregistered.
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] or [`SandboxError::Internal`] if restoration
    /// fails.
    pub async fn restore_network(
        &self,
        sandbox_id: &str,
        snapshot: Option<NetworkRollbackSnapshot>,
    ) -> Result<Option<ProxyRegistration>, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let Some(snap) = snapshot else {
            self.unregister_locked(sandbox_id).await;
            return Ok(None);
        };

        let same_listener = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            guard
                .get(sandbox_id)
                .is_some_and(|a| a.mitm_ca_cert_pem == snap.listener_mitm_ca_pem)
        };

        if same_listener {
            self.registry.upsert(proxy_id, snap.profile);
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = snap.info;
                active.config = snap.config;
            }
            return Ok(None);
        }

        let mut builder =
            ProxyServer::builder_with_registry(proxy_id.clone(), self.registry.clone());
        builder
            .limits(self.limits)
            .resolver(Arc::clone(&self.resolver));
        if let Some(ref upstream_tls) = self.upstream_tls {
            builder.upstream_tls(upstream_tls.clone());
        }
        let handle = builder
            .build()
            .spawn_tcp(self.bind_addr)
            .await
            .map_err(|err| {
                SandboxError::Internal(format!(
                    "failed to re-bind egress proxy for sandbox `{sandbox_id}` on {}: {err}",
                    self.bind_addr
                ))
            })?;

        let proxy_url = format_proxy_url(handle.local_addr(), self.advertise_host.as_deref());
        let secret_placeholders = snap.profile.guest_env();
        let upstream_tls_mode = ProxyUpstreamTlsMode::try_from(snap.info.upstream_tls_mode)
            .unwrap_or(ProxyUpstreamTlsMode::Unspecified);
        let reg = build_proxy_registration(
            proxy_url,
            snap.info.allowed_hosts,
            snap.info.secret_names,
            secret_placeholders,
            snap.info.deny_connect,
            upstream_tls_mode,
            false,
            String::new(),
            String::new(),
            Vec::new(),
        );

        self.registry.upsert(proxy_id.clone(), snap.profile);
        let insert_res = if let Ok(mut guard) = self.active.write() {
            Ok(guard.insert(
                sandbox_id.to_string(),
                ActiveSandboxProxy {
                    proxy_id: proxy_id.clone(),
                    handle,
                    info: reg.info.clone(),
                    config: snap.config,
                    mitm_ca_cert_pem: None,
                    last_metrics: std::sync::Mutex::new(MetricsSnapshot::default()),
                },
            ))
        } else {
            Err(handle)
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
        Ok(Some(reg))
    }

    /// Hot-update the network allowlist, TLS/MITM policy, and secret bindings for `sandbox_id`.
    ///
    /// When an active proxy listener already exists and satisfies the requested MITM capability,
    /// the [`pumice_proxy::SandboxRegistry`] profile is swapped atomically in place without
    /// restarting the proxy listener or dropping active connections.
    pub async fn update_network(
        &self,
        sandbox_id: &str,
        cfg: &NetworkConfig,
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<ProxyUpdateOutcome, SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let snapshot = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            guard.get(sandbox_id).map(|p| {
                (
                    p.info.secret_placeholders.clone(),
                    p.mitm_ca_cert_pem.clone(),
                    p.info.mitm_enabled,
                    p.info.mitm_ca_guest_path.clone(),
                    p.info.proxy_url.clone(),
                )
            })
        };

        let existing_placeholders = snapshot.as_ref().map(|(ph, ..)| ph);
        let Some(spec) = ValidatedNetworkSpec::from_proto_with_placeholders(
            cfg,
            self.private_ip_policy,
            caller_env,
            existing_placeholders,
        )?
        else {
            self.unregister_locked(sandbox_id).await;
            return Ok(ProxyUpdateOutcome {
                registration: None,
                needs_mitm_ca_install: false,
            });
        };

        if let Some((_, prev_listener_ca_pem, prev_mitm_enabled, prev_ca_guest_path, proxy_url)) =
            snapshot
            && (!spec.mitm_enabled || prev_listener_ca_pem.is_some())
        {
            let secret_placeholders = spec.secret_placeholders();
            let mitm_ca_cert_pem = if spec.mitm_enabled {
                prev_listener_ca_pem.unwrap_or_default()
            } else {
                String::new()
            };
            let mitm_ca_guest_path = if spec.mitm_enabled {
                spec.mitm_ca_guest_path
                    .unwrap_or_else(|| DEFAULT_MITM_CA_GUEST_PATH.to_string())
            } else {
                String::new()
            };
            let needs_mitm_ca_install = spec.mitm_enabled
                && (!prev_mitm_enabled || prev_ca_guest_path != mitm_ca_guest_path);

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

            self.registry.upsert(proxy_id, spec.profile);
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = reg.info.clone();
                active.config = spec.config;
            }
            info!(
                sandbox_id,
                proxy_url = %reg.info.proxy_url,
                allow_rules = reg.info.allowed_hosts.len(),
                secrets = reg.info.secret_names.len(),
                "hot-updated per-sandbox egress proxy profile in place"
            );
            return Ok(ProxyUpdateOutcome {
                registration: Some(reg),
                needs_mitm_ca_install,
            });
        }

        let reg = self.register_locked(sandbox_id, spec).await?;
        let needs_mitm_ca_install = reg.info.mitm_enabled;
        Ok(ProxyUpdateOutcome {
            registration: Some(reg),
            needs_mitm_ca_install,
        })
    }

    /// Hot-reload host-side secret values (or replace secret bindings) for an active networked
    /// sandbox without restarting its proxy listener or changing its egress allowlist/TLS policy.
    ///
    /// When `secrets` is empty, all currently configured host-side secret sources are re-read in
    /// place while preserving existing opaque placeholder tokens.
    pub async fn reload_secrets(
        &self,
        sandbox_id: &str,
        secrets: &[SecretPlaceholderConfig],
        caller_env: Option<&HashMap<String, String>>,
    ) -> Result<(ProxyRegistration, Vec<String>), SandboxError> {
        let proxy_id = SandboxId::try_new(sandbox_id).map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid sandbox id `{sandbox_id}`: {err}"))
        })?;
        let _guard = self.update_lock.lock().await;

        let (existing_config, existing_info) = {
            let guard = self
                .active
                .read()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            let active = guard.get(sandbox_id).ok_or_else(|| {
                SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' does not have networking enabled"
                ))
            })?;
            (active.config.clone(), active.info.clone())
        };

        let current_profile = self.registry.get(&proxy_id).ok_or_else(|| {
            SandboxError::FailedPrecondition(format!(
                "sandbox '{sandbox_id}' proxy profile is not active"
            ))
        })?;

        let effective_secrets: Vec<SecretPlaceholderConfig> = if secrets.is_empty() {
            existing_config.secrets
        } else {
            secrets.to_vec()
        };

        let mut vault_builder = SecretVault::builder();
        vault_builder.mismatch_action(PlaceholderMismatchAction::RejectRequest);

        let mut secret_names = Vec::with_capacity(effective_secrets.len());
        let mut seen_names = BTreeSet::new();
        for secret_cfg in &effective_secrets {
            let binding = build_secret_binding(
                secret_cfg,
                caller_env,
                &mut seen_names,
                Some(&existing_info.secret_placeholders),
            )?;
            secret_names.push(binding.name().to_string());
            vault_builder.add_binding(binding);
        }

        let new_vault = vault_builder.build().map_err(|err| {
            SandboxError::InvalidArgument(format!("invalid secret placeholder vault: {err}"))
        })?;

        let new_profile = SandboxProfile::with_tls(
            current_profile.policy().clone(),
            new_vault,
            current_profile.tls().clone(),
        );
        let secret_placeholders = new_profile.guest_env();
        let upstream_tls_mode = ProxyUpstreamTlsMode::try_from(existing_info.upstream_tls_mode)
            .unwrap_or(ProxyUpstreamTlsMode::Unspecified);

        let reg = build_proxy_registration(
            existing_info.proxy_url,
            existing_info.allowed_hosts,
            secret_names.clone(),
            secret_placeholders,
            existing_info.deny_connect,
            upstream_tls_mode,
            existing_info.mitm_enabled,
            existing_info.mitm_ca_cert_pem,
            existing_info.mitm_ca_guest_path,
            existing_info.mitm_hosts,
        );

        self.registry.upsert(proxy_id, new_profile);
        {
            let mut guard = self
                .active
                .write()
                .map_err(|_| SandboxError::Internal("proxy registry lock poisoned".to_string()))?;
            if let Some(active) = guard.get_mut(sandbox_id) {
                active.info = reg.info.clone();
                active.config.secrets = effective_secrets;
            }
        }

        info!(
            sandbox_id,
            secrets = secret_names.len(),
            "hot-reloaded per-sandbox host-side secrets"
        );

        Ok((reg, secret_names))
    }
}

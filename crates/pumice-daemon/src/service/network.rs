use std::collections::HashMap;

use pumice_proto::v1::{
    ReloadSecretsRequest, ReloadSecretsResponse, SandboxInfo, SandboxNetworkInfo,
    UpdateSandboxNetworkRequest, UpdateSandboxNetworkResponse,
};
use tonic::{Request, Response, Status};

use super::SandboxServiceImpl;
use super::error::map_sandbox_error;
use crate::proxy_manager::{GUEST_LOOPBACK_PROXY_URL, ProxyRegistration};
use crate::sandbox::SandboxEntry;
use crate::sandbox_io::install_mitm_ca;
use crate::sandbox_state::SandboxPhase;

impl SandboxServiceImpl {
    pub(super) async fn handle_update_sandbox_network(
        &self,
        request: Request<UpdateSandboxNetworkRequest>,
    ) -> Result<Response<UpdateSandboxNetworkResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }
        let network_cfg = req
            .network
            .ok_or_else(|| Status::invalid_argument("network must be provided"))?;

        let _op_guard = self
            .manager
            .proxies()
            .lock_sandbox_op(&req.sandbox_id)
            .await;

        let (user_env, console, has_vmm, had_guest_loopback_url) = {
            let guard = self
                .manager
                .sandboxes
                .read()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            let entry = guard.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox '{}' not found", req.sandbox_id))
            })?;
            if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) {
                return Err(Status::failed_precondition(format!(
                    "sandbox '{}' must be READY or RUNNING to update network (current state: \
                     {:?})",
                    req.sandbox_id, entry.phase
                )));
            }
            (
                non_proxy_default_env(entry),
                entry.console.clone(),
                entry.vmm.is_some(),
                entry
                    .network_info
                    .as_ref()
                    .is_some_and(|n| n.proxy_url == GUEST_LOOPBACK_PROXY_URL),
            )
        };

        let prev_snapshot = self
            .manager
            .proxies()
            .snapshot_network(&req.sandbox_id)
            .map_err(map_sandbox_error)?;

        let outcome = self
            .manager
            .proxies()
            .update_network(&req.sandbox_id, &network_cfg, Some(&user_env))
            .await
            .map_err(map_sandbox_error)?;

        if outcome.needs_mitm_ca_install
            && let (Some(c), Some(reg)) = (console.as_ref(), outcome.registration.as_ref())
            && let Err(err) =
                install_mitm_ca(c, &reg.info.mitm_ca_guest_path, &reg.info.mitm_ca_cert_pem).await
        {
            if let Ok(Some(mut restored_reg)) = self
                .manager
                .proxies()
                .restore_network(&req.sandbox_id, prev_snapshot)
                .await
                && let Ok(mut guard) = self.manager.sandboxes.write()
                && let Some(entry) = guard.get_mut(&req.sandbox_id)
            {
                if has_vmm || had_guest_loopback_url {
                    restored_reg = restored_reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                }
                apply_proxy_registration_to_entry(entry, restored_reg);
            }
            return Err(map_sandbox_error(err));
        }

        let commit_res: Result<(SandboxInfo, Option<SandboxNetworkInfo>), (Status, bool)> = {
            let mut guard = self
                .manager
                .sandboxes
                .write()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            match guard.get_mut(&req.sandbox_id) {
                None => Err((
                    Status::not_found(format!("sandbox '{}' not found", req.sandbox_id)),
                    outcome.registration.is_some(),
                )),
                Some(entry)
                    if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) =>
                {
                    let should_unregister = outcome.registration.is_some()
                        && matches!(
                            entry.phase,
                            SandboxPhase::Stopping | SandboxPhase::Stopped | SandboxPhase::Failed
                        );
                    Err((
                        Status::failed_precondition(format!(
                            "sandbox '{}' must be READY or RUNNING to update network (current \
                             state: {:?})",
                            req.sandbox_id, entry.phase
                        )),
                        should_unregister,
                    ))
                }
                Some(entry) => {
                    match outcome.registration {
                        Some(mut reg) => {
                            if has_vmm || had_guest_loopback_url {
                                reg = reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                            }
                            apply_proxy_registration_to_entry(entry, reg);
                            if let Some(ref c) = entry.console {
                                c.set_net_open_handler(Some(
                                    self.manager.proxies().net_open_handler(&req.sandbox_id),
                                ));
                            }
                        }
                        None => {
                            clear_proxy_registration_from_entry(entry);
                            if let Some(ref c) = entry.console {
                                c.set_net_open_handler(None);
                            }
                        }
                    }
                    Ok((entry.to_proto(), entry.network_info.clone()))
                }
            }
        };

        let (sandbox_proto, network_proto) = match commit_res {
            Ok(pair) => pair,
            Err((status, should_unregister)) => {
                if should_unregister {
                    self.manager.proxies().unregister(&req.sandbox_id).await;
                }
                return Err(status);
            }
        };

        Ok(Response::new(UpdateSandboxNetworkResponse {
            sandbox: Some(sandbox_proto),
            network: network_proto,
        }))
    }

    pub(super) async fn handle_reload_secrets(
        &self,
        request: Request<ReloadSecretsRequest>,
    ) -> Result<Response<ReloadSecretsResponse>, Status> {
        let req = request.into_inner();
        if req.sandbox_id.is_empty() {
            return Err(Status::invalid_argument("sandbox_id must not be empty"));
        }

        let _op_guard = self
            .manager
            .proxies()
            .lock_sandbox_op(&req.sandbox_id)
            .await;

        let (user_env, has_vmm, had_guest_loopback_url) = {
            let guard = self
                .manager
                .sandboxes
                .read()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            let entry = guard.get(&req.sandbox_id).ok_or_else(|| {
                Status::not_found(format!("sandbox '{}' not found", req.sandbox_id))
            })?;
            if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) {
                return Err(Status::failed_precondition(format!(
                    "sandbox '{}' must be READY or RUNNING to reload secrets (current state: \
                     {:?})",
                    req.sandbox_id, entry.phase
                )));
            }
            (
                non_proxy_default_env(entry),
                entry.vmm.is_some(),
                entry
                    .network_info
                    .as_ref()
                    .is_some_and(|n| n.proxy_url == GUEST_LOOPBACK_PROXY_URL),
            )
        };

        let (mut reg, reloaded_secret_names) = self
            .manager
            .proxies()
            .reload_secrets(&req.sandbox_id, &req.secrets, Some(&user_env))
            .await
            .map_err(map_sandbox_error)?;

        let commit_res: Result<(SandboxInfo, Option<SandboxNetworkInfo>), (Status, bool)> = {
            let mut guard = self
                .manager
                .sandboxes
                .write()
                .map_err(|_| Status::internal("sandbox lock poisoned"))?;
            match guard.get_mut(&req.sandbox_id) {
                None => Err((
                    Status::not_found(format!("sandbox '{}' not found", req.sandbox_id)),
                    true,
                )),
                Some(entry)
                    if !matches!(entry.phase, SandboxPhase::Ready | SandboxPhase::Running) =>
                {
                    let should_unregister = matches!(
                        entry.phase,
                        SandboxPhase::Stopping | SandboxPhase::Stopped | SandboxPhase::Failed
                    );
                    Err((
                        Status::failed_precondition(format!(
                            "sandbox '{}' must be READY or RUNNING to reload secrets (current \
                             state: {:?})",
                            req.sandbox_id, entry.phase
                        )),
                        should_unregister,
                    ))
                }
                Some(entry) => {
                    if has_vmm || had_guest_loopback_url {
                        reg = reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL);
                    }
                    apply_proxy_registration_to_entry(entry, reg);
                    Ok((entry.to_proto(), entry.network_info.clone()))
                }
            }
        };

        let (sandbox_proto, network_proto) = match commit_res {
            Ok(pair) => pair,
            Err((status, should_unregister)) => {
                if should_unregister {
                    self.manager.proxies().unregister(&req.sandbox_id).await;
                }
                return Err(status);
            }
        };

        Ok(Response::new(ReloadSecretsResponse {
            sandbox: Some(sandbox_proto),
            network: network_proto,
            reloaded_secret_names,
        }))
    }
}

fn non_proxy_default_env(entry: &SandboxEntry) -> HashMap<String, String> {
    let mut env = entry.default_env.clone();
    for key in &entry.proxy_env_keys {
        env.remove(key);
    }
    env
}

fn clear_proxy_registration_from_entry(entry: &mut SandboxEntry) {
    for key in entry.proxy_env_keys.drain(..) {
        entry.default_env.remove(&key);
    }
    entry.network_info = None;
}

fn apply_proxy_registration_to_entry(entry: &mut SandboxEntry, reg: ProxyRegistration) {
    for key in entry.proxy_env_keys.drain(..) {
        entry.default_env.remove(&key);
    }
    entry.default_env.extend(reg.guest_env);
    entry.proxy_env_keys = reg.env_keys;
    for (key, val) in reg.ca_env {
        if !entry.default_env.contains_key(&key) {
            entry.default_env.insert(key.clone(), val);
            entry.proxy_env_keys.push(key);
        }
    }
    entry.network_info = Some(reg.info);
}

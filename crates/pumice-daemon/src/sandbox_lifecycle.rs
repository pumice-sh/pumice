use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pumice_proto::v1::SandboxInfo;
use tracing::{info, warn};

use crate::baseline::{BaselineKey, CheckpointRecord, now_unix_ms};
use crate::cgroup::SandboxCgroupLimits;
use crate::console_client::ConsoleClient;
use crate::disk_manager::{CheckpointDiskUnmount, DiskCheckpointMode, ValidatedDiskSpec};
use crate::doctor::{
    RootfsFsMode, VerifiedAssets, check_kvm_available, check_kvm_device_fast, verify_assets_with_fs,
};
use crate::proxy_manager::{GUEST_LOOPBACK_PROXY_URL, ValidatedNetworkSpec};
use crate::sandbox::{AGENT_PING_TIMEOUT, DEFAULT_BOOT_TIMEOUT_MS, SandboxManager};
use crate::sandbox_io::{install_mitm_ca, mount_guest_disk, run_internal_guest_exec};
use crate::sandbox_state::{
    CreateSandboxParams, ForkSandboxParams, SandboxError, SandboxPhase, short_uuid,
};
use crate::vmm_proc::{ColdBootConfig, DEFAULT_SPIN_WINDOW_US, DataDriveConfig, DriveOverride};
use crate::workspace_cas::ValidatedWorkspaceSpec;

impl SandboxManager {
    fn require_vmm_prereqs(&self) -> Result<(), SandboxError> {
        use std::sync::atomic::Ordering;
        let kvm_res = if self.kvm_create_vm_verified.load(Ordering::Acquire) {
            check_kvm_device_fast(&self.config.kvm_path)
        } else {
            let res = check_kvm_available(&self.config.kvm_path);
            if res.is_ok() {
                self.kvm_create_vm_verified.store(true, Ordering::Release);
            }
            res
        };
        kvm_res.map_err(|e| {
            SandboxError::FailedPrecondition(format!(
                "KVM (/dev/kvm) is unavailable at {}: {e}",
                self.config.kvm_path.display()
            ))
        })?;
        if self.config.vmm_bin.is_none() {
            return Err(SandboxError::FailedPrecondition(
                "pumice-vmm binary not found (configure --vmm-bin or PUMICE_VMM_BIN)".to_string(),
            ));
        }
        Ok(())
    }

    /// Ensure a clean `C0` warm baseline checkpoint exists for the configured offline assets
    /// and `(vcpu_count, mem_size_mib)`.
    pub async fn ensure_default_baseline(
        self: &Arc<Self>,
        vcpu_count: u32,
        mem_size_mib: u32,
    ) -> Result<CheckpointRecord, SandboxError> {
        self.require_vmm_prereqs()?;
        let verified = verify_assets_with_fs(&self.config.assets_dir, self.config.rootfs_fs)
            .map_err(|e| SandboxError::FailedPrecondition(format!("assets not ready: {e}")))?;
        let key = BaselineKey {
            manifest_digest: verified.manifest_digest.clone(),
            vcpu_count,
            mem_size_mib,
        };
        if let Some(existing) = self.checkpoints.get_baseline(&key) {
            return Ok(existing);
        }

        let _build_guard = self.baseline_build_lock.lock().await;
        if let Some(existing) = self.checkpoints.get_baseline(&key) {
            return Ok(existing);
        }

        info!(
            vcpu_count,
            mem_size_mib,
            digest = %verified.manifest_digest,
            "booting clean baseline sandbox to build cached C0 checkpoint"
        );
        let temp_id = format!("c0-boot-{}", short_uuid());
        let vmm =
            self.spare_pool.spawn_fresh(&temp_id).await.map_err(|e| {
                SandboxError::Internal(format!("failed to spawn baseline VMM: {e}"))
            })?;
        let cgroup_limits = SandboxCgroupLimits::from_sandbox_config(
            vcpu_count,
            mem_size_mib,
            &HashMap::new(),
            None,
            Some(self.config.state_dir.as_path()),
        );
        let _ = vmm.attach_cgroup(&temp_id, &cgroup_limits);

        let boot_cfg = ColdBootConfig {
            vcpu_count,
            mem_size_mib,
            kernel_path: verified.kernel_path.clone(),
            kernel_cmdline: verified.kernel_cmdline.clone(),
            rootfs_path: verified.rootfs_path.clone(),
            spin_window_us: DEFAULT_SPIN_WINDOW_US,
            data_drive: None,
        };

        let result = async {
            vmm.configure_and_start_cold(&boot_cfg)
                .await
                .map_err(|e| SandboxError::Internal(e.to_string()))?;
            let console = ConsoleClient::connect_with_retry(
                vmm.ctrl_sock(),
                Duration::from_millis(DEFAULT_BOOT_TIMEOUT_MS),
            )
            .await
            .map_err(|e| SandboxError::DeadlineExceeded(e.to_string()))?;
            console
                .wait_agent_ready(Duration::from_millis(DEFAULT_BOOT_TIMEOUT_MS))
                .await
                .map_err(|e| SandboxError::DeadlineExceeded(e.to_string()))?;
            console
                .ping(AGENT_PING_TIMEOUT)
                .await
                .map_err(|e| SandboxError::Internal(format!("baseline ping failed: {e}")))?;
            vmm.pause()
                .await
                .map_err(|e| SandboxError::Internal(e.to_string()))?;

            let cp_id = format!("cp-c0-{}", short_uuid());
            let (snap_path, mem_path) = self
                .checkpoints
                .prepare_checkpoint_paths(&cp_id)
                .map_err(|e| SandboxError::Internal(e.to_string()))?;
            vmm.create_snapshot(&snap_path, &mem_path)
                .await
                .map_err(|e| SandboxError::Internal(e.to_string()))?;
            let mem_bytes = fs::metadata(&mem_path).map(|m| m.len()).unwrap_or(0);

            let rec = CheckpointRecord {
                id: cp_id,
                name: "default-c0".to_string(),
                source_sandbox_id: temp_id,
                parent_checkpoint_id: String::new(),
                depth: 0,
                vcpu_count,
                mem_size_mib,
                memory_file_bytes: mem_bytes,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::from([("pumice.baseline".to_string(), "c0".to_string())]),
                asset_version: verified.asset_version.clone(),
                manifest_digest: verified.manifest_digest.clone(),
                epoch_id: 0,
                default_env: verified.default_env.clone(),
                default_cwd: verified.default_cwd.clone().unwrap_or_default(),
                is_default_baseline: true,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: snap_path,
                mem_file_path: mem_path,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            };
            self.checkpoints
                .insert(rec)
                .map_err(|e| SandboxError::Internal(e.to_string()))
        }
        .await;

        vmm.kill_and_reap().await;
        if let Ok(ref rec) = result {
            self.spare_pool.prewarm_checkpoint(
                rec.id.clone(),
                rec.snapshot_path.clone(),
                rec.mem_file_path.clone(),
                rec.epoch_id,
            );
        }
        result
    }

    /// Create a fresh sandbox (cold boot by default, or warm fork from `C0` when configured).
    pub async fn create_sandbox(
        self: &Arc<Self>,
        params: CreateSandboxParams,
    ) -> Result<(SandboxInfo, u64), SandboxError> {
        let network_spec = match params.network.as_ref() {
            Some(cfg) => self.proxies.validate_config(cfg, Some(&params.env))?,
            None => None,
        };
        let workspace_spec = match params.workspace.as_ref() {
            Some(cfg) => self.workspaces.validate_workspace_config(cfg)?,
            None => None,
        };
        let disk_spec = match params.disk.as_ref() {
            Some(cfg) => self.disks.validate_disk_config(cfg)?,
            None => None,
        };
        if let (Some(ws), Some(disk)) = (&workspace_spec, &disk_spec)
            && ws.mount_path == disk.mount_path
        {
            return Err(SandboxError::InvalidArgument(format!(
                "workspace.mount_path and disk.mount_path cannot both be `{}`",
                ws.mount_path
            )));
        }

        self.require_vmm_prereqs()?;
        let vcpu_count = if params.vcpu_count == 0 {
            self.config.default_vcpu_count
        } else {
            params.vcpu_count
        };
        let mem_size_mib = if params.mem_size_mib == 0 {
            self.config.default_mem_size_mib
        } else {
            params.mem_size_mib
        };

        let explicit_cold = params
            .labels
            .get("pumice.cold")
            .is_some_and(|v| v == "true");
        let explicit_warm = params
            .labels
            .get("pumice.warm")
            .is_some_and(|v| v == "true");
        let use_warm = !explicit_cold
            && (explicit_warm || self.config.warm_create)
            && params.assets_dir.is_none()
            && params.env.is_empty()
            && disk_spec.is_none();

        if use_warm {
            let baseline = self
                .ensure_default_baseline(vcpu_count, mem_size_mib)
                .await?;
            return self
                .fork_sandbox_with_validated(
                    ForkSandboxParams {
                        checkpoint_id: baseline.id,
                        name: params.name,
                        labels: params.labels,
                        prewarm_hot_pages: false,
                        network: None,
                        workspace: None,
                        disk: None,
                    },
                    network_spec,
                    workspace_spec,
                    None,
                )
                .await;
        }

        let started = Instant::now();
        let (assets_dir, fs_mode) = match params.assets_dir.as_deref() {
            Some(dir) => (dir, RootfsFsMode::Auto),
            None => (self.config.assets_dir.as_path(), self.config.rootfs_fs),
        };
        let verified = verify_assets_with_fs(assets_dir, fs_mode)
            .map_err(|e| SandboxError::FailedPrecondition(format!("assets invalid: {e}")))?;

        let sandbox_id = format!("sb-{}", short_uuid());
        let boot_timeout = Duration::from_millis(if params.boot_timeout_ms == 0 {
            DEFAULT_BOOT_TIMEOUT_MS
        } else {
            params.boot_timeout_ms
        });

        let disk_attachment = match disk_spec {
            Some(ref d) => {
                let attached = self.disks.attach_for_sandbox(d, &sandbox_id).await?;
                Some((attached.info, attached.lease, attached.host_path))
            }
            None => None,
        };

        let cgroup_limits = SandboxCgroupLimits::from_sandbox_config(
            vcpu_count,
            mem_size_mib,
            &params.labels,
            disk_attachment
                .as_ref()
                .map(|(_, _, host_path)| host_path.as_path()),
            Some(self.config.state_dir.as_path()),
        );

        let mut default_env = verified.default_env.clone();
        default_env.extend(params.env);
        let proxy_reg = match network_spec {
            Some(spec) => match self.proxies.register(&sandbox_id, spec).await {
                Ok(reg) => Some(reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL)),
                Err(err) => {
                    drop(disk_attachment);
                    return Err(err);
                }
            },
            None => None,
        };
        let has_network = proxy_reg.is_some();
        let mitm_install = proxy_reg.as_ref().filter(|r| r.info.mitm_enabled).map(|r| {
            (
                r.info.mitm_ca_guest_path.clone(),
                r.info.mitm_ca_cert_pem.clone(),
            )
        });

        if let Err(err) = self.insert_starting_entry(
            &sandbox_id,
            params.name,
            String::new(),
            0,
            vcpu_count,
            mem_size_mib,
            default_env,
            params.labels,
            &verified,
        ) {
            drop(disk_attachment);
            self.proxies.unregister(&sandbox_id).await;
            return Err(err);
        }
        if let Some(reg) = proxy_reg
            && let Err(err) = self.attach_proxy_registration(&sandbox_id, reg)
        {
            if let Ok(mut guard) = self.sandboxes.write() {
                guard.remove(&sandbox_id);
            }
            drop(disk_attachment);
            self.proxies.unregister(&sandbox_id).await;
            return Err(err);
        }

        let (data_drive, disk_info_for_mount) = match disk_attachment {
            Some((info, lease, host_path)) => {
                if let Err(err) = self.attach_disk(&sandbox_id, info.clone(), lease) {
                    if let Ok(mut guard) = self.sandboxes.write() {
                        guard.remove(&sandbox_id);
                    }
                    self.proxies.unregister(&sandbox_id).await;
                    return Err(err);
                }
                let drive = DataDriveConfig {
                    path_on_host: host_path,
                    is_read_only: info.read_only,
                };
                (Some(drive), Some(info))
            }
            None => (None, None),
        };

        let boot_res = async {
            let vmm = Arc::new(
                self.spare_pool
                    .spawn_fresh(&sandbox_id)
                    .await
                    .map_err(|e| SandboxError::Internal(e.to_string()))?,
            );
            self.attach_vmm(&sandbox_id, Arc::clone(&vmm))?;
            let _ = vmm.attach_cgroup(&sandbox_id, &cgroup_limits);

            let mut kernel_cmdline = verified.kernel_cmdline.clone();
            if !kernel_cmdline.contains("cryptomgr.notests") {
                kernel_cmdline.push_str(" cryptomgr.notests=1");
            }
            let cfg = ColdBootConfig {
                vcpu_count,
                mem_size_mib,
                kernel_path: verified.kernel_path.clone(),
                kernel_cmdline,
                rootfs_path: verified.rootfs_path.clone(),
                spin_window_us: DEFAULT_SPIN_WINDOW_US,
                data_drive,
            };
            vmm.configure_and_start_cold(&cfg)
                .await
                .map_err(|e| SandboxError::Internal(e.to_string()))?;

            let console = Arc::new(
                ConsoleClient::connect_with_retry(vmm.ctrl_sock(), boot_timeout)
                    .await
                    .map_err(|e| SandboxError::DeadlineExceeded(e.to_string()))?,
            );
            console
                .wait_agent_ready(boot_timeout)
                .await
                .map_err(|e| SandboxError::DeadlineExceeded(e.to_string()))?;

            if let Some(ref disk) = disk_info_for_mount {
                mount_guest_disk(&console, &disk.mount_path, disk.read_only).await?;
            }
            if let Some((ref ca_path, ref ca_pem)) = mitm_install {
                install_mitm_ca(&console, ca_path, ca_pem).await?;
            }

            Ok::<Arc<ConsoleClient>, SandboxError>(console)
        }
        .await;

        match boot_res {
            Ok(console) => {
                if has_network {
                    console.set_net_open_handler(Some(self.proxies.net_open_handler(&sandbox_id)));
                }
                let mut info = self.mark_ready(&sandbox_id, console)?;
                if let Some(ws_spec) = workspace_spec {
                    let ws_res: Result<SandboxInfo, SandboxError> = async {
                        let (branch, _commit, host_repo) = self
                            .workspaces
                            .materialize_workspace_spec(&sandbox_id, &ws_spec)
                            .await?;
                        let host_ref = (!host_repo.is_empty()).then_some(host_repo.as_str());
                        let _ = self
                            .sync_workspace_to_sandbox(
                                &sandbox_id,
                                &branch,
                                &ws_spec.mount_path,
                                true,
                                host_ref,
                            )
                            .await?;
                        self.get_sandbox(&sandbox_id)
                    }
                    .await;
                    match ws_res {
                        Ok(updated) => info = updated,
                        Err(err) => {
                            self.fail_sandbox_and_stop_vmm(&sandbox_id, err.to_string())
                                .await;
                            return Err(err);
                        }
                    }
                }
                let boot_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                Ok((info, boot_us))
            }
            Err(err) => {
                self.fail_sandbox_and_stop_vmm(&sandbox_id, err.to_string())
                    .await;
                Err(err)
            }
        }
    }

    /// Fork a new isolated sandbox from an existing checkpoint using
    /// [`crate::spare_pool::SpareVmmPool`].
    pub async fn fork_sandbox(
        self: &Arc<Self>,
        params: ForkSandboxParams,
    ) -> Result<(SandboxInfo, u64), SandboxError> {
        let network_spec = match params.network.as_ref() {
            Some(cfg) => self.proxies.validate_config(cfg, None)?,
            None => None,
        };
        let workspace_spec = match params.workspace.as_ref() {
            Some(cfg) => self.workspaces.validate_workspace_config(cfg)?,
            None => None,
        };
        let disk_spec = match params.disk.as_ref() {
            Some(cfg) => self.disks.validate_disk_config(cfg)?,
            None => None,
        };
        if let (Some(ws), Some(disk)) = (&workspace_spec, &disk_spec)
            && ws.mount_path == disk.mount_path
        {
            return Err(SandboxError::InvalidArgument(format!(
                "workspace.mount_path and disk.mount_path cannot both be `{}`",
                ws.mount_path
            )));
        }
        self.fork_sandbox_with_validated(params, network_spec, workspace_spec, disk_spec)
            .await
    }

    async fn fork_sandbox_with_validated(
        self: &Arc<Self>,
        params: ForkSandboxParams,
        network_spec: Option<ValidatedNetworkSpec>,
        workspace_spec: Option<ValidatedWorkspaceSpec>,
        disk_spec: Option<ValidatedDiskSpec>,
    ) -> Result<(SandboxInfo, u64), SandboxError> {
        self.require_vmm_prereqs()?;
        let started = Instant::now();
        let cp = self.checkpoints.acquire_ref(&params.checkpoint_id)?;
        match (cp.has_data_drive, disk_spec.as_ref()) {
            (false, Some(_)) => {
                self.checkpoints.release_ref(&cp.id);
                return Err(SandboxError::FailedPrecondition(format!(
                    "checkpoint '{}' does not have a persistent data drive; fork without disk or \
                     create a cold sandbox with disk",
                    cp.id
                )));
            }
            (true, None) => {
                self.checkpoints.release_ref(&cp.id);
                return Err(SandboxError::FailedPrecondition(format!(
                    "checkpoint '{}' was captured with an attached data drive and requires a \
                     PersistentDiskConfig on fork",
                    cp.id
                )));
            }
            (true, Some(d)) if d.read_only != cp.data_drive_read_only => {
                self.checkpoints.release_ref(&cp.id);
                return Err(SandboxError::FailedPrecondition(format!(
                    "checkpoint '{}' data drive read_only={} cannot be changed to read_only={} on \
                     fork",
                    cp.id, cp.data_drive_read_only, d.read_only
                )));
            }
            _ => {}
        }

        let sandbox_id = format!("sb-{}", short_uuid());
        let initial_epoch = cp.epoch_id;

        let verified_stub = VerifiedAssets {
            assets_dir: self.config.assets_dir.clone(),
            asset_version: cp.asset_version.clone(),
            kernel_path: PathBuf::new(),
            rootfs_path: PathBuf::new(),
            kernel_cmdline: String::new(),
            manifest_digest: cp.manifest_digest.clone(),
            default_env: cp.default_env.clone(),
            default_cwd: (!cp.default_cwd.is_empty()).then(|| cp.default_cwd.clone()),
        };

        let disk_attachment = match disk_spec {
            Some(ref d) => match self.disks.attach_for_sandbox(d, &sandbox_id).await {
                Ok(attached) => Some((attached.info, attached.lease, attached.host_path)),
                Err(err) => {
                    self.checkpoints.release_ref(&cp.id);
                    return Err(err);
                }
            },
            None => None,
        };

        let proxy_reg = match network_spec {
            Some(spec) => match self.proxies.register(&sandbox_id, spec).await {
                Ok(reg) => Some(reg.with_guest_proxy_url(GUEST_LOOPBACK_PROXY_URL)),
                Err(err) => {
                    drop(disk_attachment);
                    self.checkpoints.release_ref(&cp.id);
                    return Err(err);
                }
            },
            None => None,
        };
        let has_network = proxy_reg.is_some();
        let mitm_install = proxy_reg.as_ref().filter(|r| r.info.mitm_enabled).map(|r| {
            (
                r.info.mitm_ca_guest_path.clone(),
                r.info.mitm_ca_cert_pem.clone(),
            )
        });

        let cgroup_limits = SandboxCgroupLimits::from_sandbox_config(
            cp.vcpu_count,
            cp.mem_size_mib,
            &params.labels,
            disk_attachment
                .as_ref()
                .map(|(_, _, host_path)| host_path.as_path()),
            Some(self.config.state_dir.as_path()),
        );

        if let Err(err) = self.insert_starting_entry(
            &sandbox_id,
            params.name,
            cp.id.clone(),
            initial_epoch,
            cp.vcpu_count,
            cp.mem_size_mib,
            cp.default_env.clone(),
            params.labels,
            &verified_stub,
        ) {
            drop(disk_attachment);
            self.proxies.unregister(&sandbox_id).await;
            self.checkpoints.release_ref(&cp.id);
            return Err(err);
        }
        if let Some(reg) = proxy_reg
            && let Err(err) = self.attach_proxy_registration(&sandbox_id, reg)
        {
            if let Ok(mut guard) = self.sandboxes.write() {
                guard.remove(&sandbox_id);
            }
            drop(disk_attachment);
            self.proxies.unregister(&sandbox_id).await;
            self.checkpoints.release_ref(&cp.id);
            return Err(err);
        }

        let (drive_overrides, disk_info_for_mount) = match disk_attachment {
            Some((info, lease, host_path)) => {
                if let Err(err) = self.attach_disk(&sandbox_id, info.clone(), lease) {
                    if let Ok(mut guard) = self.sandboxes.write() {
                        guard.remove(&sandbox_id);
                    }
                    self.proxies.unregister(&sandbox_id).await;
                    self.checkpoints.release_ref(&cp.id);
                    return Err(err);
                }
                let overrides = vec![DriveOverride {
                    drive_id: "data".to_string(),
                    path_on_host: host_path,
                }];
                (overrides, Some(info))
            }
            None => (Vec::new(), None),
        };

        let fork_res = async {
            let console = if drive_overrides.is_empty()
                && let Some(standby) = self.spare_pool.acquire_standby(&cp.id).await
            {
                let vmm = Arc::new(standby.vmm);
                self.attach_vmm(&sandbox_id, Arc::clone(&vmm))?;
                let _ = vmm.attach_cgroup(&sandbox_id, &cgroup_limits);
                vmm.resume()
                    .await
                    .map_err(|e| SandboxError::Internal(e.to_string()))?;
                standby.console
            } else {
                let vmm = Arc::new(
                    self.spare_pool
                        .acquire()
                        .await
                        .map_err(|e| SandboxError::Internal(e.to_string()))?,
                );
                self.attach_vmm(&sandbox_id, Arc::clone(&vmm))?;
                let _ = vmm.attach_cgroup(&sandbox_id, &cgroup_limits);

                vmm.load_snapshot_with_overrides(
                    &cp.snapshot_path,
                    &cp.mem_file_path,
                    true,
                    params.prewarm_hot_pages,
                    &drive_overrides,
                )
                .await
                .map_err(|e| SandboxError::Internal(e.to_string()))?;

                let console = Arc::new(
                    ConsoleClient::connect_with_retry(vmm.ctrl_sock(), Duration::from_secs(5))
                        .await
                        .map_err(|e| SandboxError::Internal(e.to_string()))?,
                );
                console.advance_epoch(initial_epoch).await;
                console.ping(AGENT_PING_TIMEOUT).await.map_err(|e| {
                    SandboxError::Internal(format!("post-fork agent ping failed: {e}"))
                })?;
                if !cp.has_data_drive {
                    self.spare_pool.prewarm_checkpoint(
                        cp.id.clone(),
                        cp.snapshot_path.clone(),
                        cp.mem_file_path.clone(),
                        cp.epoch_id,
                    );
                }
                console
            };

            if let Some(ref disk) = disk_info_for_mount {
                mount_guest_disk(&console, &disk.mount_path, disk.read_only).await?;
            }
            if let Some((ref ca_path, ref ca_pem)) = mitm_install {
                install_mitm_ca(&console, ca_path, ca_pem).await?;
            }
            Ok::<Arc<ConsoleClient>, SandboxError>(console)
        }
        .await;

        match fork_res {
            Ok(console) => {
                if has_network {
                    console.set_net_open_handler(Some(self.proxies.net_open_handler(&sandbox_id)));
                }
                let mut info = self.mark_ready(&sandbox_id, console)?;
                if let Some(ws_spec) = workspace_spec {
                    let ws_res: Result<SandboxInfo, SandboxError> = async {
                        let (branch, _commit, host_repo) = self
                            .workspaces
                            .materialize_workspace_spec(&sandbox_id, &ws_spec)
                            .await?;
                        let host_ref = (!host_repo.is_empty()).then_some(host_repo.as_str());
                        let _ = self
                            .sync_workspace_to_sandbox(
                                &sandbox_id,
                                &branch,
                                &ws_spec.mount_path,
                                true,
                                host_ref,
                            )
                            .await?;
                        self.get_sandbox(&sandbox_id)
                    }
                    .await;
                    match ws_res {
                        Ok(updated) => info = updated,
                        Err(err) => {
                            self.fail_sandbox_and_stop_vmm(&sandbox_id, err.to_string())
                                .await;
                            return Err(err);
                        }
                    }
                }
                let fork_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                crate::metrics::DaemonMetrics::global().observe_fork_micros(fork_us);
                Ok((info, fork_us))
            }
            Err(err) => {
                self.fail_sandbox_and_stop_vmm(&sandbox_id, err.to_string())
                    .await;
                Err(err)
            }
        }
    }

    /// Capture a checkpoint from a `Ready` sandbox, linking `parent_checkpoint_id` to the
    /// sandbox's parent checkpoint so forked sandboxes form a multi-level checkpoint tree
    /// (`C0 -> C1 -> C2 -> ...`).
    pub async fn create_checkpoint(
        &self,
        sandbox_id: &str,
        name: String,
        labels: HashMap<String, String>,
    ) -> Result<(CheckpointRecord, u64), SandboxError> {
        let started = Instant::now();
        let disk_cp_mode = self.disks.resolve_checkpoint_mode(&labels)?;
        let (
            vmm,
            console,
            disk_info,
            parent_checkpoint_id,
            vcpu_count,
            mem_size_mib,
            asset_version,
            manifest_digest,
            source_epoch_id,
            default_env,
            default_cwd,
        ) = {
            let mut guard = self
                .sandboxes
                .write()
                .map_err(|_| SandboxError::Internal("sandbox lock poisoned".to_string()))?;
            let entry = guard
                .get_mut(sandbox_id)
                .ok_or_else(|| SandboxError::NotFound(sandbox_id.to_string()))?;
            let vmm = entry.vmm.clone().ok_or_else(|| {
                SandboxError::FailedPrecondition(format!(
                    "sandbox '{sandbox_id}' has no active VMM attached"
                ))
            })?;
            entry.phase = entry
                .phase
                .transition_to(SandboxPhase::Checkpointing, sandbox_id)?;
            (
                vmm,
                entry.console.clone(),
                entry.disk_info.clone(),
                entry.parent_checkpoint_id.clone(),
                entry.vcpu_count,
                entry.mem_size_mib,
                entry.asset_version.clone(),
                entry.manifest_digest.clone(),
                entry.epoch_id,
                entry.checkpoint_safe_env(),
                entry.default_cwd.clone(),
            )
        };

        let disk_unmount_outcome = if let Some(disk) = disk_info.as_ref() {
            match console.as_ref() {
                Some(c) => {
                    let exec_res = sync_and_unmount_disk_for_checkpoint(c, &disk.mount_path).await;
                    match self.disks.evaluate_checkpoint_unmount(
                        disk_cp_mode,
                        sandbox_id,
                        &disk.disk_id,
                        &disk.mount_path,
                        exec_res,
                    ) {
                        Ok(outcome) => outcome,
                        Err(err) => {
                            if let Ok(mut guard) = self.sandboxes.write()
                                && let Some(entry) = guard.get_mut(sandbox_id)
                                && entry.phase == SandboxPhase::Checkpointing
                            {
                                entry.phase = SandboxPhase::Ready;
                            }
                            return Err(err);
                        }
                    }
                }
                None => match disk_cp_mode {
                    DiskCheckpointMode::Strict => {
                        if let Ok(mut guard) = self.sandboxes.write()
                            && let Some(entry) = guard.get_mut(sandbox_id)
                            && entry.phase == SandboxPhase::Checkpointing
                        {
                            entry.phase = SandboxPhase::Ready;
                        }
                        return Err(SandboxError::FailedPrecondition(format!(
                            "cannot checkpoint sandbox '{sandbox_id}' with attached persistent \
                             disk '{}' at '{}': no active console to sync and unmount cleanly",
                            disk.disk_id, disk.mount_path
                        )));
                    }
                    DiskCheckpointMode::BestEffort => {
                        warn!(
                            sandbox_id,
                            disk_id = %disk.disk_id,
                            mount_path = %disk.mount_path,
                            "best-effort disk checkpoint proceeding without active console"
                        );
                        CheckpointDiskUnmount::SkippedBusy
                    }
                },
            }
        } else {
            CheckpointDiskUnmount::AlreadyUnmounted
        };
        let did_unmount_disk = disk_unmount_outcome.did_unmount();

        let cp_id = format!("cp-{}", short_uuid());
        let (snap_path, mem_path) = match self.checkpoints.prepare_checkpoint_paths(&cp_id) {
            Ok(paths) => paths,
            Err(err) => {
                if did_unmount_disk
                    && let (Some(disk), Some(c)) = (disk_info.as_ref(), console.as_ref())
                {
                    let _ = mount_guest_disk(c, &disk.mount_path, disk.read_only).await;
                }
                if let Ok(mut guard) = self.sandboxes.write()
                    && let Some(entry) = guard.get_mut(sandbox_id)
                    && entry.phase == SandboxPhase::Checkpointing
                {
                    entry.phase = SandboxPhase::Ready;
                }
                return Err(SandboxError::Internal(err.to_string()));
            }
        };

        if let Err(err) = vmm.pause().await {
            if let Some(dir) = snap_path.parent() {
                let _ = fs::remove_dir_all(dir);
            }
            let reason = format!("checkpoint pause failed: {err}");
            self.fail_sandbox_and_stop_vmm(sandbox_id, reason.clone())
                .await;
            return Err(SandboxError::Internal(reason));
        }

        let snap_res = vmm.create_snapshot(&snap_path, &mem_path).await;
        let resume_res = vmm.resume().await;

        if let Err(resume_err) = resume_res {
            if let Some(dir) = snap_path.parent() {
                let _ = fs::remove_dir_all(dir);
            }
            let reason =
                format!("checkpoint resume failed (VMM left paused/unresponsive): {resume_err}");
            self.fail_sandbox_and_stop_vmm(sandbox_id, reason.clone())
                .await;
            return Err(SandboxError::Internal(reason));
        }

        if did_unmount_disk
            && let (Some(disk), Some(c)) = (disk_info.as_ref(), console.as_ref())
            && let Err(err) = mount_guest_disk(c, &disk.mount_path, disk.read_only).await
        {
            warn!(
                sandbox_id,
                mount_path = %disk.mount_path,
                error = %err,
                "failed to re-mount persistent disk after checkpoint resume"
            );
        }

        if let Ok(mut guard) = self.sandboxes.write()
            && let Some(entry) = guard.get_mut(sandbox_id)
            && entry.phase == SandboxPhase::Checkpointing
        {
            entry.phase = SandboxPhase::Ready;
        }

        if let Err(err) = snap_res {
            if let Some(dir) = snap_path.parent() {
                let _ = fs::remove_dir_all(dir);
            }
            return Err(SandboxError::Internal(err.to_string()));
        }

        let mem_bytes = fs::metadata(&mem_path).map(|m| m.len()).unwrap_or(0);
        let rec = CheckpointRecord {
            id: cp_id.clone(),
            name: if name.is_empty() { cp_id.clone() } else { name },
            source_sandbox_id: sandbox_id.to_string(),
            parent_checkpoint_id,
            depth: 0,
            vcpu_count,
            mem_size_mib,
            memory_file_bytes: mem_bytes,
            created_at_unix_ms: now_unix_ms(),
            labels,
            asset_version,
            manifest_digest,
            epoch_id: source_epoch_id,
            default_env,
            default_cwd,
            is_default_baseline: false,
            has_data_drive: disk_info.is_some(),
            data_drive_read_only: disk_info.as_ref().is_some_and(|d| d.read_only),
            warm_spec_hash: None,
            snapshot_path: snap_path.clone(),
            mem_file_path: mem_path,
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        };
        let record = match self.checkpoints.insert(rec) {
            Ok(record) => record,
            Err(err) => {
                if let Some(dir) = snap_path.parent() {
                    let _ = fs::remove_dir_all(dir);
                }
                return Err(SandboxError::Internal(err.to_string()));
            }
        };
        if !record.has_data_drive {
            self.spare_pool.prewarm_checkpoint(
                record.id.clone(),
                record.snapshot_path.clone(),
                record.mem_file_path.clone(),
                record.epoch_id,
            );
        }
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Ok((record, elapsed_us))
    }
}

const CHECKPOINT_DISK_UMOUNT_TIMEOUT: Duration = Duration::from_secs(5);

async fn sync_and_unmount_disk_for_checkpoint(
    console: &ConsoleClient,
    mount_path: &str,
) -> Result<(i32, String, String), SandboxError> {
    let escaped_mount_path = escape_proc_mounts_path(mount_path);
    let script = r#"
mount_path="$1"
escaped_mount_path="$2"
sync
if err_out=$(umount -- "$mount_path" 2>&1); then
    sync
    echo "PUMICE_UNMOUNTED"
    exit 0
fi
found=0
while IFS=' ' read -r _dev mp _rest; do
    if [ "$mp" = "$escaped_mount_path" ] || [ "$mp" = "$mount_path" ]; then
        found=1
        break
    fi
done < /proc/mounts
if [ "$found" -eq 0 ]; then
    echo "PUMICE_NOT_MOUNTED"
    exit 0
fi
holders=""
count=0
for p in /proc/[0-9]*; do
    [ "$count" -ge 5 ] && break
    pid=${p#/proc/}
    [ -r "$p/comm" ] || continue
    comm=$(cat "$p/comm" 2>/dev/null || true)
    if cwd=$(readlink "$p/cwd" 2>/dev/null); then
        case "$cwd" in
            "$mount_path"|"$mount_path"/*)
                holders="$holders pid=$pid($comm):cwd=$cwd"
                count=$((count + 1))
                ;;
        esac
    fi
    for fd in "$p"/fd/*; do
        [ "$count" -ge 5 ] && break
        [ -L "$fd" ] || continue
        target=$(readlink "$fd" 2>/dev/null || true)
        case "$target" in
            "$mount_path"|"$mount_path"/*)
                holders="$holders pid=$pid($comm):fd=$target"
                count=$((count + 1))
                ;;
        esac
    done
done
err_flat=$(printf '%s' "$err_out" | tr '\n' ' ')
echo "PUMICE_UMOUNT_BUSY|err=$err_flat|holders=$holders" >&2
exit 16
"#;
    run_internal_guest_exec(
        console,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            script.to_string(),
            "pumice-checkpoint-umount".to_string(),
            mount_path.to_string(),
            escaped_mount_path,
        ],
        CHECKPOINT_DISK_UMOUNT_TIMEOUT,
    )
    .await
}

/// Escape characters mangled by Linux `seq_escape` (`fs/proc_namespace.c`) in `/proc/mounts`.
fn escape_proc_mounts_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            ' ' => out.push_str(r"\040"),
            '\t' => out.push_str(r"\011"),
            '\n' => out.push_str(r"\012"),
            '\\' => out.push_str(r"\134"),
            _ => out.push(ch),
        }
    }
    out
}

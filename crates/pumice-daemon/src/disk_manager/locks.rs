use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pumice_disk::{DiskError, DiskId};
use pumice_proto::v1::SandboxDiskInfo;
use tracing::warn;

use super::{
    AttachedDisk, DiskAttachmentSource, DiskManager, ValidatedDiskSpec, map_disk_error,
    run_blocking,
};
use crate::sandbox_state::SandboxError;

#[derive(Debug, Clone)]
pub(super) enum AttachmentState {
    ReadWrite { sandbox_id: String },
    ReadOnly { sandbox_ids: BTreeSet<String> },
}

#[derive(Debug, Default)]
pub(super) struct DiskLockState {
    pub(super) attachment: Option<AttachmentState>,
    pub(super) maint_op: Option<&'static str>,
}

/// RAII lease guard releasing an attached persistent disk (and deleting any ephemeral cache
/// clone) from [`DiskManager`] on drop.
#[derive(Debug)]
pub struct DiskLeaseGuard {
    manager: Arc<DiskManager>,
    disk_id: String,
    sandbox_id: String,
    read_only: bool,
    ephemeral_disk_id: Option<DiskId>,
    released: bool,
}

impl DiskLeaseGuard {
    /// Disk identifier covered by this lease.
    #[must_use]
    pub fn disk_id(&self) -> &str {
        &self.disk_id
    }

    /// Explicitly release the lease early (idempotent).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        self.manager
            .release_attachment(&self.disk_id, &self.sandbox_id, self.read_only);
        if let Some(ephemeral_id) = self.ephemeral_disk_id.take() {
            self.manager.cleanup_ephemeral_disk(&ephemeral_id);
        }
    }
}

impl Drop for DiskLeaseGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
}

pub(super) struct MaintGuard {
    locks: Arc<Mutex<HashMap<String, DiskLockState>>>,
    disk_ids: Vec<String>,
}

impl Drop for MaintGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.locks.lock() {
            for id in &self.disk_ids {
                if let Some(state) = guard.get_mut(id) {
                    state.maint_op = None;
                    if state.attachment.is_none() {
                        guard.remove(id);
                    }
                }
            }
        }
    }
}

impl DiskManager {
    /// Attach either a persistent disk or an ephemeral CoW clone of a read-only cache base.
    pub async fn attach_for_sandbox(
        self: &Arc<Self>,
        spec: &ValidatedDiskSpec,
        sandbox_id: &str,
    ) -> Result<AttachedDisk, SandboxError> {
        match &spec.source {
            DiskAttachmentSource::Persistent(disk_id) => {
                let (host_path, lease) =
                    self.acquire_persistent_attachment(disk_id, spec.read_only, sandbox_id, None)?;
                Ok(AttachedDisk {
                    host_path,
                    info: SandboxDiskInfo {
                        disk_id: disk_id.as_str().to_string(),
                        mount_path: spec.mount_path.clone(),
                        read_only: spec.read_only,
                        device_path: "/dev/vda".to_string(),
                        cache_key: String::new(),
                        ephemeral: false,
                    },
                    lease,
                })
            }
            DiskAttachmentSource::CacheBase(cache_key) => {
                let ephem_id = DiskId::try_new(format!("cache-{sandbox_id}")).map_err(|e| {
                    SandboxError::InvalidArgument(format!("invalid ephemeral cache disk id: {e}"))
                })?;
                self.register_ephemeral_disk(ephem_id.as_str())?;

                let store = Arc::clone(&self.store);
                let key_clone = cache_key.clone();
                let dst_clone = ephem_id.clone();
                if let Err(err) = run_blocking(move || {
                    store
                        .clone_ephemeral_cache(&key_clone, &dst_clone)
                        .map_err(map_disk_error)
                })
                .await
                {
                    self.unregister_ephemeral_disk(ephem_id.as_str());
                    return Err(err);
                }

                match self.acquire_persistent_attachment(
                    &ephem_id,
                    spec.read_only,
                    sandbox_id,
                    Some(ephem_id.clone()),
                ) {
                    Ok((host_path, lease)) => Ok(AttachedDisk {
                        host_path,
                        info: SandboxDiskInfo {
                            disk_id: ephem_id.as_str().to_string(),
                            mount_path: spec.mount_path.clone(),
                            read_only: spec.read_only,
                            device_path: "/dev/vda".to_string(),
                            cache_key: cache_key.as_str().to_string(),
                            ephemeral: true,
                        },
                        lease,
                    }),
                    Err(err) => {
                        self.cleanup_ephemeral_disk(&ephem_id);
                        Err(err)
                    }
                }
            }
        }
    }

    /// Acquire an attachment lease for a persistent disk `spec` on `sandbox_id` and return the
    /// host image path plus an RAII [`DiskLeaseGuard`].
    pub fn acquire_attachment(
        self: &Arc<Self>,
        spec: &ValidatedDiskSpec,
        sandbox_id: &str,
    ) -> Result<(PathBuf, DiskLeaseGuard), SandboxError> {
        let DiskAttachmentSource::Persistent(ref disk_id) = spec.source else {
            return Err(SandboxError::InvalidArgument(
                "cache_key attachments require async attach_for_sandbox".to_string(),
            ));
        };
        self.acquire_persistent_attachment(disk_id, spec.read_only, sandbox_id, None)
    }

    fn acquire_persistent_attachment(
        self: &Arc<Self>,
        disk_id: &DiskId,
        read_only: bool,
        sandbox_id: &str,
        ephemeral_disk_id: Option<DiskId>,
    ) -> Result<(PathBuf, DiskLeaseGuard), SandboxError> {
        self.store.disk_usage(disk_id).map_err(map_disk_error)?;

        let key = disk_id.as_str().to_string();
        {
            let mut guard = self
                .locks
                .lock()
                .map_err(|_| SandboxError::Internal("disk lease lock poisoned".to_string()))?;
            let entry = guard.entry(key.clone()).or_default();
            if let Some(op) = entry.maint_op {
                return Err(SandboxError::FailedPrecondition(format!(
                    "disk '{disk_id}' is busy with `{op}`",
                )));
            }
            match &mut entry.attachment {
                None => {
                    entry.attachment = Some(if read_only {
                        let mut set = BTreeSet::new();
                        set.insert(sandbox_id.to_string());
                        AttachmentState::ReadOnly { sandbox_ids: set }
                    } else {
                        AttachmentState::ReadWrite {
                            sandbox_id: sandbox_id.to_string(),
                        }
                    });
                }
                Some(AttachmentState::ReadWrite { sandbox_id: holder }) => {
                    return Err(SandboxError::FailedPrecondition(format!(
                        "disk '{disk_id}' is already attached read-write to sandbox '{holder}'",
                    )));
                }
                Some(AttachmentState::ReadOnly { sandbox_ids }) => {
                    if !read_only {
                        let holders: Vec<&str> = sandbox_ids.iter().map(String::as_str).collect();
                        return Err(SandboxError::FailedPrecondition(format!(
                            "disk '{disk_id}' is currently attached read-only to sandbox(es) {}; cannot \
                             attach read-write",
                            holders.join(", ")
                        )));
                    }
                    sandbox_ids.insert(sandbox_id.to_string());
                }
            }
        }

        let host_path = self.store.disk_path(disk_id);
        let guard = DiskLeaseGuard {
            manager: Arc::clone(self),
            disk_id: key,
            sandbox_id: sandbox_id.to_string(),
            read_only,
            ephemeral_disk_id,
            released: false,
        };
        crate::metrics::DaemonMetrics::global().record_disk_lease_acquire();
        Ok((host_path, guard))
    }

    fn register_ephemeral_disk(&self, disk_id: &str) -> Result<(), SandboxError> {
        let mut guard = self
            .ephemeral_disks
            .lock()
            .map_err(|_| SandboxError::Internal("ephemeral disk lock poisoned".to_string()))?;
        guard.insert(disk_id.to_string());
        Ok(())
    }

    fn unregister_ephemeral_disk(&self, disk_id: &str) {
        if let Ok(mut guard) = self.ephemeral_disks.lock() {
            guard.remove(disk_id);
        }
    }

    fn cleanup_ephemeral_disk(&self, disk_id: &DiskId) {
        if let Err(err) = self.store.delete_disk(disk_id)
            && !matches!(err, DiskError::NotFound(_))
        {
            warn!(
                disk_id = %disk_id,
                error = %err,
                "failed to clean up ephemeral cache disk"
            );
        }
        self.unregister_ephemeral_disk(disk_id.as_str());
    }

    fn release_attachment(&self, disk_id: &str, sandbox_id: &str, read_only: bool) {
        let Ok(mut guard) = self.locks.lock() else {
            return;
        };
        let Some(state) = guard.get_mut(disk_id) else {
            return;
        };
        let mut released = false;
        match &mut state.attachment {
            Some(AttachmentState::ReadWrite { sandbox_id: holder }) if !read_only => {
                if holder == sandbox_id {
                    state.attachment = None;
                    released = true;
                }
            }
            Some(AttachmentState::ReadOnly { sandbox_ids }) if read_only => {
                if sandbox_ids.remove(sandbox_id) {
                    released = true;
                }
                if sandbox_ids.is_empty() {
                    state.attachment = None;
                }
            }
            _ => {}
        }
        if state.attachment.is_none() && state.maint_op.is_none() {
            guard.remove(disk_id);
        }
        drop(guard);
        if released {
            crate::metrics::DaemonMetrics::global().record_disk_lease_release();
        }
    }

    pub(super) fn acquire_maint(
        &self,
        disk_id: &str,
        op: &'static str,
        require_fully_detached: bool,
        busy_msg: &'static str,
    ) -> Result<MaintGuard, SandboxError> {
        let mut guard = self
            .locks
            .lock()
            .map_err(|_| SandboxError::Internal("disk lease lock poisoned".to_string()))?;
        let entry = guard.entry(disk_id.to_string()).or_default();
        if let Some(existing_op) = entry.maint_op {
            return Err(SandboxError::FailedPrecondition(format!(
                "disk '{disk_id}' is busy with `{existing_op}`"
            )));
        }
        match &entry.attachment {
            None => {}
            Some(AttachmentState::ReadWrite { .. }) => {
                return Err(SandboxError::FailedPrecondition(busy_msg.to_string()));
            }
            Some(AttachmentState::ReadOnly { .. }) if require_fully_detached => {
                return Err(SandboxError::FailedPrecondition(busy_msg.to_string()));
            }
            Some(AttachmentState::ReadOnly { .. }) => {}
        }
        entry.maint_op = Some(op);
        Ok(MaintGuard {
            locks: Arc::clone(&self.locks),
            disk_ids: vec![disk_id.to_string()],
        })
    }

    pub(super) fn acquire_maint_pair(
        &self,
        src_id: &str,
        dst_id: &str,
        op: &'static str,
        allow_src_rw: bool,
        busy_msg: &'static str,
    ) -> Result<MaintGuard, SandboxError> {
        let mut guard = self
            .locks
            .lock()
            .map_err(|_| SandboxError::Internal("disk lease lock poisoned".to_string()))?;

        if let Some(src_entry) = guard.get(src_id) {
            if let Some(existing_op) = src_entry.maint_op {
                return Err(SandboxError::FailedPrecondition(format!(
                    "disk '{src_id}' is busy with `{existing_op}`"
                )));
            }
            if !allow_src_rw
                && matches!(
                    src_entry.attachment,
                    Some(AttachmentState::ReadWrite { .. })
                )
            {
                return Err(SandboxError::FailedPrecondition(busy_msg.to_string()));
            }
        }
        if let Some(dst_entry) = guard.get(dst_id) {
            if let Some(existing_op) = dst_entry.maint_op {
                return Err(SandboxError::FailedPrecondition(format!(
                    "disk '{dst_id}' is busy with `{existing_op}`"
                )));
            }
            if dst_entry.attachment.is_some() {
                return Err(SandboxError::FailedPrecondition(format!(
                    "destination disk '{dst_id}' is attached"
                )));
            }
        }

        guard.entry(src_id.to_string()).or_default().maint_op = Some(op);
        guard.entry(dst_id.to_string()).or_default().maint_op = Some(op);
        Ok(MaintGuard {
            locks: Arc::clone(&self.locks),
            disk_ids: vec![src_id.to_string(), dst_id.to_string()],
        })
    }

    pub(super) fn attached_sandbox_id(&self, disk_id: &str) -> String {
        let Ok(guard) = self.locks.lock() else {
            return String::new();
        };
        match guard.get(disk_id).and_then(|s| s.attachment.as_ref()) {
            Some(AttachmentState::ReadWrite { sandbox_id }) => sandbox_id.clone(),
            Some(AttachmentState::ReadOnly { sandbox_ids }) => {
                sandbox_ids.iter().next().cloned().unwrap_or_default()
            }
            None => String::new(),
        }
    }
}

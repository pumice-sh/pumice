use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use pumice_disk::{
    CloneMethod, DiskError, DiskFormatOptions, DiskId, DiskStore, OverwritePolicy, SnapshotId,
    clone_image, file_usage,
};
use pumice_proto::v1::{
    CloneDiskResponse, CreateDiskResponse, DeleteDiskResponse, DiskCloneMethod, DiskInfo,
    GetDiskResponse, ListDisksResponse, RollbackDiskResponse, SnapshotDiskResponse,
};
use serde::{Deserialize, Serialize};

use super::{DiskManager, map_disk_error, run_blocking};
use crate::baseline::now_unix_ms;
use crate::sandbox_state::{SandboxError, short_uuid};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiskSidecarMeta {
    #[serde(default)]
    label: String,
    #[serde(default)]
    created_at_unix_ms: u64,
}

impl DiskManager {
    /// Create and format a new sparse ext4 persistent disk (`CreateDisk`).
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`], [`SandboxError::FailedPrecondition`],
    /// [`SandboxError::ResourceExhausted`], or [`SandboxError::Internal`].
    pub async fn create_disk(
        &self,
        raw_id: &str,
        size_bytes: u64,
        label: String,
    ) -> Result<CreateDiskResponse, SandboxError> {
        let id_str = if raw_id.is_empty() {
            format!("disk-{}", short_uuid())
        } else {
            raw_id.to_string()
        };
        let disk_id = DiskId::try_new(&id_str)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk id: {e}")))?;
        let opts = DiskFormatOptions {
            label: (!label.is_empty()).then_some(label.clone()),
            ..Default::default()
        };
        opts.validate().map_err(map_disk_error)?;

        let maint = self.acquire_maint(
            disk_id.as_str(),
            "create",
            true,
            "cannot create disk while busy",
        )?;

        let store = Arc::clone(&self.store);
        let meta_dir = self.meta_dir.clone();
        let disk_id_clone = disk_id.clone();
        let created = run_blocking(move || {
            let _maint = maint;
            let created = store
                .create_disk(&disk_id_clone, size_bytes, &opts)
                .map_err(map_disk_error)?;
            let created_at = now_unix_ms();
            write_meta_at(
                &meta_dir,
                disk_id_clone.as_str(),
                &DiskSidecarMeta {
                    label,
                    created_at_unix_ms: created_at,
                },
            )?;
            Ok(created)
        })
        .await?;

        let info = self.build_disk_info(
            &disk_id,
            Some(created.usage.logical_bytes),
            Some(created.usage.allocated_bytes),
            &[],
        )?;
        Ok(CreateDiskResponse { disk: Some(info) })
    }

    /// Inspect metadata, usage, attachment status, and snapshots for a disk (`GetDisk`).
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`], [`SandboxError::NotFound`], or
    /// [`SandboxError::Internal`].
    pub async fn get_disk(&self, raw_id: &str) -> Result<GetDiskResponse, SandboxError> {
        if raw_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "disk_id must not be empty".to_string(),
            ));
        }
        let disk_id = DiskId::try_new(raw_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk_id: {e}")))?;

        let store = Arc::clone(&self.store);
        let disk_id_clone = disk_id.clone();
        let (usage, snapshots) = run_blocking(move || {
            let usage = store.disk_usage(&disk_id_clone).map_err(map_disk_error)?;
            let snaps = store
                .list_snapshots(&disk_id_clone)
                .map_err(map_disk_error)?;
            Ok::<_, SandboxError>((usage, snaps))
        })
        .await?;

        let snap_names: Vec<String> = snapshots
            .into_iter()
            .map(|s| s.as_str().to_string())
            .collect();
        let info = self.build_disk_info(
            &disk_id,
            Some(usage.logical_bytes),
            Some(usage.allocated_bytes),
            &snap_names,
        )?;
        Ok(GetDiskResponse { disk: Some(info) })
    }

    /// List all persistent disks in the store (`ListDisks`).
    ///
    /// # Errors
    /// Returns [`SandboxError::Internal`] on store read failures.
    pub async fn list_disks(&self) -> Result<ListDisksResponse, SandboxError> {
        let ephemeral_ids: HashSet<String> = self
            .ephemeral_disks
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let store = Arc::clone(&self.store);
        let entries = run_blocking(move || {
            let ids = store.list_disks().map_err(map_disk_error)?;
            let mut out = Vec::with_capacity(ids.len());
            for id in ids {
                if ephemeral_ids.contains(id.as_str()) {
                    continue;
                }
                match store.disk_usage(&id) {
                    Ok(usage) => {
                        let snaps = store.list_snapshots(&id).unwrap_or_default();
                        out.push((id, usage, snaps));
                    }
                    Err(DiskError::NotFound(_)) => {}
                    Err(err) => return Err(map_disk_error(err)),
                }
            }
            Ok::<_, SandboxError>(out)
        })
        .await?;

        let mut disks = Vec::with_capacity(entries.len());
        for (id, usage, snaps) in entries {
            let snap_names: Vec<String> =
                snaps.into_iter().map(|s| s.as_str().to_string()).collect();
            disks.push(self.build_disk_info(
                &id,
                Some(usage.logical_bytes),
                Some(usage.allocated_bytes),
                &snap_names,
            )?);
        }
        Ok(ListDisksResponse { disks })
    }

    /// Delete a detached persistent disk and all its snapshots (`DeleteDisk`).
    ///
    /// # Errors
    /// Rejects attached disks with [`SandboxError::FailedPrecondition`].
    pub async fn delete_disk(&self, raw_id: &str) -> Result<DeleteDiskResponse, SandboxError> {
        if raw_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "disk_id must not be empty".to_string(),
            ));
        }
        let disk_id = DiskId::try_new(raw_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk_id: {e}")))?;

        let maint = self.acquire_maint(
            disk_id.as_str(),
            "delete",
            true,
            "cannot delete attached disk; remove or detach the sandbox first",
        )?;

        let store = Arc::clone(&self.store);
        let meta_dir = self.meta_dir.clone();
        let disk_id_clone = disk_id.clone();
        run_blocking(move || {
            let _maint = maint;
            store.delete_disk(&disk_id_clone).map_err(map_disk_error)?;
            remove_meta_at(&meta_dir, disk_id_clone.as_str());
            Ok(())
        })
        .await?;

        Ok(DeleteDiskResponse {
            disk_id: disk_id.as_str().to_string(),
        })
    }

    /// Create an O(1) CoW snapshot of a persistent disk (`SnapshotDisk`).
    ///
    /// Rejects disks that are currently attached read-write.
    ///
    /// # Errors
    /// Returns [`SandboxError::FailedPrecondition`] if attached read-write, or
    /// [`SandboxError::NotFound`] / [`SandboxError::InvalidArgument`].
    pub async fn snapshot_disk(
        &self,
        raw_disk_id: &str,
        raw_snap_id: &str,
    ) -> Result<SnapshotDiskResponse, SandboxError> {
        if raw_disk_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "disk_id must not be empty".to_string(),
            ));
        }
        let disk_id = DiskId::try_new(raw_disk_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk_id: {e}")))?;
        let snap_id_str = if raw_snap_id.is_empty() {
            format!("snap-{}", short_uuid())
        } else {
            raw_snap_id.to_string()
        };
        let snap_id = SnapshotId::try_new(&snap_id_str)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid snapshot_id: {e}")))?;

        let maint = self.acquire_maint(
            disk_id.as_str(),
            "snapshot",
            false,
            "cannot snapshot disk while attached read-write; remove or detach the sandbox first",
        )?;

        let store = Arc::clone(&self.store);
        let disk_id_clone = disk_id.clone();
        let snap_id_clone = snap_id.clone();
        let report = run_blocking(move || {
            let _maint = maint;
            store
                .snapshot(&disk_id_clone, &snap_id_clone)
                .map_err(map_disk_error)
        })
        .await?;

        Ok(SnapshotDiskResponse {
            disk_id: disk_id.as_str().to_string(),
            snapshot_id: snap_id.as_str().to_string(),
            clone_method: map_clone_method(report.method) as i32,
            logical_bytes: report.usage.logical_bytes,
            allocated_bytes: report.usage.allocated_bytes,
        })
    }

    /// Clone a disk (or a specific snapshot of a disk) into a new independent disk (`CloneDisk`).
    ///
    /// # Errors
    /// Rejects live cloning of an RW-attached disk with [`SandboxError::FailedPrecondition`].
    pub async fn clone_disk(
        &self,
        raw_src_disk_id: &str,
        raw_src_snap_id: &str,
        raw_new_disk_id: &str,
    ) -> Result<CloneDiskResponse, SandboxError> {
        if raw_src_disk_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "source_disk_id must not be empty".to_string(),
            ));
        }
        let src_id = DiskId::try_new(raw_src_disk_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid source_disk_id: {e}")))?;
        let new_id_str = if raw_new_disk_id.is_empty() {
            format!("disk-{}", short_uuid())
        } else {
            raw_new_disk_id.to_string()
        };
        let dst_id = DiskId::try_new(&new_id_str)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid new_disk_id: {e}")))?;
        let src_snap = if raw_src_snap_id.is_empty() {
            None
        } else {
            Some(SnapshotId::try_new(raw_src_snap_id).map_err(|e| {
                SandboxError::InvalidArgument(format!("invalid source_snapshot_id: {e}"))
            })?)
        };

        if src_id == dst_id {
            return Err(SandboxError::FailedPrecondition(format!(
                "destination disk '{}' already exists",
                dst_id
            )));
        }

        let maint = if src_snap.is_none() {
            self.acquire_maint_pair(
                src_id.as_str(),
                dst_id.as_str(),
                "clone",
                false,
                "cannot live-clone disk while attached read-write; snapshot or detach first",
            )?
        } else {
            self.acquire_maint_pair(
                src_id.as_str(),
                dst_id.as_str(),
                "clone",
                true,
                "source or destination disk is busy",
            )?
        };

        let store = Arc::clone(&self.store);
        let meta_dir = self.meta_dir.clone();
        let src_id_clone = src_id.clone();
        let dst_id_clone = dst_id.clone();
        let report = run_blocking(move || {
            let _maint = maint;
            let report = match src_snap {
                None => store
                    .clone_disk(&src_id_clone, &dst_id_clone)
                    .map_err(map_disk_error)?,
                Some(snap_id) => {
                    clone_from_snapshot(&store, &src_id_clone, &snap_id, &dst_id_clone)?
                }
            };
            let src_meta = read_meta_at(&meta_dir, src_id_clone.as_str());
            write_meta_at(
                &meta_dir,
                dst_id_clone.as_str(),
                &DiskSidecarMeta {
                    label: src_meta.map(|m| m.label).unwrap_or_default(),
                    created_at_unix_ms: now_unix_ms(),
                },
            )?;
            Ok(report)
        })
        .await?;

        let info = self.build_disk_info(
            &dst_id,
            Some(report.usage.logical_bytes),
            Some(report.usage.allocated_bytes),
            &[],
        )?;
        Ok(CloneDiskResponse {
            disk: Some(info),
            clone_method: map_clone_method(report.method) as i32,
        })
    }

    /// Roll back a detached persistent disk to a previously taken snapshot (`RollbackDisk`).
    ///
    /// # Errors
    /// Rejects attached disks with [`SandboxError::FailedPrecondition`].
    pub async fn rollback_disk(
        &self,
        raw_disk_id: &str,
        raw_snap_id: &str,
    ) -> Result<RollbackDiskResponse, SandboxError> {
        if raw_disk_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "disk_id must not be empty".to_string(),
            ));
        }
        if raw_snap_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "snapshot_id must not be empty".to_string(),
            ));
        }
        let disk_id = DiskId::try_new(raw_disk_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk_id: {e}")))?;
        let snap_id = SnapshotId::try_new(raw_snap_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid snapshot_id: {e}")))?;

        let maint = self.acquire_maint(
            disk_id.as_str(),
            "rollback",
            true,
            "cannot rollback attached disk; remove or detach the sandbox first",
        )?;

        let store = Arc::clone(&self.store);
        let disk_id_clone = disk_id.clone();
        let snap_id_clone = snap_id.clone();
        let (report, snaps) = run_blocking(move || {
            let _maint = maint;
            let report = store
                .rollback(&disk_id_clone, &snap_id_clone)
                .map_err(map_disk_error)?;
            let snaps = store
                .list_snapshots(&disk_id_clone)
                .map_err(map_disk_error)?;
            Ok::<_, SandboxError>((report, snaps))
        })
        .await?;

        let snap_names: Vec<String> = snaps.into_iter().map(|s| s.as_str().to_string()).collect();
        let info = self.build_disk_info(
            &disk_id,
            Some(report.usage.logical_bytes),
            Some(report.usage.allocated_bytes),
            &snap_names,
        )?;
        Ok(RollbackDiskResponse {
            disk: Some(info),
            clone_method: map_clone_method(report.method) as i32,
        })
    }

    fn read_meta(&self, disk_id: &str) -> Option<DiskSidecarMeta> {
        read_meta_at(&self.meta_dir, disk_id)
    }

    fn build_disk_info(
        &self,
        disk_id: &DiskId,
        logical_bytes: Option<u64>,
        allocated_bytes: Option<u64>,
        snapshots: &[String],
    ) -> Result<DiskInfo, SandboxError> {
        let (logical, allocated) = match (logical_bytes, allocated_bytes) {
            (Some(l), Some(a)) => (l, a),
            _ => {
                let usage = self.store.disk_usage(disk_id).map_err(map_disk_error)?;
                (usage.logical_bytes, usage.allocated_bytes)
            }
        };
        let meta = self.read_meta(disk_id.as_str());
        let created_at_unix_ms = meta
            .as_ref()
            .map(|m| m.created_at_unix_ms)
            .filter(|&ts| ts > 0)
            .unwrap_or_else(|| {
                fs::metadata(self.store.disk_path(disk_id))
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            });

        Ok(DiskInfo {
            id: disk_id.as_str().to_string(),
            logical_bytes: logical,
            allocated_bytes: allocated,
            created_at_unix_ms,
            label: meta.map(|m| m.label).unwrap_or_default(),
            attached_sandbox_id: self.attached_sandbox_id(disk_id.as_str()),
            snapshots: snapshots.to_vec(),
        })
    }
}

fn read_meta_at(meta_dir: &Path, disk_id: &str) -> Option<DiskSidecarMeta> {
    let raw = fs::read(meta_dir.join(format!("{disk_id}.json"))).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn write_meta_at(
    meta_dir: &Path,
    disk_id: &str,
    meta: &DiskSidecarMeta,
) -> Result<(), SandboxError> {
    let bytes = serde_json::to_vec_pretty(meta)
        .map_err(|e| SandboxError::Internal(format!("failed to serialize disk meta: {e}")))?;
    let path = meta_dir.join(format!("{disk_id}.json"));
    let tmp = meta_dir.join(format!(".{disk_id}.json.tmp"));
    fs::write(&tmp, bytes)
        .map_err(|e| SandboxError::Internal(format!("failed to write disk meta: {e}")))?;
    fs::rename(&tmp, &path)
        .map_err(|e| SandboxError::Internal(format!("failed to rename disk meta: {e}")))?;
    Ok(())
}

fn remove_meta_at(meta_dir: &Path, disk_id: &str) {
    let _ = fs::remove_file(meta_dir.join(format!("{disk_id}.json")));
}

fn clone_from_snapshot(
    store: &DiskStore,
    src_disk: &DiskId,
    src_snap: &SnapshotId,
    dst_disk: &DiskId,
) -> Result<pumice_disk::CloneReport, SandboxError> {
    let _dst_lock = store.acquire_lock(dst_disk).map_err(map_disk_error)?;
    let snap_usage = store
        .snapshot_usage(src_disk, src_snap)
        .map_err(map_disk_error)?;
    let cfg = store.config();
    if let Some(max_logical) = cfg.max_disk_logical_bytes
        && snap_usage.logical_bytes > max_logical
    {
        return Err(map_disk_error(DiskError::QuotaExceeded {
            allocated_bytes: snap_usage.allocated_bytes,
            logical_bytes: snap_usage.logical_bytes,
            quota_bytes: max_logical,
        }));
    }

    let snap_path = store.snapshot_path(src_disk, src_snap);
    let dst_path = store.disk_path(dst_disk);
    let report = clone_image(
        &snap_path,
        &dst_path,
        OverwritePolicy::FailIfExists,
        cfg.max_total_allocated_bytes,
    )
    .map_err(map_disk_error)?;

    if let Some(limit) = cfg.max_total_allocated_bytes {
        let total = store.total_allocated_bytes().map_err(map_disk_error)?;
        if total > limit {
            let _ = fs::remove_file(&dst_path);
            return Err(map_disk_error(DiskError::QuotaExceeded {
                allocated_bytes: total,
                logical_bytes: report.usage.logical_bytes,
                quota_bytes: limit,
            }));
        }
    }

    let _ = file_usage(&dst_path, cfg.max_total_allocated_bytes).map_err(map_disk_error)?;
    Ok(report)
}

const fn map_clone_method(method: CloneMethod) -> DiskCloneMethod {
    match method {
        CloneMethod::Reflink => DiskCloneMethod::Reflink,
        CloneMethod::SparseCopy => DiskCloneMethod::SparseCopy,
    }
}

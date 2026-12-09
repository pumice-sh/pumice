//! Host-side CoW persistent disk coordinator (`pumice-disk`) with attachment lease tracking.
//!
//! Enforces single-writer exclusivity across live microVMs, permits concurrent read-only
//! attachments when no writer holds the disk, blocks destructive or mutating disk operations while
//! attached, and executes blocking `DiskStore` calls off the Tokio async executor.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use pumice_disk::{
    CacheBaseInfo, CacheKey, CloneMethod, DiskError, DiskFormatOptions, DiskId, DiskStore,
    OverwritePolicy, SnapshotId, clone_image, file_usage,
};
use pumice_proto::v1::{
    CacheBaseInfo as ProtoCacheBaseInfo, CloneDiskResponse, CreateDiskResponse,
    DeleteCacheBaseResponse, DeleteDiskResponse, DiskCloneMethod, DiskInfo, GetDiskResponse,
    ListCacheBasesResponse, ListDisksResponse, PersistentDiskConfig, PromoteCacheBaseResponse,
    RollbackDiskResponse, SandboxDiskInfo, SnapshotDiskResponse,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::archive::validate_guest_path;
use crate::baseline::now_unix_ms;
use crate::config::ensure_private_dir;
use crate::sandbox_state::{SandboxError, short_uuid};

/// Default guest mount directory when [`PersistentDiskConfig::mount_path`] is left empty.
pub const DEFAULT_DISK_MOUNT_PATH: &str = "/data";
/// Environment variable controlling whether `CreateCheckpoint` requires a clean persistent disk
/// unmount (`1`/`true`/`strict`, default) or falls back to best-effort (`0`/`false`/`best_effort`).
pub const ENV_STRICT_DISK_CHECKPOINT: &str = "PUMICE_STRICT_DISK_CHECKPOINT";
/// Optional checkpoint label key overriding the daemon's default disk checkpoint mode
/// (`"strict"` or `"best_effort"`).
pub const LABEL_DISK_CHECKPOINT_MODE: &str = "pumice.disk.checkpoint_mode";

/// Policy governing `CreateCheckpoint` when a persistent disk is attached and guest unmount fails
/// (for example due to open file descriptors or an active working directory).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DiskCheckpointMode {
    /// Refuse to snapshot a dirty mount: return `FailedPrecondition` if sync/unmount fails.
    #[default]
    Strict = 0,
    /// Log a structured warning and proceed with snapshot even if unmount returns busy.
    BestEffort = 1,
}

impl DiskCheckpointMode {
    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::BestEffort,
            _ => Self::Strict,
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" | "strict" => Some(Self::Strict),
            "0" | "false" | "no" | "off" | "best_effort" | "best-effort" => Some(Self::BestEffort),
            _ => None,
        }
    }

    fn from_env_value(raw: Option<&str>) -> Self {
        raw.and_then(Self::parse_str).unwrap_or(Self::Strict)
    }
}

/// Outcome of preparing an attached persistent disk for `CreateCheckpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointDiskUnmount {
    /// Guest `sync && umount` succeeded; the disk should be re-mounted after VMM resume.
    Unmounted,
    /// The disk was already unmounted inside the guest prior to checkpointing.
    AlreadyUnmounted,
    /// Unmount failed (e.g. open FDs), but `BestEffort` mode permitted continuing.
    SkippedBusy,
}

impl CheckpointDiskUnmount {
    /// Whether the disk was unmounted by checkpoint preparation and should be re-mounted on resume.
    #[must_use]
    pub const fn did_unmount(self) -> bool {
        matches!(self, Self::Unmounted)
    }
}

const META_DIR: &str = "meta";

/// Source backing a sandbox `/dev/vda` attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskAttachmentSource {
    /// Persistent mutable/shared CoW disk tracked by `DiskStore`.
    Persistent(DiskId),
    /// Ephemeral CoW clone forked from an immutable `0o444` cache base.
    CacheBase(CacheKey),
}

/// Validated persistent disk or cache base attachment specification resolved before VM boot or fork.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDiskSpec {
    pub source: DiskAttachmentSource,
    pub mount_path: String,
    pub read_only: bool,
}

/// Host path, guest metadata, and RAII lease guard produced by attaching a disk or cache clone.
#[derive(Debug)]
pub struct AttachedDisk {
    pub host_path: PathBuf,
    pub info: SandboxDiskInfo,
    pub lease: DiskLeaseGuard,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiskSidecarMeta {
    #[serde(default)]
    label: String,
    #[serde(default)]
    created_at_unix_ms: u64,
}

#[derive(Debug, Clone)]
enum AttachmentState {
    ReadWrite { sandbox_id: String },
    ReadOnly { sandbox_ids: BTreeSet<String> },
}

#[derive(Debug, Default)]
struct DiskLockState {
    attachment: Option<AttachmentState>,
    maint_op: Option<&'static str>,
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

struct MaintGuard {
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

/// Manages persistent CoW ext4 disks and per-sandbox attachment leases.
#[derive(Debug)]
pub struct DiskManager {
    store: Arc<DiskStore>,
    meta_dir: PathBuf,
    locks: Arc<Mutex<HashMap<String, DiskLockState>>>,
    ephemeral_disks: Arc<Mutex<HashSet<String>>>,
    checkpoint_mode: AtomicU8,
}

impl DiskManager {
    /// Open or initialize the persistent disk store rooted at `root`.
    ///
    /// # Errors
    /// Returns an error if the store directories cannot be created or violate symlink guards.
    pub fn open(root: impl AsRef<Path>) -> anyhow::Result<Self> {
        let store = DiskStore::open(root)?;
        let meta_dir = store.root().join(META_DIR);
        ensure_private_dir(&meta_dir)?;
        let default_mode = DiskCheckpointMode::from_env_value(
            env::var(ENV_STRICT_DISK_CHECKPOINT).ok().as_deref(),
        );
        Ok(Self {
            store: Arc::new(store),
            meta_dir,
            locks: Arc::new(Mutex::new(HashMap::new())),
            ephemeral_disks: Arc::new(Mutex::new(HashSet::new())),
            checkpoint_mode: AtomicU8::new(default_mode as u8),
        })
    }

    /// Return the configured persistent disk checkpoint unmount policy.
    #[must_use]
    pub fn checkpoint_mode(&self) -> DiskCheckpointMode {
        DiskCheckpointMode::from_u8(self.checkpoint_mode.load(Ordering::Acquire))
    }

    /// Override the persistent disk checkpoint unmount policy (`Strict` vs `BestEffort`).
    pub fn set_checkpoint_mode(&self, mode: DiskCheckpointMode) {
        self.checkpoint_mode.store(mode as u8, Ordering::Release);
    }

    /// Resolve effective checkpoint mode for a `CreateCheckpoint` request, honoring an explicit
    /// `pumice.disk.checkpoint_mode` label if provided or falling back to [`Self::checkpoint_mode`].
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] if the label has an unrecognized value.
    pub fn resolve_checkpoint_mode(
        &self,
        labels: &HashMap<String, String>,
    ) -> Result<DiskCheckpointMode, SandboxError> {
        if let Some(raw) = labels.get(LABEL_DISK_CHECKPOINT_MODE) {
            return DiskCheckpointMode::parse_str(raw).ok_or_else(|| {
                SandboxError::InvalidArgument(format!(
                    "invalid {LABEL_DISK_CHECKPOINT_MODE} value {raw:?} (expected 'strict' or \
                     'best_effort')"
                ))
            });
        }
        Ok(self.checkpoint_mode())
    }

    /// Evaluate the result of guest `sync && umount` during `CreateCheckpoint`, enforcing strict vs
    /// best-effort semantics.
    ///
    /// # Errors
    /// Returns [`SandboxError::FailedPrecondition`] in [`DiskCheckpointMode::Strict`] if clean
    /// unmount could not be verified (for example due to open FDs keeping the mount busy).
    pub fn evaluate_checkpoint_unmount(
        &self,
        mode: DiskCheckpointMode,
        sandbox_id: &str,
        disk_id: &str,
        mount_path: &str,
        exec_res: Result<(i32, String, String), SandboxError>,
    ) -> Result<CheckpointDiskUnmount, SandboxError> {
        match exec_res {
            Ok((0, stdout, _)) => {
                if stdout.contains("PUMICE_NOT_MOUNTED") {
                    Ok(CheckpointDiskUnmount::AlreadyUnmounted)
                } else {
                    Ok(CheckpointDiskUnmount::Unmounted)
                }
            }
            Ok((code, stdout, stderr)) => {
                let detail = format_unmount_failure_detail(code, &stdout, &stderr);
                match mode {
                    DiskCheckpointMode::Strict => Err(SandboxError::FailedPrecondition(format!(
                        "cannot checkpoint sandbox '{sandbox_id}' with attached persistent disk \
                         '{disk_id}' at '{mount_path}': clean unmount failed (open file \
                         descriptors or busy mount): {detail}"
                    ))),
                    DiskCheckpointMode::BestEffort => {
                        tracing::warn!(
                            sandbox_id,
                            disk_id,
                            mount_path,
                            exit_code = code,
                            detail = %detail,
                            "best-effort disk checkpoint proceeding despite failed guest unmount"
                        );
                        Ok(CheckpointDiskUnmount::SkippedBusy)
                    }
                }
            }
            Err(err) => match mode {
                DiskCheckpointMode::Strict => Err(SandboxError::FailedPrecondition(format!(
                    "cannot checkpoint sandbox '{sandbox_id}' with attached persistent disk \
                     '{disk_id}' at '{mount_path}': guest sync/unmount failed: {err}"
                ))),
                DiskCheckpointMode::BestEffort => {
                    tracing::warn!(
                        sandbox_id,
                        disk_id,
                        mount_path,
                        error = %err,
                        "best-effort disk checkpoint proceeding despite guest unmount error"
                    );
                    Ok(CheckpointDiskUnmount::SkippedBusy)
                }
            },
        }
    }

    /// Borrow the underlying [`DiskStore`].
    #[must_use]
    pub fn store(&self) -> &DiskStore {
        &self.store
    }

    /// Return a cloned handle to the underlying [`DiskStore`].
    #[must_use]
    pub fn store_arc(&self) -> Arc<DiskStore> {
        Arc::clone(&self.store)
    }

    /// Validate a protobuf [`PersistentDiskConfig`].
    ///
    /// Returns `Ok(None)` if `cfg.disk_id` and all other fields are empty/unset, or `Ok(Some(..))`
    /// after validating `disk_id` and `mount_path`.
    ///
    /// # Errors
    /// Returns [`SandboxError::InvalidArgument`] if `disk_id` is empty when
    /// `mount_path`/`read_only` are set, if `disk_id` is invalid, or if `mount_path` is not a valid
    /// absolute non-traversal guest path.
    pub fn validate_disk_config(
        &self,
        cfg: &PersistentDiskConfig,
    ) -> Result<Option<ValidatedDiskSpec>, SandboxError> {
        if cfg.disk_id.is_empty() && cfg.cache_key.is_empty() {
            if !cfg.mount_path.is_empty() || cfg.read_only {
                return Err(SandboxError::InvalidArgument(
                    "disk.disk_id or disk.cache_key must not be empty when mount_path or read_only are set"
                        .to_string(),
                ));
            }
            return Ok(None);
        }
        if !cfg.disk_id.is_empty() && !cfg.cache_key.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "disk.disk_id and disk.cache_key cannot both be set".to_string(),
            ));
        }

        let source = if !cfg.cache_key.is_empty() {
            let key = CacheKey::try_new(&cfg.cache_key).map_err(|e| {
                SandboxError::InvalidArgument(format!("invalid disk.cache_key: {e}"))
            })?;
            DiskAttachmentSource::CacheBase(key)
        } else {
            let disk_id = DiskId::try_new(&cfg.disk_id)
                .map_err(|e| SandboxError::InvalidArgument(format!("invalid disk.disk_id: {e}")))?;
            DiskAttachmentSource::Persistent(disk_id)
        };
        let mount_path = normalize_disk_mount_path(&cfg.mount_path)?;
        Ok(Some(ValidatedDiskSpec {
            source,
            mount_path,
            read_only: cfg.read_only,
        }))
    }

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

    /// Promote an unattached or read-only-attached disk into an immutable `0o444` cache base
    /// volume (`PromoteCacheBase`).
    pub async fn promote_cache_base(
        &self,
        raw_source_disk_id: &str,
        raw_cache_key: &str,
    ) -> Result<PromoteCacheBaseResponse, SandboxError> {
        if raw_source_disk_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "source_disk_id must not be empty".to_string(),
            ));
        }
        if raw_cache_key.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "cache_key must not be empty".to_string(),
            ));
        }
        let src_id = DiskId::try_new(raw_source_disk_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid source_disk_id: {e}")))?;
        let key = CacheKey::try_new(raw_cache_key)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid cache_key: {e}")))?;

        let maint = self.acquire_maint(
            src_id.as_str(),
            "promote_cache",
            false,
            "cannot promote cache base while source disk is attached read-write; detach or use read-only attachment",
        )?;

        let store = Arc::clone(&self.store);
        let info = run_blocking(move || {
            let _maint = maint;
            store
                .promote_cache_base(&src_id, &key)
                .map_err(map_disk_error)
        })
        .await?;

        Ok(PromoteCacheBaseResponse {
            cache: Some(map_cache_base_info(info)),
        })
    }

    /// List all immutable `0o444` cache base volumes (`ListCacheBases`).
    pub async fn list_cache_bases(&self) -> Result<ListCacheBasesResponse, SandboxError> {
        let store = Arc::clone(&self.store);
        let caches = run_blocking(move || store.list_cache_bases().map_err(map_disk_error)).await?;
        Ok(ListCacheBasesResponse {
            caches: caches.into_iter().map(map_cache_base_info).collect(),
        })
    }

    /// Delete an immutable `0o444` cache base volume (`DeleteCacheBase`).
    pub async fn delete_cache_base(
        &self,
        raw_cache_key: &str,
    ) -> Result<DeleteCacheBaseResponse, SandboxError> {
        if raw_cache_key.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "cache_key must not be empty".to_string(),
            ));
        }
        let key = CacheKey::try_new(raw_cache_key)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid cache_key: {e}")))?;

        let store = Arc::clone(&self.store);
        let key_clone = key.clone();
        run_blocking(move || store.delete_cache_base(&key_clone).map_err(map_disk_error)).await?;

        Ok(DeleteCacheBaseResponse {
            cache_key: key.as_str().to_string(),
            deleted: true,
        })
    }

    fn acquire_maint(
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

    fn acquire_maint_pair(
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

    fn read_meta(&self, disk_id: &str) -> Option<DiskSidecarMeta> {
        read_meta_at(&self.meta_dir, disk_id)
    }

    fn attached_sandbox_id(&self, disk_id: &str) -> String {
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

/// Validate and normalize a guest mount path for [`PersistentDiskConfig`].
///
/// Defaults empty input to `/data` and rejects `/`, relative paths, `..`, `.`, `//`, and NUL bytes.
///
/// # Errors
/// Returns [`SandboxError::InvalidArgument`] if the path is invalid.
pub fn normalize_disk_mount_path(raw: &str) -> Result<String, SandboxError> {
    if raw.is_empty() {
        return Ok(DEFAULT_DISK_MOUNT_PATH.to_string());
    }
    validate_guest_path(raw).map_err(|e| SandboxError::InvalidArgument(e.to_string()))?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SandboxError::InvalidArgument(
            "disk.mount_path must not be root '/'".to_string(),
        ));
    }
    if trimmed
        .split('/')
        .skip(1)
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(SandboxError::InvalidArgument(format!(
            "disk.mount_path must be normalized (no '//', '.', or '..'): {raw}"
        )));
    }
    Ok(trimmed.to_string())
}

const fn map_clone_method(method: CloneMethod) -> DiskCloneMethod {
    match method {
        CloneMethod::Reflink => DiskCloneMethod::Reflink,
        CloneMethod::SparseCopy => DiskCloneMethod::SparseCopy,
    }
}

fn map_cache_base_info(info: CacheBaseInfo) -> ProtoCacheBaseInfo {
    ProtoCacheBaseInfo {
        key: info.key.as_str().to_string(),
        digest_sha256: info.digest_sha256,
        logical_bytes: info.logical_bytes,
        allocated_bytes: info.allocated_bytes,
        block_size: info.block_size,
    }
}

fn format_unmount_failure_detail(code: i32, stdout: &str, stderr: &str) -> String {
    let err_trimmed = stderr.trim();
    let out_trimmed = stdout.trim();
    if let Some(rest) = err_trimmed.strip_prefix("PUMICE_UMOUNT_BUSY|") {
        let cleaned = rest.replace('|', "; ");
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if !err_trimmed.is_empty() {
        return format!("exit={code}: {err_trimmed}");
    }
    if !out_trimmed.is_empty() {
        return format!("exit={code}: {out_trimmed}");
    }
    format!("exit={code}")
}

/// Map a [`DiskError`] into the appropriate [`SandboxError`] status code.
#[must_use]
pub fn map_disk_error(err: DiskError) -> SandboxError {
    match err {
        DiskError::InvalidName(_)
        | DiskError::InvalidSize(_)
        | DiskError::InvalidFormatOption(_) => SandboxError::InvalidArgument(err.to_string()),
        DiskError::NotFound(_) => SandboxError::NotFound(err.to_string()),
        DiskError::AlreadyExists(_) | DiskError::Locked(_) | DiskError::FormatterUnavailable(_) => {
            SandboxError::FailedPrecondition(err.to_string())
        }
        DiskError::QuotaExceeded { .. } => SandboxError::ResourceExhausted(err.to_string()),
        DiskError::UnsafePath(_) | DiskError::FormatFailed { .. } | DiskError::Io { .. } => {
            SandboxError::Internal(err.to_string())
        }
        other => SandboxError::Internal(other.to_string()),
    }
}

async fn run_blocking<F, T>(f: F) -> Result<T, SandboxError>
where
    F: FnOnce() -> Result<T, SandboxError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SandboxError::Internal(format!("blocking disk task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn validates_mount_paths_and_rejects_traversal_or_root() {
        let tmp = TempDir::new().unwrap();
        let mgr = DiskManager::open(tmp.path()).unwrap();

        let default_spec = mgr
            .validate_disk_config(&PersistentDiskConfig {
                disk_id: "proj-a".into(),
                ..Default::default()
            })
            .unwrap()
            .unwrap();
        assert_eq!(default_spec.mount_path, "/data");

        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            mount_path: "/".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap_err();
        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            mount_path: "/data/../etc".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap_err();
        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            mount_path: "/data/./sub".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap_err();
        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            mount_path: "relative/path".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap_err();
        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "".into(),
            mount_path: "/data".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap_err();
        mgr.validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            mount_path: "/data".into(),
            read_only: false,
            cache_key: "cargo-cache".into(),
        })
        .unwrap_err();
    }

    #[tokio::test]
    async fn single_writer_exclusivity_ro_sharing_and_lifecycle_guards() {
        let tmp = TempDir::new().unwrap();
        let mgr = Arc::new(DiskManager::open(tmp.path()).unwrap());

        let created = mgr
            .create_disk("work", 8 * 1024 * 1024, "worklabel".into())
            .await
            .unwrap()
            .disk
            .unwrap();
        assert_eq!(created.id, "work");
        assert_eq!(created.label, "worklabel");
        assert_eq!(created.logical_bytes, 8 * 1024 * 1024);

        let rw_spec = mgr
            .validate_disk_config(&PersistentDiskConfig {
                disk_id: "work".into(),
                mount_path: "/data".into(),
                read_only: false,
                cache_key: String::new(),
            })
            .unwrap()
            .unwrap();
        let ro_spec = mgr
            .validate_disk_config(&PersistentDiskConfig {
                disk_id: "work".into(),
                mount_path: "/data".into(),
                read_only: true,
                cache_key: String::new(),
            })
            .unwrap()
            .unwrap();

        let (_p1, rw_lease) = mgr.acquire_attachment(&rw_spec, "sb-1").unwrap();
        assert!(matches!(
            mgr.acquire_attachment(&rw_spec, "sb-2").unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.acquire_attachment(&ro_spec, "sb-2").unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.delete_disk("work").await.unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.snapshot_disk("work", "s1").await.unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.clone_disk("work", "", "work-clone").await.unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));

        drop(rw_lease);

        let snap = mgr.snapshot_disk("work", "s1").await.unwrap();
        assert_eq!(snap.snapshot_id, "s1");

        let (_p2, ro_lease_1) = mgr.acquire_attachment(&ro_spec, "sb-ro-1").unwrap();
        let (_p3, ro_lease_2) = mgr.acquire_attachment(&ro_spec, "sb-ro-2").unwrap();
        assert!(matches!(
            mgr.acquire_attachment(&rw_spec, "sb-rw").unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.delete_disk("work").await.unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        assert!(matches!(
            mgr.rollback_disk("work", "s1").await.unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));

        let cloned = mgr
            .clone_disk("work", "s1", "work-from-snap")
            .await
            .unwrap();
        assert_eq!(cloned.disk.unwrap().id, "work-from-snap");

        drop(ro_lease_1);
        drop(ro_lease_2);

        let (_p4, rw_lease_2) = mgr.acquire_attachment(&rw_spec, "sb-rw-2").unwrap();
        let cloned_while_rw = mgr
            .clone_disk("work", "s1", "work-from-snap-while-rw")
            .await
            .unwrap();
        assert_eq!(cloned_while_rw.disk.unwrap().id, "work-from-snap-while-rw");
        drop(rw_lease_2);

        mgr.rollback_disk("work", "s1").await.unwrap();
        mgr.delete_disk("work").await.unwrap();
        mgr.delete_disk("work-from-snap").await.unwrap();
        mgr.delete_disk("work-from-snap-while-rw").await.unwrap();
    }

    #[test]
    fn checkpoint_unmount_enforces_strict_vs_best_effort_policies() {
        let tmp = TempDir::new().unwrap();
        let mgr = DiskManager::open(tmp.path()).unwrap();
        assert_eq!(mgr.checkpoint_mode(), DiskCheckpointMode::Strict);

        let mut labels = HashMap::new();
        assert_eq!(
            mgr.resolve_checkpoint_mode(&labels).unwrap(),
            DiskCheckpointMode::Strict
        );
        labels.insert(
            LABEL_DISK_CHECKPOINT_MODE.to_string(),
            "best_effort".to_string(),
        );
        assert_eq!(
            mgr.resolve_checkpoint_mode(&labels).unwrap(),
            DiskCheckpointMode::BestEffort
        );
        labels.insert(LABEL_DISK_CHECKPOINT_MODE.to_string(), "bogus".to_string());
        assert!(matches!(
            mgr.resolve_checkpoint_mode(&labels),
            Err(SandboxError::InvalidArgument(_))
        ));

        assert_eq!(
            mgr.evaluate_checkpoint_unmount(
                DiskCheckpointMode::Strict,
                "sb-1",
                "d-1",
                "/data",
                Ok((0, "PUMICE_UNMOUNTED\n".to_string(), String::new())),
            )
            .unwrap(),
            CheckpointDiskUnmount::Unmounted
        );
        assert_eq!(
            mgr.evaluate_checkpoint_unmount(
                DiskCheckpointMode::Strict,
                "sb-1",
                "d-1",
                "/data",
                Ok((0, "PUMICE_NOT_MOUNTED\n".to_string(), String::new())),
            )
            .unwrap(),
            CheckpointDiskUnmount::AlreadyUnmounted
        );

        let busy_res = || {
            Ok((
                16,
                String::new(),
                "PUMICE_UMOUNT_BUSY|err=umount: /data: target is busy|holders=pid=123(sh):fd=/data/held.lock"
                    .to_string(),
            ))
        };
        let strict_err = mgr
            .evaluate_checkpoint_unmount(
                DiskCheckpointMode::Strict,
                "sb-1",
                "d-1",
                "/data",
                busy_res(),
            )
            .unwrap_err();
        assert!(
            matches!(strict_err, SandboxError::FailedPrecondition(ref m) if m.contains("open file descriptors") && m.contains("target is busy")),
            "unexpected strict err: {strict_err:?}"
        );

        let best_effort_out = mgr
            .evaluate_checkpoint_unmount(
                DiskCheckpointMode::BestEffort,
                "sb-1",
                "d-1",
                "/data",
                busy_res(),
            )
            .unwrap();
        assert_eq!(best_effort_out, CheckpointDiskUnmount::SkippedBusy);
        assert!(!best_effort_out.did_unmount());

        mgr.set_checkpoint_mode(DiskCheckpointMode::BestEffort);
        assert_eq!(mgr.checkpoint_mode(), DiskCheckpointMode::BestEffort);

        for val in [
            "0",
            "false",
            "no",
            "off",
            "best_effort",
            "best-effort",
            " FALSE ",
        ] {
            assert_eq!(
                DiskCheckpointMode::from_env_value(Some(val)),
                DiskCheckpointMode::BestEffort,
                "env value {val:?}"
            );
        }
        for val in [
            "1", "true", "yes", "on", "strict", " STRICT ", "", "unknown",
        ] {
            assert_eq!(
                DiskCheckpointMode::from_env_value(Some(val)),
                DiskCheckpointMode::Strict,
                "env value {val:?}"
            );
        }
        assert_eq!(
            DiskCheckpointMode::from_env_value(None),
            DiskCheckpointMode::Strict
        );

        assert!(matches!(
            mgr.evaluate_checkpoint_unmount(
                DiskCheckpointMode::Strict,
                "sb-1",
                "d-1",
                "/data",
                Err(SandboxError::DeadlineExceeded("timed out".into())),
            ),
            Err(SandboxError::FailedPrecondition(_))
        ));
        assert_eq!(
            mgr.evaluate_checkpoint_unmount(
                DiskCheckpointMode::BestEffort,
                "sb-1",
                "d-1",
                "/data",
                Err(SandboxError::DeadlineExceeded("timed out".into())),
            )
            .unwrap(),
            CheckpointDiskUnmount::SkippedBusy
        );
    }

    #[tokio::test]
    async fn cache_base_promote_anti_poisoning_ephemeral_clones_and_raii_cleanup() {
        use std::io::Write;

        let tmp = TempDir::new().unwrap();
        let mgr = Arc::new(DiskManager::open(tmp.path()).unwrap());

        mgr.create_disk("seed-deps", 8 * 1024 * 1024, "seed".into())
            .await
            .unwrap();

        let rw_spec = mgr
            .validate_disk_config(&PersistentDiskConfig {
                disk_id: "seed-deps".into(),
                mount_path: "/deps".into(),
                read_only: false,
                cache_key: String::new(),
            })
            .unwrap()
            .unwrap();
        let (_p, rw_lease) = mgr.acquire_attachment(&rw_spec, "sb-writer").unwrap();
        assert!(matches!(
            mgr.promote_cache_base("seed-deps", "rust-deps")
                .await
                .unwrap_err(),
            SandboxError::FailedPrecondition(_)
        ));
        drop(rw_lease);

        let promoted = mgr
            .promote_cache_base("seed-deps", "rust-deps")
            .await
            .unwrap()
            .cache
            .unwrap();
        assert_eq!(promoted.key, "rust-deps");
        assert_eq!(promoted.digest_sha256.len(), 64);

        let listed = mgr.list_cache_bases().await.unwrap();
        assert_eq!(listed.caches.len(), 1);
        assert_eq!(listed.caches[0].digest_sha256, promoted.digest_sha256);

        let cache_spec = mgr
            .validate_disk_config(&PersistentDiskConfig {
                disk_id: String::new(),
                mount_path: "/deps".into(),
                read_only: false,
                cache_key: "rust-deps".into(),
            })
            .unwrap()
            .unwrap();

        let att1 = mgr.attach_for_sandbox(&cache_spec, "sb-a").await.unwrap();
        let att2 = mgr.attach_for_sandbox(&cache_spec, "sb-b").await.unwrap();
        assert!(att1.info.ephemeral);
        assert!(att2.info.ephemeral);
        assert_eq!(att1.info.cache_key, "rust-deps");
        assert_ne!(att1.host_path, att2.host_path);

        let user_disks = mgr.list_disks().await.unwrap();
        assert_eq!(user_disks.disks.len(), 1);
        assert_eq!(user_disks.disks[0].id, "seed-deps");

        std::fs::OpenOptions::new()
            .write(true)
            .open(&att1.host_path)
            .unwrap()
            .write_all(b"POISON-ATTEMPT-MUTATION")
            .unwrap();
        let listed_after = mgr.list_cache_bases().await.unwrap();
        assert_eq!(listed_after.caches[0].digest_sha256, promoted.digest_sha256);

        let path1 = att1.host_path.clone();
        let path2 = att2.host_path.clone();
        assert!(path1.exists());
        assert!(path2.exists());
        drop(att1);
        drop(att2);
        assert!(!path1.exists());
        assert!(!path2.exists());

        let del = mgr.delete_cache_base("rust-deps").await.unwrap();
        assert!(del.deleted);
        assert!(mgr.list_cache_bases().await.unwrap().caches.is_empty());
    }
}

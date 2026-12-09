//! Host-side CoW persistent disk store managing disks, snapshots, rollbacks, and quotas.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::cow::{clone_image, file_usage, usage_from_metadata};
use crate::error::{DiskError, Result};
use crate::format::{DiskFormatter, MkfsExt4Formatter};
use crate::lock::DiskLock;
use crate::path_guard::{
    canonicalize_or_create_root, ensure_subdir_nofollow, resolve_single_child,
};
use crate::types::{
    CloneReport, DiskFormatOptions, DiskId, DiskInfo, DiskStoreConfig, DiskUsage, OverwritePolicy,
    SnapshotId,
};

const DISKS_DIR: &str = "disks";
const SNAPSHOTS_DIR: &str = "snapshots";
const CACHE_BASES_DIR: &str = "cache-bases";
const LOCKS_DIR: &str = "locks";

/// Host-side persistent workspace disk tier supporting sparse ext4 images, `FICLONE`
/// snapshots with sparse fallback, atomic rollback, advisory locking, and byte accounting.
#[derive(Debug)]
pub struct DiskStore<F = MkfsExt4Formatter> {
    root: PathBuf,
    disks_dir: PathBuf,
    snapshots_dir: PathBuf,
    cache_bases_dir: PathBuf,
    locks_dir: PathBuf,
    config: DiskStoreConfig,
    formatter: F,
}

impl DiskStore<MkfsExt4Formatter> {
    /// Open or initialize a disk store rooted at `root` using default config and `mkfs.ext4`.
    ///
    /// # Errors
    /// Returns [`DiskError::UnsafePath`] if `root` or managed subdirectories are symlinks,
    /// or [`DiskError::Io`] on filesystem errors.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        Self::with_config(root, DiskStoreConfig::default(), MkfsExt4Formatter::new())
    }
}

impl<F: DiskFormatter> DiskStore<F> {
    /// Open or initialize a disk store with explicit quota config and formatter backend.
    ///
    /// # Errors
    /// Returns [`DiskError::UnsafePath`] or [`DiskError::Io`].
    pub fn with_config(
        root: impl AsRef<Path>,
        config: DiskStoreConfig,
        formatter: F,
    ) -> Result<Self> {
        let root = canonicalize_or_create_root(root.as_ref())?;
        let disks_dir = ensure_subdir_nofollow(&root, DISKS_DIR)?;
        let snapshots_dir = ensure_subdir_nofollow(&root, SNAPSHOTS_DIR)?;
        let cache_bases_dir = ensure_subdir_nofollow(&root, CACHE_BASES_DIR)?;
        let locks_dir = ensure_subdir_nofollow(&root, LOCKS_DIR)?;

        Ok(Self {
            root,
            disks_dir,
            snapshots_dir,
            cache_bases_dir,
            locks_dir,
            config,
            formatter,
        })
    }

    /// Canonicalized root directory of this store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Configured store limits.
    #[must_use]
    pub const fn config(&self) -> DiskStoreConfig {
        self.config
    }

    /// Expected path of disk image `id` inside this store.
    #[must_use]
    pub fn disk_path(&self, id: &DiskId) -> PathBuf {
        self.disks_dir.join(format!("{}.raw", id.as_str()))
    }

    /// Expected path of snapshot image `snap_id` for disk `disk_id`.
    #[must_use]
    pub fn snapshot_path(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> PathBuf {
        self.snapshots_dir
            .join(disk_id.as_str())
            .join(format!("{}.raw", snap_id.as_str()))
    }

    /// Create a sparse raw disk image of `size_bytes` and format it with the configured formatter.
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidSize`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::FormatterUnavailable`],
    /// [`DiskError::FormatFailed`], [`DiskError::Locked`], or [`DiskError::Io`].
    pub fn create_disk(
        &self,
        id: &DiskId,
        size_bytes: u64,
        opts: &DiskFormatOptions,
    ) -> Result<DiskInfo> {
        opts.validate()?;
        let _lock = self.acquire_lock(id)?;
        let path = self.allocate_sparse_file(id, size_bytes)?;
        if let Err(err) = self.formatter.format_ext4(&path, opts) {
            let _ = fs::remove_file(&path);
            return Err(err);
        }
        self.finish_created_disk(id, &path)
    }

    /// Create an unformatted sparse raw disk image of `size_bytes` (`ftruncate` sparse size).
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidSize`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], or [`DiskError::Io`].
    pub fn create_disk_raw(&self, id: &DiskId, size_bytes: u64) -> Result<DiskInfo> {
        let _lock = self.acquire_lock(id)?;
        let path = self.allocate_sparse_file(id, size_bytes)?;
        self.finish_created_disk(id, &path)
    }

    /// Clone an existing disk `src_id` into a new disk `dst_id` via `FICLONE` or sparse fallback.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], or [`DiskError::Io`].
    pub fn clone_disk(&self, src_id: &DiskId, dst_id: &DiskId) -> Result<CloneReport> {
        if src_id == dst_id {
            return Err(DiskError::AlreadyExists(self.disk_path(dst_id)));
        }
        let (_first_lock, _second_lock) = if src_id < dst_id {
            (self.acquire_lock(src_id)?, self.acquire_lock(dst_id)?)
        } else {
            (self.acquire_lock(dst_id)?, self.acquire_lock(src_id)?)
        };

        let src_path = self.validated_disk_path(src_id)?;
        let dst_path = self.validated_disk_path(dst_id)?;
        let src_usage = file_usage(&src_path, None)?;
        if let Some(max_logical) = self.config.max_disk_logical_bytes
            && src_usage.logical_bytes > max_logical
        {
            return Err(DiskError::QuotaExceeded {
                allocated_bytes: src_usage.allocated_bytes,
                logical_bytes: src_usage.logical_bytes,
                quota_bytes: max_logical,
            });
        }
        let report = clone_image(
            &src_path,
            &dst_path,
            OverwritePolicy::FailIfExists,
            self.config.max_total_allocated_bytes,
        )?;
        if let Err(err) = self.check_total_quota(report.usage.logical_bytes) {
            let _ = fs::remove_file(&dst_path);
            return Err(err);
        }
        Ok(report)
    }

    /// Snapshot `disk_id` into `snap_id` via `FICLONE` or sparse fallback.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], or [`DiskError::Io`].
    pub fn snapshot(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> Result<CloneReport> {
        let _lock = self.acquire_lock(disk_id)?;
        let src_path = self.validated_disk_path(disk_id)?;
        let _ = file_usage(&src_path, None)?;
        let snap_dir = ensure_subdir_nofollow(&self.snapshots_dir, disk_id.as_str())?;
        let snap_name = format!("{}.raw", snap_id.as_str());
        let dst_path = resolve_single_child(&snap_dir, &snap_name)?;

        let report = match clone_image(
            &src_path,
            &dst_path,
            OverwritePolicy::FailIfExists,
            self.config.max_total_allocated_bytes,
        ) {
            Ok(rep) => rep,
            Err(err) => {
                let _ = fs::remove_dir(&snap_dir);
                return Err(err);
            }
        };
        if let Err(err) = self.check_total_quota(report.usage.logical_bytes) {
            let _ = fs::remove_file(&dst_path);
            let _ = fs::remove_dir(&snap_dir);
            return Err(err);
        }
        Ok(report)
    }

    /// Atomically roll back `disk_id` to a previously taken snapshot `snap_id`.
    ///
    /// Clones the snapshot to a staging file and renames over the active disk so a failure
    /// mid-rollback never corrupts the live disk image.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::QuotaExceeded`], [`DiskError::Locked`],
    /// or [`DiskError::Io`].
    pub fn rollback(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> Result<CloneReport> {
        let _lock = self.acquire_lock(disk_id)?;
        let snap_path = self.validated_snapshot_path(disk_id, snap_id)?;
        let disk_path = self.validated_disk_path(disk_id)?;

        let snap_usage = file_usage(&snap_path, self.config.max_total_allocated_bytes)?;
        let current_disk_alloc = match file_usage(&disk_path, None) {
            Ok(u) => u.allocated_bytes,
            Err(DiskError::NotFound(_)) => 0,
            Err(e) => return Err(e),
        };
        if let Some(limit) = self.config.max_total_allocated_bytes {
            let total = self.total_allocated_bytes()?;
            let projected = total
                .saturating_sub(current_disk_alloc)
                .saturating_add(snap_usage.allocated_bytes);
            if projected > limit {
                return Err(DiskError::QuotaExceeded {
                    allocated_bytes: projected,
                    logical_bytes: snap_usage.logical_bytes,
                    quota_bytes: limit,
                });
            }
        }

        clone_image(
            &snap_path,
            &disk_path,
            OverwritePolicy::Replace,
            self.config.max_total_allocated_bytes,
        )
    }

    /// Query logical (`st_size`) and allocated (`st_blocks * 512`) byte usage for `disk_id`.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::UnsafePath`], or [`DiskError::Io`].
    pub fn disk_usage(&self, disk_id: &DiskId) -> Result<DiskUsage> {
        let path = self.validated_disk_path(disk_id)?;
        file_usage(&path, self.config.max_total_allocated_bytes)
    }

    /// Query logical and allocated byte usage for snapshot `snap_id` of `disk_id`.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::UnsafePath`], or [`DiskError::Io`].
    pub fn snapshot_usage(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> Result<DiskUsage> {
        let path = self.validated_snapshot_path(disk_id, snap_id)?;
        file_usage(&path, self.config.max_total_allocated_bytes)
    }

    /// Sum physical allocated bytes (`st_blocks * 512`) across disks, snapshots, and cache bases.
    ///
    /// # Errors
    /// Returns [`DiskError::UnsafePath`] or [`DiskError::Io`].
    pub fn total_allocated_bytes(&self) -> Result<u64> {
        let mut total = sum_dir_allocated_bytes(&self.disks_dir)?;
        total = total.saturating_add(sum_dir_allocated_bytes(&self.cache_bases_dir)?);
        for entry in fs::read_dir(&self.snapshots_dir).map_err(|e| {
            DiskError::io(
                format!("reading snapshots dir {}", self.snapshots_dir.display()),
                e,
            )
        })? {
            let entry = entry.map_err(|e| DiskError::io("iterating snapshots dir", e))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| DiskError::io(format!("stat {}", path.display()), e))?;
            if meta.file_type().is_symlink() {
                return Err(DiskError::UnsafePath(format!(
                    "unexpected symlink in snapshots dir: {}",
                    path.display()
                )));
            }
            if meta.file_type().is_dir() {
                total = total.saturating_add(sum_dir_allocated_bytes(&path)?);
            }
        }
        Ok(total)
    }

    /// List all managed disk IDs sorted lexicographically.
    ///
    /// # Errors
    /// Returns [`DiskError::Io`].
    pub fn list_disks(&self) -> Result<Vec<DiskId>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.disks_dir).map_err(|e| {
            DiskError::io(format!("reading disks dir {}", self.disks_dir.display()), e)
        })? {
            let entry = entry.map_err(|e| DiskError::io("iterating disks dir", e))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(".raw")
                && let Ok(id) = DiskId::try_new(stem)
            {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }

    /// List all snapshot IDs for `disk_id` sorted lexicographically.
    ///
    /// # Errors
    /// Returns [`DiskError::UnsafePath`] or [`DiskError::Io`].
    pub fn list_snapshots(&self, disk_id: &DiskId) -> Result<Vec<SnapshotId>> {
        let snap_dir = resolve_single_child(&self.snapshots_dir, disk_id.as_str())?;
        let entries = match fs::read_dir(&snap_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(DiskError::io(
                    format!("reading snapshot dir {}", snap_dir.display()),
                    err,
                ));
            }
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| DiskError::io("iterating snapshot dir", e))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(".raw")
                && let Ok(id) = SnapshotId::try_new(stem)
            {
                out.push(id);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Delete a single snapshot `snap_id` belonging to `disk_id`.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn delete_snapshot(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> Result<()> {
        let _lock = self.acquire_lock(disk_id)?;
        let path = self.validated_snapshot_path(disk_id, snap_id)?;
        remove_regular_nofollow(&path)
    }

    /// Delete `disk_id`, all of its snapshots, and its lock file.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`] if the disk does not exist, [`DiskError::Locked`],
    /// [`DiskError::UnsafePath`], or [`DiskError::Io`].
    pub fn delete_disk(&self, disk_id: &DiskId) -> Result<()> {
        let lock = self.acquire_lock(disk_id)?;
        let disk_path = self.validated_disk_path(disk_id)?;
        remove_regular_nofollow(&disk_path)?;

        let snap_dir = resolve_single_child(&self.snapshots_dir, disk_id.as_str())?;
        if let Ok(meta) = fs::symlink_metadata(&snap_dir) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(DiskError::UnsafePath(format!(
                    "snapshot dir must not be a symlink: {}",
                    snap_dir.display()
                )));
            }
            for entry in fs::read_dir(&snap_dir).map_err(|e| {
                DiskError::io(format!("reading snapshot dir {}", snap_dir.display()), e)
            })? {
                let entry = entry.map_err(|e| DiskError::io("iterating snapshot dir", e))?;
                let p = entry.path();
                remove_regular_nofollow(&p)?;
            }
            fs::remove_dir(&snap_dir).map_err(|e| {
                DiskError::io(format!("removing snapshot dir {}", snap_dir.display()), e)
            })?;
        }

        let lock_path = lock.path().to_path_buf();
        let _ = fs::remove_file(&lock_path);
        drop(lock);
        Ok(())
    }

    /// Acquire the exclusive advisory lock for `disk_id`.
    ///
    /// # Errors
    /// Returns [`DiskError::Locked`] if already held, or [`DiskError::Io`] /
    /// [`DiskError::UnsafePath`].
    pub fn acquire_lock(&self, disk_id: &DiskId) -> Result<DiskLock> {
        let lock_name = format!("{}.lock", disk_id.as_str());
        DiskLock::try_acquire(&self.locks_dir, &lock_name)
    }

    pub(crate) fn cache_bases_dir(&self) -> &Path {
        &self.cache_bases_dir
    }

    pub(crate) fn locks_dir(&self) -> &Path {
        &self.locks_dir
    }

    pub(crate) fn validated_disk_path(&self, id: &DiskId) -> Result<PathBuf> {
        resolve_single_child(&self.disks_dir, &format!("{}.raw", id.as_str()))
    }

    fn validated_snapshot_path(&self, disk_id: &DiskId, snap_id: &SnapshotId) -> Result<PathBuf> {
        let snap_dir = resolve_single_child(&self.snapshots_dir, disk_id.as_str())?;
        match fs::symlink_metadata(&snap_dir) {
            Ok(meta) if meta.file_type().is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(DiskError::UnsafePath(format!(
                    "snapshot directory is symlink or non-directory: {}",
                    snap_dir.display()
                )));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(DiskError::NotFound(
                    snap_dir.join(format!("{}.raw", snap_id.as_str())),
                ));
            }
            Err(err) => {
                return Err(DiskError::io(
                    format!("stat snapshot dir {}", snap_dir.display()),
                    err,
                ));
            }
        }
        resolve_single_child(&snap_dir, &format!("{}.raw", snap_id.as_str()))
    }

    fn allocate_sparse_file(&self, id: &DiskId, size_bytes: u64) -> Result<PathBuf> {
        if size_bytes == 0 {
            return Err(DiskError::InvalidSize(
                "disk size must be greater than zero".to_string(),
            ));
        }
        if let Some(max_logical) = self.config.max_disk_logical_bytes
            && size_bytes > max_logical
        {
            return Err(DiskError::QuotaExceeded {
                allocated_bytes: 0,
                logical_bytes: size_bytes,
                quota_bytes: max_logical,
            });
        }

        let path = self.validated_disk_path(id)?;
        let file = match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                return Err(DiskError::AlreadyExists(path));
            }
            Err(err) => {
                return Err(DiskError::io(
                    format!("creating disk {}", path.display()),
                    err,
                ));
            }
        };

        if let Err(err) = file.set_len(size_bytes) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(DiskError::io(
                format!("truncating disk {} to {size_bytes} bytes", path.display()),
                err,
            ));
        }
        Ok(path)
    }

    fn finish_created_disk(&self, id: &DiskId, path: &Path) -> Result<DiskInfo> {
        let usage = file_usage(path, self.config.max_total_allocated_bytes)?;
        if let Err(err) = self.check_total_quota(usage.logical_bytes) {
            let _ = fs::remove_file(path);
            return Err(err);
        }
        Ok(DiskInfo {
            id: id.clone(),
            path: path.to_path_buf(),
            usage,
        })
    }

    pub(crate) fn check_total_quota(&self, latest_logical: u64) -> Result<()> {
        if let Some(limit) = self.config.max_total_allocated_bytes {
            let total = self.total_allocated_bytes()?;
            if total > limit {
                return Err(DiskError::QuotaExceeded {
                    allocated_bytes: total,
                    logical_bytes: latest_logical,
                    quota_bytes: limit,
                });
            }
        }
        Ok(())
    }
}

fn sum_dir_allocated_bytes(dir: &Path) -> Result<u64> {
    let mut total: u64 = 0;
    for entry in
        fs::read_dir(dir).map_err(|e| DiskError::io(format!("reading {}", dir.display()), e))?
    {
        let entry = entry.map_err(|e| DiskError::io("iterating directory", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| DiskError::io(format!("stat {}", path.display()), e))?;
        if meta.file_type().is_symlink() {
            return Err(DiskError::UnsafePath(format!(
                "unexpected symlink in managed dir: {}",
                path.display()
            )));
        }
        if meta.file_type().is_file() {
            total = total.saturating_add(usage_from_metadata(&meta, None).allocated_bytes);
        }
    }
    Ok(total)
}

pub(crate) fn remove_regular_nofollow(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(DiskError::NotFound(path.to_path_buf()));
        }
        Err(err) => {
            return Err(DiskError::io(format!("stat {}", path.display()), err));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DiskError::UnsafePath(format!(
            "refusing to delete non-regular or symlink path: {}",
            path.display()
        )));
    }
    fs::remove_file(path).map_err(|e| DiskError::io(format!("removing {}", path.display()), e))
}

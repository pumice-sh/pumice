//! Host-side CoW persistent disk coordinator (`pumice-disk`) with attachment lease tracking.
//!
//! Enforces single-writer exclusivity across live microVMs, permits concurrent read-only
//! attachments when no writer holds the disk, blocks destructive or mutating disk operations while
//! attached, and executes blocking `DiskStore` calls off the Tokio async executor.

mod cache_base;
mod lifecycle;
mod locks;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use pumice_disk::{CacheKey, DiskError, DiskId, DiskStore};
use pumice_proto::v1::{PersistentDiskConfig, SandboxDiskInfo};

pub use locks::DiskLeaseGuard;
use locks::DiskLockState;

use crate::archive::validate_guest_path;
use crate::config::ensure_private_dir;
use crate::sandbox_state::SandboxError;

/// Default guest mount directory when [`PersistentDiskConfig::mount_path`] is left empty.
pub const DEFAULT_DISK_MOUNT_PATH: &str = "/data";
/// Environment variable controlling whether `CreateCheckpoint` requires a clean persistent disk
/// unmount (`1`/`true`/`strict`, default) or falls back to best-effort (`0`/`false`/`best_effort`).
pub const ENV_STRICT_DISK_CHECKPOINT: &str = "PUMICE_STRICT_DISK_CHECKPOINT";
/// Optional checkpoint label key overriding the daemon's default disk checkpoint mode
/// (`"strict"` or `"best_effort"`).
pub const LABEL_DISK_CHECKPOINT_MODE: &str = "pumice.disk.checkpoint_mode";

const META_DIR: &str = "meta";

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

    pub(super) fn from_env_value(raw: Option<&str>) -> Self {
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

pub(super) async fn run_blocking<F, T>(f: F) -> Result<T, SandboxError>
where
    F: FnOnce() -> Result<T, SandboxError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SandboxError::Internal(format!("blocking disk task failed: {e}")))?
}

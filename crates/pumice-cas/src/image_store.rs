//! Multi-image content-addressed EROFS/rootfs chunk store (`ImageCasStore`).
//!
//! Stores immutable 4 KiB-chunked SHA-256 content-addressed blobs shared across multiple imported
//! OCI images, persists atomic per-image manifests, tracks blob refcounts under advisory file
//! locks, and performs mark-and-sweep garbage collection (`gc`) of unreferenced blobs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::{CasError, Result};
use crate::host_fs::canonicalize_root;
use crate::path_guard::reject_special_file_type;
use crate::types::{CasLimits, Digest, EntryMode, RelPath};

/// Fixed 4 KiB chunk size matching EROFS `CHUNKED_FILE` / DAX block granularity.
pub const IMAGE_CHUNK_SIZE: usize = 4096;
/// Required 2 MiB alignment for `virtio-pmem` RO DAX rootfs images.
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;
/// Required 4 KiB filesystem block size for `FS_DAX` (`PAGE_SIZE`).
pub const DAX_BLOCK_SIZE_BYTES: u32 = 4096;

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xe2, 0xe1, 0xf5, 0xe0];
const EROFS_BLKSZBITS_OFFSET: usize = EROFS_SUPER_OFFSET + 12;
const EROFS_FEATURE_INCOMPAT_OFFSET: usize = EROFS_SUPER_OFFSET + 80;
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x04;
const EROFS_FEATURE_INCOMPAT_COMPRESSED_MASK: u32 = 0x02 | 0x08 | 0x10 | 0x20 | 0x40;

const MAX_IMAGE_NAME_LEN: usize = 128;
const DEFAULT_IMAGE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const DEFAULT_IMAGE_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_IMAGE_MAX_FILES: u32 = 500_000;
const DEFAULT_IMAGE_MAX_PATH_DEPTH: usize = 128;

static IMG_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct ImageStoreLockGuard {
    _file: File,
}

/// Validate an image name for safe single-segment manifest storage (no path traversal).
///
/// # Errors
///
/// Returns [`CasError::InvalidImageName`] if the name is empty, longer than 128 bytes, contains
/// path separators or NUL bytes, starts with `.` or `-`, or uses characters outside ASCII
/// `[A-Za-z0-9._-]`.
pub fn validate_image_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_IMAGE_NAME_LEN {
        return Err(CasError::InvalidImageName(format!(
            "image name must be 1..={MAX_IMAGE_NAME_LEN} characters, got {name:?}"
        )));
    }
    if name == "." || name == ".." {
        return Err(CasError::InvalidImageName(format!(
            "image name {name:?} is reserved"
        )));
    }
    if name.starts_with('.') || name.starts_with('-') {
        return Err(CasError::InvalidImageName(format!(
            "image name {name:?} must not start with '.' or '-'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CasError::InvalidImageName(format!(
            "image name {name:?} may only contain ASCII letters, digits, '.', '_', or '-'"
        )));
    }
    Ok(())
}

/// Reference to a single 4 KiB (or trailing partial) content-addressed chunk within a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageChunkRef {
    /// SHA-256 digest of the chunk bytes.
    pub digest: Digest,
    /// Byte length of the chunk (`1..=4096`).
    pub size: u32,
}

/// Entry kind stored in an [`ImageManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ImageEntryKind {
    /// Regular file backed by an ordered sequence of 4 KiB content-addressed chunks.
    File {
        /// Logical file size in bytes.
        size: u64,
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
        /// Ordered chunk references (empty for zero-byte files).
        chunks: Vec<ImageChunkRef>,
    },
    /// Directory entry preserving POSIX permission bits.
    Dir {
        /// Masked POSIX permission bits (`0o000..=0o777`).
        mode: EntryMode,
    },
    /// Symbolic link entry (target preserved verbatim for guest rootfs semantics).
    Symlink {
        /// Raw symlink target string.
        target: String,
    },
}

/// Single rootfs entry persisted inside an [`ImageManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifestEntry {
    /// Validated rootfs-relative POSIX path.
    pub path: RelPath,
    /// Kind and payload metadata for the entry.
    #[serde(flatten)]
    pub kind: ImageEntryKind,
}

/// Atomic per-image CAS manifest persisted at `manifests/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifest {
    /// Validated local image name.
    pub name: String,
    /// Rootfs filesystem format (`"erofs"`, `"ext4"`, etc.).
    pub fs_type: String,
    /// Directory path containing the built image assets (`rootfs.erofs`, `vmlinux`, etc.).
    pub asset_dir: String,
    /// Total logical bytes across all regular files in this image.
    pub logical_bytes: u64,
    /// Bytes across distinct chunk blobs in this image not referenced by any other image at
    /// import.
    pub unique_stored_bytes: u64,
    /// Count of distinct chunk blobs in this image shared with other images at import.
    pub shared_blob_count: u64,
    /// Count of distinct chunk blobs unique to this image at import.
    pub unique_blob_count: u64,
    /// Logical bytes saved via intra-image and cross-image chunk deduplication.
    pub dedup_bytes_saved: u64,
    /// Map of distinct chunk blob SHA-256 digests referenced by this image to their byte lengths.
    pub chunks: BTreeMap<Digest, u64>,
    /// Sorted list of all rootfs entries (files, directories, symlinks).
    pub entries: Vec<ImageManifestEntry>,
    /// Manifest creation timestamp in Unix milliseconds.
    pub created_at_unix_ms: u64,
}

/// Input entry for [`ImageCasStore::register_rootfs_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageInputEntry {
    /// Regular file supplied as contiguous raw bytes (automatically split into 4 KiB chunks).
    File {
        /// Validated rootfs-relative path.
        path: RelPath,
        /// POSIX permission bits.
        mode: EntryMode,
        /// Raw file bytes.
        data: Vec<u8>,
    },
    /// Regular file supplied as pre-sliced chunk buffers (`1..=4096` bytes each).
    ChunkedFile {
        /// Validated rootfs-relative path.
        path: RelPath,
        /// POSIX permission bits.
        mode: EntryMode,
        /// Declared total byte length (must equal sum of chunk lengths).
        size: u64,
        /// Ordered chunk buffers.
        chunks: Vec<Vec<u8>>,
    },
    /// Directory entry.
    Dir {
        /// Validated rootfs-relative path.
        path: RelPath,
        /// POSIX permission bits.
        mode: EntryMode,
    },
    /// Symbolic link entry.
    Symlink {
        /// Validated rootfs-relative path.
        path: RelPath,
        /// Raw symlink target.
        target: String,
    },
}

/// Structured input for [`ImageCasStore::register_rootfs_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTreeInput {
    /// Validated image name.
    pub name: String,
    /// Rootfs filesystem format (`"erofs"`, `"ext4"`, etc.).
    pub fs_type: String,
    /// Optional asset directory path associated with this image.
    pub asset_dir: Option<PathBuf>,
    /// Rootfs entries to index and deduplicate.
    pub entries: Vec<ImageInputEntry>,
}

/// Summary statistics returned by [`ImageCasStore::gc`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageGcStats {
    /// Unreferenced chunk blobs deleted from `blobs/`.
    pub removed_blobs: u64,
    /// Disk bytes reclaimed across deleted chunk blobs.
    pub reclaimed_bytes: u64,
    /// Live images remaining in the store after GC.
    pub remaining_images: u64,
    /// Live referenced chunk blobs remaining in the store after GC.
    pub remaining_blobs: u64,
}

/// Aggregate storage and deduplication statistics returned by [`ImageCasStore::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageStoreStats {
    /// Number of registered image manifests.
    pub image_count: u64,
    /// Sum of `logical_bytes` across all registered images.
    pub total_logical_bytes: u64,
    /// Total bytes across all blob files currently on disk under `blobs/`.
    pub total_stored_bytes: u64,
    /// Total bytes across distinct blobs currently referenced by registered images.
    pub referenced_stored_bytes: u64,
    /// Number of blob files currently on disk under `blobs/`.
    pub total_blobs: u64,
    /// Number of distinct blobs referenced by at least one registered image.
    pub referenced_blobs: u64,
    /// Number of unreferenced blob files on disk awaiting [`ImageCasStore::gc`].
    pub unreferenced_blobs: u64,
    /// Number of distinct blobs currently shared by two or more registered images.
    pub shared_blobs: u64,
    /// Aggregate logical bytes saved across live images (`total_logical_bytes -
    /// referenced_stored_bytes`).
    pub dedup_bytes_saved: u64,
}

/// Multi-image 4 KiB-chunked SHA-256 content-addressed store on the host filesystem.
#[derive(Debug, Clone)]
pub struct ImageCasStore {
    root: PathBuf,
}

impl ImageCasStore {
    /// Open or initialize an [`ImageCasStore`] rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if the store directory layout cannot be created.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        for sub in ["blobs", "manifests", "tmp"] {
            let dir = root.join(sub);
            fs::create_dir_all(&dir)
                .map_err(|e| CasError::io(format!("create image CAS dir {}", dir.display()), e))?;
        }
        Ok(Self { root })
    }

    /// Return the root directory path of this image CAS store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Walk an extracted rootfs directory, store 4 KiB chunks into shared CAS, and persist an
    /// atomic manifest for `name`.
    ///
    /// Re-importing the same `name` replaces its manifest idempotently without double-counting
    /// blob refcounts.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidImageName`], [`CasError::InvalidPath`], [`CasError::UnsafePath`],
    /// [`CasError::UnsupportedEntryType`], [`CasError::LimitExceeded`], or [`CasError::Io`].
    pub fn import_rootfs_dir(
        &self,
        name: &str,
        fs_type: &str,
        asset_dir: Option<&Path>,
        rootfs_dir: impl AsRef<Path>,
    ) -> Result<ImageManifest> {
        let limits = default_image_limits();
        self.import_rootfs_dir_with_limits(name, fs_type, asset_dir, rootfs_dir, &limits)
    }

    /// Walk an extracted rootfs directory with custom resource `limits` and register `name`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidImageName`], [`CasError::InvalidPath`], [`CasError::UnsafePath`],
    /// [`CasError::UnsupportedEntryType`], [`CasError::LimitExceeded`], or [`CasError::Io`].
    pub fn import_rootfs_dir_with_limits(
        &self,
        name: &str,
        fs_type: &str,
        asset_dir: Option<&Path>,
        rootfs_dir: impl AsRef<Path>,
        limits: &CasLimits,
    ) -> Result<ImageManifest> {
        validate_image_name(name)?;
        validate_fs_type(fs_type)?;
        let canonical_rootfs = canonicalize_root(rootfs_dir.as_ref())?;

        let _lock = self.lock_exclusive()?;
        let mut other_refcounts = self.load_other_refcounts_unlocked(name)?;

        let mut entries = Vec::new();
        let mut chunks_map: BTreeMap<Digest, u64> = BTreeMap::new();
        let mut counters = WalkCounters::default();

        self.walk_rootfs_rec(
            &canonical_rootfs,
            None,
            limits,
            &mut counters,
            &mut entries,
            &mut chunks_map,
        )?;

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        self.finalize_registration_unlocked(
            PendingManifest {
                name,
                fs_type,
                asset_dir,
                logical_bytes: counters.total_bytes,
                chunks_map,
                entries,
            },
            &mut other_refcounts,
        )
    }

    /// Register a pre-parsed or pre-chunked rootfs tree into the shared CAS store.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidImageName`], [`CasError::InvalidPath`], [`CasError::UnsafePath`],
    /// or [`CasError::Io`].
    pub fn register_rootfs_tree(&self, input: &ImageTreeInput) -> Result<ImageManifest> {
        validate_image_name(&input.name)?;
        validate_fs_type(&input.fs_type)?;

        let _lock = self.lock_exclusive()?;
        let mut other_refcounts = self.load_other_refcounts_unlocked(&input.name)?;

        let mut sorted_inputs: Vec<&ImageInputEntry> = input.entries.iter().collect();
        sorted_inputs.sort_by(|a, b| input_entry_path(a).cmp(input_entry_path(b)));

        let mut seen_paths: BTreeSet<RelPath> = BTreeSet::new();
        let mut seen_non_dirs: BTreeSet<RelPath> = BTreeSet::new();
        let mut entries = Vec::with_capacity(sorted_inputs.len());
        let mut chunks_map: BTreeMap<Digest, u64> = BTreeMap::new();
        let mut logical_bytes: u64 = 0;

        for item in sorted_inputs {
            let path = input_entry_path(item);
            if !seen_paths.insert(path.clone()) {
                return Err(CasError::InvalidPath(format!(
                    "duplicate entry path in rootfs tree: {path}"
                )));
            }
            check_ancestors_not_non_dir(path, &seen_non_dirs)?;

            match item {
                ImageInputEntry::Dir { path, mode } => {
                    entries.push(ImageManifestEntry {
                        path: path.clone(),
                        kind: ImageEntryKind::Dir { mode: *mode },
                    });
                }
                ImageInputEntry::Symlink { path, target } => {
                    validate_symlink_target(path, target)?;
                    seen_non_dirs.insert(path.clone());
                    entries.push(ImageManifestEntry {
                        path: path.clone(),
                        kind: ImageEntryKind::Symlink {
                            target: target.clone(),
                        },
                    });
                }
                ImageInputEntry::File { path, mode, data } => {
                    seen_non_dirs.insert(path.clone());
                    let file_size = u64::try_from(data.len()).unwrap_or(u64::MAX);
                    logical_bytes = logical_bytes.saturating_add(file_size);
                    let mut file_chunks = Vec::new();
                    for slice in data.chunks(IMAGE_CHUNK_SIZE) {
                        let chunk_len = u32::try_from(slice.len()).unwrap_or(u32::MAX);
                        let digest = self.put_blob_unlocked(slice)?;
                        chunks_map
                            .entry(digest)
                            .or_insert_with(|| u64::from(chunk_len));
                        file_chunks.push(ImageChunkRef {
                            digest,
                            size: chunk_len,
                        });
                    }
                    entries.push(ImageManifestEntry {
                        path: path.clone(),
                        kind: ImageEntryKind::File {
                            size: file_size,
                            mode: *mode,
                            chunks: file_chunks,
                        },
                    });
                }
                ImageInputEntry::ChunkedFile {
                    path,
                    mode,
                    size,
                    chunks,
                } => {
                    seen_non_dirs.insert(path.clone());
                    let mut actual_size: u64 = 0;
                    let mut file_chunks = Vec::with_capacity(chunks.len());
                    for chunk in chunks {
                        if chunk.is_empty() || chunk.len() > IMAGE_CHUNK_SIZE {
                            return Err(CasError::InvalidPath(format!(
                                "invalid chunk size {} for {path} (expected \
                                 1..={IMAGE_CHUNK_SIZE})",
                                chunk.len()
                            )));
                        }
                        let chunk_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
                        actual_size = actual_size.saturating_add(u64::from(chunk_len));
                        let digest = self.put_blob_unlocked(chunk)?;
                        chunks_map
                            .entry(digest)
                            .or_insert_with(|| u64::from(chunk_len));
                        file_chunks.push(ImageChunkRef {
                            digest,
                            size: chunk_len,
                        });
                    }
                    if actual_size != *size {
                        return Err(CasError::InvalidPath(format!(
                            "chunked file {path} declared size {size} does not match chunk sum \
                             {actual_size}"
                        )));
                    }
                    logical_bytes = logical_bytes.saturating_add(*size);
                    entries.push(ImageManifestEntry {
                        path: path.clone(),
                        kind: ImageEntryKind::File {
                            size: *size,
                            mode: *mode,
                            chunks: file_chunks,
                        },
                    });
                }
            }
        }

        self.finalize_registration_unlocked(
            PendingManifest {
                name: &input.name,
                fs_type: &input.fs_type,
                asset_dir: input.asset_dir.as_deref(),
                logical_bytes,
                chunks_map,
                entries,
            },
            &mut other_refcounts,
        )
    }

    /// List all registered image manifests sorted by image name.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Serialization`] if reading manifests fails.
    pub fn list_images(&self) -> Result<Vec<ImageManifest>> {
        let _lock = self.lock_shared()?;
        self.load_all_manifests_unlocked()
    }

    /// Fetch the manifest for `name`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidImageName`], [`CasError::ImageNotFound`],
    /// [`CasError::Serialization`], or [`CasError::Io`].
    pub fn get_image(&self, name: &str) -> Result<ImageManifest> {
        validate_image_name(name)?;
        let _lock = self.lock_shared()?;
        self.read_manifest_unlocked(name)
    }

    /// Remove an image manifest and decrement refcounts for its referenced blobs.
    ///
    /// Blobs whose refcount reaches zero are retained until [`Self::gc`] is invoked; blobs still
    /// referenced by any sibling image remain intact and protected from GC.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::InvalidImageName`], [`CasError::ImageNotFound`], or [`CasError::Io`].
    pub fn remove_image(&self, name: &str) -> Result<ImageManifest> {
        validate_image_name(name)?;
        let _lock = self.lock_exclusive()?;
        let manifest = self.read_manifest_unlocked(name)?;
        let mut refcounts = self.load_or_rebuild_refcounts_unlocked()?;

        let manifest_path = self.manifest_path(name);
        fs::remove_file(&manifest_path).map_err(|e| {
            CasError::io(
                format!("remove image manifest {}", manifest_path.display()),
                e,
            )
        })?;

        decrement_refcounts(&mut refcounts, manifest.chunks.keys().copied());
        self.write_refcounts_unlocked(&refcounts)?;
        Ok(manifest)
    }

    /// Mark-and-sweep garbage collection over `blobs/`.
    ///
    /// Reconciles refcounts from all live manifests under `manifests/`, deletes every unreferenced
    /// blob file, and returns [`ImageGcStats`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Serialization`] if scanning manifests or pruning
    /// blobs fails.
    pub fn gc(&self) -> Result<ImageGcStats> {
        let _lock = self.lock_exclusive()?;
        let manifests = self.load_all_manifests_unlocked()?;
        let live_refcounts = build_refcounts_from_manifests(&manifests);

        let mut removed_blobs: u64 = 0;
        let mut reclaimed_bytes: u64 = 0;
        let mut remaining_blobs: u64 = 0;

        let blobs_root = self.root.join("blobs");
        if blobs_root.is_dir() {
            let shards = fs::read_dir(&blobs_root)
                .map_err(|e| CasError::io(format!("read_dir {}", blobs_root.display()), e))?;
            for shard_res in shards {
                let shard = shard_res.map_err(|e| {
                    CasError::io(format!("read shard entry {}", blobs_root.display()), e)
                })?;
                let shard_path = shard.path();
                if !shard_path.is_dir() {
                    continue;
                }
                let Some(prefix) = shard.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if prefix.len() != 2 {
                    continue;
                }

                let mut shard_empty = true;
                let items = fs::read_dir(&shard_path)
                    .map_err(|e| CasError::io(format!("read_dir {}", shard_path.display()), e))?;
                for item_res in items {
                    let item = item_res.map_err(|e| {
                        CasError::io(format!("read blob entry {}", shard_path.display()), e)
                    })?;
                    let item_path = item.path();
                    let Some(rest) = item.file_name().to_str().map(str::to_owned) else {
                        shard_empty = false;
                        continue;
                    };
                    let full_hex = format!("{prefix}{rest}");
                    let Ok(digest) = Digest::from_hex(&full_hex) else {
                        shard_empty = false;
                        continue;
                    };
                    if live_refcounts.contains_key(&digest) {
                        remaining_blobs = remaining_blobs.saturating_add(1);
                        shard_empty = false;
                    } else {
                        let meta = match fs::symlink_metadata(&item_path) {
                            Ok(m) => m,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => {
                                return Err(CasError::io(
                                    format!("stat blob {}", item_path.display()),
                                    e,
                                ));
                            }
                        };
                        let size = meta.len();
                        match fs::remove_file(&item_path) {
                            Ok(()) => {
                                removed_blobs = removed_blobs.saturating_add(1);
                                reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => {
                                return Err(CasError::io(
                                    format!("remove blob {}", item_path.display()),
                                    e,
                                ));
                            }
                        }
                    }
                }
                if shard_empty {
                    let _ = fs::remove_dir(&shard_path);
                }
            }
        }

        self.write_refcounts_unlocked(&live_refcounts)?;
        Ok(ImageGcStats {
            removed_blobs,
            reclaimed_bytes,
            remaining_images: u64::try_from(manifests.len()).unwrap_or(u64::MAX),
            remaining_blobs,
        })
    }

    /// Return aggregate live store and deduplication statistics across all registered images.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Serialization`] on failure.
    pub fn stats(&self) -> Result<ImageStoreStats> {
        let _lock = self.lock_shared()?;
        let manifests = self.load_all_manifests_unlocked()?;
        let live_refcounts = build_refcounts_from_manifests(&manifests);

        let mut total_logical_bytes: u64 = 0;
        let mut referenced_sizes: BTreeMap<Digest, u64> = BTreeMap::new();
        for manifest in &manifests {
            total_logical_bytes = total_logical_bytes.saturating_add(manifest.logical_bytes);
            for (digest, &size) in &manifest.chunks {
                referenced_sizes.entry(*digest).or_insert(size);
            }
        }

        let referenced_stored_bytes: u64 = referenced_sizes.values().copied().sum();
        let referenced_blobs = u64::try_from(live_refcounts.len()).unwrap_or(u64::MAX);
        let shared_blobs =
            u64::try_from(live_refcounts.values().filter(|&&count| count > 1).count())
                .unwrap_or(u64::MAX);

        let (total_blobs, total_stored_bytes, unreferenced_blobs) =
            self.scan_disk_blobs_unlocked(&live_refcounts)?;
        let dedup_bytes_saved = total_logical_bytes.saturating_sub(referenced_stored_bytes);

        Ok(ImageStoreStats {
            image_count: u64::try_from(manifests.len()).unwrap_or(u64::MAX),
            total_logical_bytes,
            total_stored_bytes,
            referenced_stored_bytes,
            total_blobs,
            referenced_blobs,
            unreferenced_blobs,
            shared_blobs,
            dedup_bytes_saved,
        })
    }

    /// Return whether a chunk blob with `digest` currently exists on disk.
    #[must_use]
    pub fn has_blob(&self, digest: Digest) -> bool {
        self.blob_path(digest).is_file()
    }

    /// Read and SHA-256 verify a chunk blob from disk.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or [`CasError::Io`].
    pub fn read_blob(&self, digest: Digest) -> Result<Vec<u8>> {
        let _lock = self.lock_shared()?;
        let path = self.blob_path(digest);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CasError::ObjectNotFound {
                    kind: "blob",
                    digest: digest.to_hex(),
                });
            }
            Err(e) => {
                return Err(CasError::io(format!("open blob {}", path.display()), e));
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| CasError::io(format!("stat blob {}", path.display()), e))?;
        reject_special_file_type(&path, meta.file_type())?;
        if !meta.is_file() {
            return Err(CasError::UnsafePath(format!(
                "blob path is not a regular file: {}",
                path.display()
            )));
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|e| CasError::io(format!("read blob {}", path.display()), e))?;
        let actual = Digest::from_bytes(&data);
        if actual != digest {
            return Err(CasError::CorruptObject {
                kind: "blob",
                expected: digest.to_hex(),
                actual: actual.to_hex(),
            });
        }
        Ok(data)
    }

    /// Return the current persisted refcount for `digest` (0 if unreferenced).
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Serialization`] on failure.
    pub fn refcount(&self, digest: Digest) -> Result<u64> {
        let _lock = self.lock_shared()?;
        let refcounts = self.load_or_rebuild_refcounts_unlocked()?;
        Ok(refcounts.get(&digest).copied().unwrap_or(0))
    }

    /// Return a snapshot of all non-zero blob refcounts.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::Serialization`] on failure.
    pub fn refcounts(&self) -> Result<BTreeMap<Digest, u64>> {
        let _lock = self.lock_shared()?;
        self.load_or_rebuild_refcounts_unlocked()
    }

    fn lock_shared(&self) -> Result<ImageStoreLockGuard> {
        let file = self.open_lock_file()?;
        file.lock_shared()
            .map_err(|e| CasError::io("acquire shared image CAS lock", e))?;
        Ok(ImageStoreLockGuard { _file: file })
    }

    fn lock_exclusive(&self) -> Result<ImageStoreLockGuard> {
        let file = self.open_lock_file()?;
        file.lock()
            .map_err(|e| CasError::io("acquire exclusive image CAS lock", e))?;
        Ok(ImageStoreLockGuard { _file: file })
    }

    fn open_lock_file(&self) -> Result<File> {
        let lock_path = self.root.join(".image-cas.lock");
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| {
                CasError::io(
                    format!("open image CAS lockfile {}", lock_path.display()),
                    e,
                )
            })
    }

    fn manifest_path(&self, name: &str) -> PathBuf {
        self.root.join("manifests").join(format!("{name}.json"))
    }

    fn refcounts_path(&self) -> PathBuf {
        self.root.join("refcounts.json")
    }

    fn blob_path(&self, digest: Digest) -> PathBuf {
        let (prefix, rest) = digest.shard_parts();
        self.root.join("blobs").join(prefix).join(rest)
    }

    fn put_blob_unlocked(&self, data: &[u8]) -> Result<Digest> {
        let digest = Digest::from_bytes(data);
        let dest = self.blob_path(digest);
        let expected_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CasError::UnsafePath(format!(
                        "refusing symlink at blob path {}",
                        dest.display()
                    )));
                }
                if meta.is_file() && meta.len() == expected_len {
                    return Ok(digest);
                }
                if !meta.is_file() {
                    return Err(CasError::UnsafePath(format!(
                        "blob path is not a regular file: {}",
                        dest.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(CasError::io(format!("stat blob {}", dest.display()), e));
            }
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CasError::io(format!("create blob shard dir {}", parent.display()), e)
            })?;
        }
        self.write_atomic_file_unlocked(&dest, data)?;
        Ok(digest)
    }

    fn write_atomic_file_unlocked(&self, dest: &Path, bytes: &[u8]) -> Result<()> {
        let seq = IMG_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .root
            .join("tmp")
            .join(format!("imgcas-{}-{seq}", std::process::id()));

        let res = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|e| CasError::io(format!("create temp file {}", tmp_path.display()), e))?;
            file.write_all(bytes)
                .map_err(|e| CasError::io(format!("write temp file {}", tmp_path.display()), e))?;
            drop(file);

            fs::rename(&tmp_path, dest).map_err(|e| {
                CasError::io(
                    format!("rename {} -> {}", tmp_path.display(), dest.display()),
                    e,
                )
            })?;
            Ok(())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    fn read_manifest_unlocked(&self, name: &str) -> Result<ImageManifest> {
        let path = self.manifest_path(name);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CasError::ImageNotFound(name.to_owned()));
            }
            Err(e) => {
                return Err(CasError::io(
                    format!("open image manifest {}", path.display()),
                    e,
                ));
            }
        };
        let meta = file
            .metadata()
            .map_err(|e| CasError::io(format!("stat image manifest {}", path.display()), e))?;
        reject_special_file_type(&path, meta.file_type())?;
        if !meta.is_file() {
            return Err(CasError::UnsafePath(format!(
                "image manifest path is not a regular file: {}",
                path.display()
            )));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| CasError::io(format!("read image manifest {}", path.display()), e))?;
        let manifest: ImageManifest = serde_json::from_slice(&bytes)?;
        validate_image_name(&manifest.name)?;
        if manifest.name != name {
            return Err(CasError::InvalidImageName(format!(
                "manifest name {:?} does not match file name {:?}",
                manifest.name, name
            )));
        }
        Ok(manifest)
    }

    fn load_all_manifests_unlocked(&self) -> Result<Vec<ImageManifest>> {
        let dir = self.root.join("manifests");
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&dir)
            .map_err(|e| CasError::io(format!("read_dir {}", dir.display()), e))?;
        let mut manifests = Vec::new();
        for entry_res in entries {
            let entry = entry_res
                .map_err(|e| CasError::io(format!("read manifest entry {}", dir.display()), e))?;
            let Some(file_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(name) = file_name.strip_suffix(".json") else {
                continue;
            };
            if validate_image_name(name).is_err() {
                continue;
            }
            manifests.push(self.read_manifest_unlocked(name)?);
        }
        manifests.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(manifests)
    }

    fn load_or_rebuild_refcounts_unlocked(&self) -> Result<BTreeMap<Digest, u64>> {
        let path = self.refcounts_path();
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(mut file) => {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|e| CasError::io(format!("read {}", path.display()), e))?;
                let map: BTreeMap<Digest, u64> = serde_json::from_slice(&bytes)?;
                Ok(map)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let manifests = self.load_all_manifests_unlocked()?;
                Ok(build_refcounts_from_manifests(&manifests))
            }
            Err(e) => Err(CasError::io(format!("open {}", path.display()), e)),
        }
    }

    fn load_other_refcounts_unlocked(&self, name: &str) -> Result<BTreeMap<Digest, u64>> {
        let mut refcounts = self.load_or_rebuild_refcounts_unlocked()?;
        match self.read_manifest_unlocked(name) {
            Ok(existing) => {
                decrement_refcounts(&mut refcounts, existing.chunks.keys().copied());
            }
            Err(CasError::ImageNotFound(_)) => {}
            Err(e) => return Err(e),
        }
        Ok(refcounts)
    }

    fn write_refcounts_unlocked(&self, refcounts: &BTreeMap<Digest, u64>) -> Result<()> {
        let path = self.refcounts_path();
        let encoded = serde_json::to_vec_pretty(refcounts)?;
        self.write_atomic_file_unlocked(&path, &encoded)
    }

    fn finalize_registration_unlocked(
        &self,
        pending: PendingManifest<'_>,
        other_refcounts: &mut BTreeMap<Digest, u64>,
    ) -> Result<ImageManifest> {
        let mut shared_blob_count: u64 = 0;
        let mut unique_blob_count: u64 = 0;
        let mut unique_stored_bytes: u64 = 0;

        for (digest, &size) in &pending.chunks_map {
            if other_refcounts.get(digest).copied().unwrap_or(0) > 0 {
                shared_blob_count = shared_blob_count.saturating_add(1);
            } else {
                unique_blob_count = unique_blob_count.saturating_add(1);
                unique_stored_bytes = unique_stored_bytes.saturating_add(size);
            }
        }
        let dedup_bytes_saved = pending.logical_bytes.saturating_sub(unique_stored_bytes);

        let manifest = ImageManifest {
            name: pending.name.to_owned(),
            fs_type: pending.fs_type.to_owned(),
            asset_dir: pending
                .asset_dir
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            logical_bytes: pending.logical_bytes,
            unique_stored_bytes,
            shared_blob_count,
            unique_blob_count,
            dedup_bytes_saved,
            chunks: pending.chunks_map,
            entries: pending.entries,
            created_at_unix_ms: now_unix_millis(),
        };

        let encoded = serde_json::to_vec_pretty(&manifest)?;
        let manifest_path = self.manifest_path(pending.name);
        self.write_atomic_file_unlocked(&manifest_path, &encoded)?;

        for digest in manifest.chunks.keys() {
            let count = other_refcounts.entry(*digest).or_insert(0);
            *count = count.saturating_add(1);
        }
        self.write_refcounts_unlocked(other_refcounts)?;

        Ok(manifest)
    }

    fn walk_rootfs_rec(
        &self,
        canonical_root: &Path,
        rel_dir: Option<&RelPath>,
        limits: &CasLimits,
        counters: &mut WalkCounters,
        entries: &mut Vec<ImageManifestEntry>,
        chunks_map: &mut BTreeMap<Digest, u64>,
    ) -> Result<()> {
        let cur_dir = match rel_dir {
            Some(rel) => canonical_root.join(rel.to_path_buf()),
            None => canonical_root.to_path_buf(),
        };

        let mut dir_entries: Vec<fs::DirEntry> = fs::read_dir(&cur_dir)
            .map_err(|e| CasError::io(format!("read_dir {}", cur_dir.display()), e))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| CasError::io(format!("read_dir entry {}", cur_dir.display()), e))?;
        dir_entries.sort_by_key(fs::DirEntry::file_name);

        for entry in dir_entries {
            let os_name = entry.file_name();
            let Some(seg) = os_name.to_str() else {
                return Err(CasError::InvalidPath(format!(
                    "non-UTF-8 filename in {}",
                    cur_dir.display()
                )));
            };

            let child_rel = match rel_dir {
                Some(parent) => parent.join_segment(seg)?,
                None => RelPath::parse(seg)?,
            };
            if child_rel.depth() > limits.max_path_depth {
                return Err(CasError::LimitExceeded(format!(
                    "path depth {} exceeds max_path_depth ({}): {child_rel}",
                    child_rel.depth(),
                    limits.max_path_depth
                )));
            }

            counters.seen_entries = counters.seen_entries.saturating_add(1);
            if counters.seen_entries > u64::from(limits.max_files) {
                return Err(CasError::LimitExceeded(format!(
                    "rootfs walk exceeded max_files ({})",
                    limits.max_files
                )));
            }

            let child_path = cur_dir.join(seg);
            let meta = fs::symlink_metadata(&child_path)
                .map_err(|e| CasError::io(format!("lstat {}", child_path.display()), e))?;
            let ft = meta.file_type();
            reject_special_file_type(&child_path, ft)?;

            if ft.is_symlink() {
                let raw_target = fs::read_link(&child_path)
                    .map_err(|e| CasError::io(format!("read_link {}", child_path.display()), e))?;
                let target = raw_target
                    .to_str()
                    .ok_or_else(|| {
                        CasError::UnsafePath(format!("non-UTF-8 symlink target at {child_rel}"))
                    })?
                    .to_owned();
                validate_symlink_target(&child_rel, &target)?;
                entries.push(ImageManifestEntry {
                    path: child_rel,
                    kind: ImageEntryKind::Symlink { target },
                });
            } else if ft.is_dir() {
                let mode = EntryMode::from_raw(meta.permissions().mode());
                entries.push(ImageManifestEntry {
                    path: child_rel.clone(),
                    kind: ImageEntryKind::Dir { mode },
                });
                self.walk_rootfs_rec(
                    canonical_root,
                    Some(&child_rel),
                    limits,
                    counters,
                    entries,
                    chunks_map,
                )?;
            } else if ft.is_file() {
                let mut file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&child_path)
                    .map_err(|e| {
                        CasError::io(
                            format!("open file with O_NOFOLLOW {}", child_path.display()),
                            e,
                        )
                    })?;
                let fmeta = file
                    .metadata()
                    .map_err(|e| CasError::io(format!("fstat {}", child_path.display()), e))?;
                reject_special_file_type(&child_path, fmeta.file_type())?;
                if !fmeta.is_file() {
                    return Err(CasError::UnsafePath(format!(
                        "expected regular file at {}",
                        child_path.display()
                    )));
                }

                let mut file_size: u64 = 0;
                let mut file_chunks = Vec::new();
                let mut buf = [0u8; IMAGE_CHUNK_SIZE];
                loop {
                    let n = read_chunk_or_eof(&mut file, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    let chunk_u64 = u64::try_from(n).unwrap_or(u64::MAX);
                    file_size = file_size.saturating_add(chunk_u64);
                    if file_size > limits.max_file_bytes {
                        return Err(CasError::LimitExceeded(format!(
                            "file {child_rel} exceeds max_file_bytes ({})",
                            limits.max_file_bytes
                        )));
                    }
                    counters.total_bytes = counters.total_bytes.saturating_add(chunk_u64);
                    if counters.total_bytes > limits.max_bytes {
                        return Err(CasError::LimitExceeded(format!(
                            "rootfs walk exceeds max_bytes ({})",
                            limits.max_bytes
                        )));
                    }

                    let chunk_u32 = u32::try_from(n).unwrap_or(u32::MAX);
                    let digest = self.put_blob_unlocked(&buf[..n])?;
                    chunks_map
                        .entry(digest)
                        .or_insert_with(|| u64::from(chunk_u32));
                    file_chunks.push(ImageChunkRef {
                        digest,
                        size: chunk_u32,
                    });
                }

                let mode = EntryMode::from_raw(fmeta.permissions().mode());
                entries.push(ImageManifestEntry {
                    path: child_rel,
                    kind: ImageEntryKind::File {
                        size: file_size,
                        mode,
                        chunks: file_chunks,
                    },
                });
            }
        }
        Ok(())
    }

    fn scan_disk_blobs_unlocked(
        &self,
        live_refcounts: &BTreeMap<Digest, u64>,
    ) -> Result<(u64, u64, u64)> {
        let mut count: u64 = 0;
        let mut bytes: u64 = 0;
        let mut unreferenced: u64 = 0;
        let blobs_root = self.root.join("blobs");
        if !blobs_root.is_dir() {
            return Ok((0, 0, 0));
        }
        let shards = fs::read_dir(&blobs_root)
            .map_err(|e| CasError::io(format!("read_dir {}", blobs_root.display()), e))?;
        for shard_res in shards {
            let shard = shard_res.map_err(|e| {
                CasError::io(format!("read shard entry {}", blobs_root.display()), e)
            })?;
            let shard_path = shard.path();
            if !shard_path.is_dir() {
                continue;
            }
            let Some(prefix) = shard.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if prefix.len() != 2 {
                continue;
            }
            let items = fs::read_dir(&shard_path)
                .map_err(|e| CasError::io(format!("read_dir {}", shard_path.display()), e))?;
            for item_res in items {
                let item = item_res.map_err(|e| {
                    CasError::io(format!("read blob entry {}", shard_path.display()), e)
                })?;
                let Some(rest) = item.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Ok(digest) = Digest::from_hex(&format!("{prefix}{rest}")) else {
                    continue;
                };
                if let Ok(meta) = fs::symlink_metadata(item.path())
                    && meta.is_file()
                {
                    count = count.saturating_add(1);
                    bytes = bytes.saturating_add(meta.len());
                    if !live_refcounts.contains_key(&digest) {
                        unreferenced = unreferenced.saturating_add(1);
                    }
                }
            }
        }
        Ok((count, bytes, unreferenced))
    }
}

struct PendingManifest<'a> {
    name: &'a str,
    fs_type: &'a str,
    asset_dir: Option<&'a Path>,
    logical_bytes: u64,
    chunks_map: BTreeMap<Digest, u64>,
    entries: Vec<ImageManifestEntry>,
}

#[derive(Debug, Default)]
struct WalkCounters {
    seen_entries: u64,
    total_bytes: u64,
}

fn default_image_limits() -> CasLimits {
    CasLimits {
        max_bytes: DEFAULT_IMAGE_MAX_BYTES,
        max_file_bytes: DEFAULT_IMAGE_MAX_FILE_BYTES,
        max_files: DEFAULT_IMAGE_MAX_FILES,
        max_path_depth: DEFAULT_IMAGE_MAX_PATH_DEPTH,
        ..CasLimits::default()
    }
}

fn validate_fs_type(fs_type: &str) -> Result<()> {
    if fs_type.is_empty() || fs_type.contains('\0') {
        return Err(CasError::InvalidPath(format!(
            "invalid rootfs fs_type: {fs_type:?}"
        )));
    }
    Ok(())
}

fn validate_symlink_target(path: &RelPath, target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        return Err(CasError::UnsafePath(format!(
            "invalid symlink target at {path}: {target:?}"
        )));
    }
    Ok(())
}

fn input_entry_path(entry: &ImageInputEntry) -> &RelPath {
    match entry {
        ImageInputEntry::File { path, .. }
        | ImageInputEntry::ChunkedFile { path, .. }
        | ImageInputEntry::Dir { path, .. }
        | ImageInputEntry::Symlink { path, .. } => path,
    }
}

fn check_ancestors_not_non_dir(path: &RelPath, non_dirs: &BTreeSet<RelPath>) -> Result<()> {
    let mut cur = path.parent();
    while let Some(anc) = cur {
        if non_dirs.contains(&anc) {
            return Err(CasError::UnsafePath(format!(
                "ancestor {anc} of {path} is not a directory"
            )));
        }
        cur = anc.parent();
    }
    Ok(())
}

fn build_refcounts_from_manifests(manifests: &[ImageManifest]) -> BTreeMap<Digest, u64> {
    let mut refcounts: BTreeMap<Digest, u64> = BTreeMap::new();
    for manifest in manifests {
        for digest in manifest.chunks.keys() {
            let count = refcounts.entry(*digest).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    refcounts
}

fn decrement_refcounts(
    refcounts: &mut BTreeMap<Digest, u64>,
    digests: impl IntoIterator<Item = Digest>,
) {
    for digest in digests {
        if let Some(count) = refcounts.get_mut(&digest) {
            if *count <= 1 {
                refcounts.remove(&digest);
            } else {
                *count -= 1;
            }
        }
    }
}

fn read_chunk_or_eof(file: &mut File, buf: &mut [u8; IMAGE_CHUNK_SIZE]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CasError::io("read rootfs file chunk", e)),
        }
    }
    Ok(filled)
}

fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Compute lowercase hexadecimal SHA-256 digest of a file.
pub fn compute_sha256_hex(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let out: [u8; 32] = hasher.finalize().into();
    Ok(Digest::from_raw(out).to_hex())
}

/// Validate 2 MiB alignment, EROFS superblock magic, 4 KiB DAX block size (`blkszbits == 12`),
/// `EROFS_FEATURE_INCOMPAT_CHUNKED_FILE`, and absence of compression incompat flags.
pub fn validate_erofs_dax_superblock(path: &Path) -> io::Result<u64> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "EROFS rootfs path is not a regular file: {}",
                path.display()
            ),
        ));
    }
    let size_bytes = meta.len();
    if size_bytes == 0 || !size_bytes.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "EROFS rootfs {} size ({size_bytes} bytes) is not a positive multiple of 2 MiB",
                path.display()
            ),
        ));
    }

    let mut header = [0u8; 2048];
    let mut file = File::open(path)?;
    file.read_exact(&mut header)?;

    if header[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4] != EROFS_SUPER_MAGIC_LE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid EROFS superblock magic in {} (expected 0xE0F5E1E2 at offset {EROFS_SUPER_OFFSET})",
                path.display()
            ),
        ));
    }

    let blkszbits = header[EROFS_BLKSZBITS_OFFSET];
    if blkszbits >= 31 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid EROFS blkszbits={blkszbits} in {}", path.display()),
        ));
    }
    let block_size = 1u32 << u32::from(blkszbits);
    if block_size != DAX_BLOCK_SIZE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "EROFS rootfs {} block size is {block_size}B, expected {DAX_BLOCK_SIZE_BYTES}B for FS_DAX",
                path.display()
            ),
        ));
    }

    let feature_incompat = u32::from_le_bytes([
        header[EROFS_FEATURE_INCOMPAT_OFFSET],
        header[EROFS_FEATURE_INCOMPAT_OFFSET + 1],
        header[EROFS_FEATURE_INCOMPAT_OFFSET + 2],
        header[EROFS_FEATURE_INCOMPAT_OFFSET + 3],
    ]);
    if (feature_incompat & EROFS_FEATURE_INCOMPAT_CHUNKED_FILE) == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "EROFS rootfs {} lacks EROFS_FEATURE_INCOMPAT_CHUNKED_FILE (feature_incompat=0x{feature_incompat:x})",
                path.display()
            ),
        ));
    }
    if (feature_incompat & EROFS_FEATURE_INCOMPAT_COMPRESSED_MASK) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "EROFS rootfs {} uses compression incompat flags (0x{feature_incompat:x}), incompatible with FS_DAX",
                path.display()
            ),
        ));
    }

    Ok(size_bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn validates_image_names_against_traversal() {
        validate_image_name("alpine-3.21").unwrap();
        validate_image_name("python_3.12-slim").unwrap();

        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            ".hidden",
            "-leading-dash",
            "bad\0name",
            "space name",
        ] {
            let err = validate_image_name(bad).unwrap_err();
            assert!(
                matches!(err, CasError::InvalidImageName(_)),
                "input={bad:?}"
            );
        }
    }

    #[test]
    fn chunks_at_4kib_and_deduplicates_across_images() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ImageCasStore::open(tmp.path().join("image-cas")).unwrap();

        let shared_chunk = vec![0xABu8; IMAGE_CHUNK_SIZE];
        let unique_a = vec![0x11u8; 512];
        let unique_b = vec![0x22u8; 1024];

        let mut base_file = shared_chunk.clone();
        base_file.extend_from_slice(&unique_a);

        let mut app_file = shared_chunk.clone();
        app_file.extend_from_slice(&unique_b);

        let root_a = tmp.path().join("rootfs-a");
        fs::create_dir_all(root_a.join("usr/lib")).unwrap();
        fs::write(root_a.join("usr/lib/base.bin"), &base_file).unwrap();
        fs::write(root_a.join("usr/lib/base-copy.bin"), &shared_chunk).unwrap();
        symlink("/usr/lib/base.bin", root_a.join("usr/lib/link")).unwrap();

        let man_a = store
            .import_rootfs_dir("alpine-base", "erofs", Some(&tmp.path().join("a")), &root_a)
            .unwrap();
        assert_eq!(
            man_a.logical_bytes,
            u64::try_from(base_file.len() + shared_chunk.len()).unwrap()
        );
        assert_eq!(man_a.unique_blob_count, 2);
        assert_eq!(man_a.shared_blob_count, 0);
        assert_eq!(
            man_a.unique_stored_bytes,
            u64::try_from(shared_chunk.len() + unique_a.len()).unwrap()
        );
        assert_eq!(
            man_a.dedup_bytes_saved,
            u64::try_from(shared_chunk.len()).unwrap()
        );

        let root_b = tmp.path().join("rootfs-b");
        fs::create_dir_all(root_b.join("usr/lib")).unwrap();
        fs::write(root_b.join("usr/lib/base.bin"), &app_file).unwrap();

        let man_b = store
            .import_rootfs_dir("python-app", "erofs", Some(&tmp.path().join("b")), &root_b)
            .unwrap();
        assert_eq!(man_b.logical_bytes, u64::try_from(app_file.len()).unwrap());
        assert_eq!(man_b.shared_blob_count, 1);
        assert_eq!(man_b.unique_blob_count, 1);
        assert_eq!(
            man_b.unique_stored_bytes,
            u64::try_from(unique_b.len()).unwrap()
        );
        assert_eq!(
            man_b.dedup_bytes_saved,
            u64::try_from(shared_chunk.len()).unwrap()
        );

        let shared_digest = Digest::from_bytes(&shared_chunk);
        let unique_a_digest = Digest::from_bytes(&unique_a);
        let unique_b_digest = Digest::from_bytes(&unique_b);

        assert_eq!(store.refcount(shared_digest).unwrap(), 2);
        assert_eq!(store.refcount(unique_a_digest).unwrap(), 1);
        assert_eq!(store.refcount(unique_b_digest).unwrap(), 1);

        let man_b2 = store
            .import_rootfs_dir("python-app", "erofs", Some(&tmp.path().join("b")), &root_b)
            .unwrap();
        assert_eq!(man_b2.shared_blob_count, 1);
        assert_eq!(man_b2.unique_blob_count, 1);
        assert_eq!(store.refcount(shared_digest).unwrap(), 2);
        assert_eq!(store.refcount(unique_b_digest).unwrap(), 1);

        store.remove_image("alpine-base").unwrap();
        assert_eq!(store.refcount(shared_digest).unwrap(), 1);
        assert_eq!(store.refcount(unique_a_digest).unwrap(), 0);
        assert!(store.has_blob(shared_digest));

        let gc1 = store.gc().unwrap();
        assert_eq!(gc1.removed_blobs, 1);
        assert_eq!(gc1.reclaimed_bytes, u64::try_from(unique_a.len()).unwrap());
        assert_eq!(gc1.remaining_images, 1);
        assert_eq!(gc1.remaining_blobs, 2);
        assert!(store.has_blob(shared_digest));
        assert!(store.has_blob(unique_b_digest));
        assert!(!store.has_blob(unique_a_digest));

        store.remove_image("python-app").unwrap();
        let gc2 = store.gc().unwrap();
        assert_eq!(gc2.removed_blobs, 2);
        assert_eq!(
            gc2.reclaimed_bytes,
            u64::try_from(shared_chunk.len() + unique_b.len()).unwrap()
        );
        assert_eq!(gc2.remaining_images, 0);
        assert_eq!(gc2.remaining_blobs, 0);
    }
}

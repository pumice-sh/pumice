//! Offline OCI image builder: converts flattened OCI layers into a 2 MiB-aligned read-only DAX
//! `ext4` or `erofs` image with static `pumice-agent`, baked `ENV`/`PATH`/`WORKDIR`, and
//! `manifest.json`.

mod fs_build;
mod import;
mod runtime;
mod store;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

pub use self::fs_build::validate_erofs_dax_superblock;
pub use self::import::import_oci_image;
pub use self::runtime::resolve_agent_bin;
pub use self::store::{
    derive_image_name, gc_images, inspect_image, list_images, remove_image, resolve_image_cas_dir,
    resolve_image_to_assets_dir, resolve_images_dir, validate_image_name,
};
use crate::oci::FlattenStats;

/// Mandatory 2 MiB alignment for `virtio-pmem` RO DAX rootfs images.
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;
/// Mandatory 4 KiB ext4 block size for x86_64 `FS_DAX`.
pub const EXT4_BLOCK_SIZE: u32 = 4096;
/// Mandatory 4 KiB EROFS block size for x86_64 `FS_DAX`.
pub const EROFS_BLOCK_SIZE: u32 = 4096;
/// 4 KiB chunk size for EROFS `CHUNKED_FILE` DAX layout and block deduplication.
pub const EROFS_CHUNK_SIZE: u32 = 4096;
/// Minimum rootfs image size (64 MiB) for ext4.
pub const MIN_ROOTFS_BYTES: u64 = 64 * 1024 * 1024;
/// Default kernel command line for RO DAX `pmem0` boot into static `pumice-agent`.
pub const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 \
                                          ro rootflags=dax init=/sbin/pumice-agent quiet \
                                          cryptomgr.notests=1";
pub(super) const DEFAULT_EROFS_DOCKER_IMAGE: &str = "alpine:3.24";

/// Rootfs filesystem format supported by `pumice image import`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum ImageRootfsFs {
    #[default]
    Ext4,
    Erofs,
}

impl ImageRootfsFs {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }

    #[must_use]
    pub const fn rootfs_filename(self) -> &'static str {
        match self {
            Self::Ext4 => "rootfs.ext4",
            Self::Erofs => "rootfs.erofs",
        }
    }
}

impl fmt::Display for ImageRootfsFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Options for offline OCI image import.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub source: String,
    pub name: String,
    pub images_dir: PathBuf,
    pub default_assets_dir: PathBuf,
    pub agent_bin: Option<PathBuf>,
    pub kernel_path: Option<PathBuf>,
    pub size_mib: Option<u64>,
    pub fs: ImageRootfsFs,
    pub force: bool,
}

/// Persisted `image_config` block inside `manifest.json` (read by `pumiced` and `pumice image`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageConfigManifest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub source_ref: Option<String>,
    #[serde(default)]
    pub oci_digest: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
}

/// Content-addressed deduplication summary for an imported image.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageCasSummary {
    pub store_dir: String,
    pub logical_bytes: u64,
    pub unique_stored_bytes: u64,
    pub shared_blob_count: u64,
    pub unique_blob_count: u64,
    pub dedup_bytes_saved: u64,
    pub chunk_count: usize,
    pub entry_count: usize,
}

/// Summary returned by `pumice image gc`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageGcReport {
    pub cas_dir: String,
    pub removed_blobs: u64,
    pub reclaimed_bytes: u64,
    pub remaining_images: u64,
    pub remaining_blobs: u64,
}

/// Summary returned after importing an OCI image.
#[derive(Debug, Clone, Serialize)]
pub struct ImportedImageSummary {
    pub name: String,
    pub image_dir: String,
    pub asset_version: String,
    pub source_ref: String,
    pub oci_digest: String,
    pub rootfs_fs: ImageRootfsFs,
    pub rootfs_size_bytes: u64,
    pub rootfs_sha256: String,
    pub kernel_sha256: String,
    pub working_dir: Option<String>,
    pub env_count: usize,
    pub layers: FlattenStats,
    pub cas: ImageCasSummary,
    pub warm_checkpoint_id: Option<String>,
}

/// Summary row for `pumice image ls`.
#[derive(Debug, Clone, Serialize)]
pub struct ImageListEntry {
    pub name: String,
    pub asset_version: String,
    pub source_ref: Option<String>,
    pub oci_digest: Option<String>,
    pub rootfs_fs: ImageRootfsFs,
    pub rootfs_size_bytes: u64,
    pub working_dir: Option<String>,
    pub image_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cas: Option<ImageCasSummary>,
}

/// Full inspection payload for `pumice image inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct ImageInspectView {
    pub name: String,
    pub image_dir: String,
    pub asset_version: String,
    pub kernel_cmdline: String,
    pub rootfs_fs: ImageRootfsFs,
    pub rootfs_size_bytes: u64,
    pub rootfs_sha256: String,
    pub kernel_sha256: String,
    pub image_config: ImageConfigManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cas: Option<ImageCasSummary>,
}

#[derive(Debug, Deserialize)]
pub(super) struct StoredManifest {
    #[serde(default)]
    pub(super) asset_version: Option<String>,
    #[serde(default)]
    pub(super) kernel_cmdline: Option<String>,
    #[serde(default)]
    pub(super) image_config: Option<ImageConfigManifest>,
    #[serde(default)]
    pub(super) assets: Option<StoredManifestAssets>,
    #[serde(default)]
    pub(super) sha256: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct StoredManifestAssets {
    #[serde(default)]
    pub(super) vmlinux: Option<StoredManifestFile>,
    #[serde(default)]
    pub(super) rootfs: Option<StoredManifestFile>,
}

#[derive(Debug, Deserialize)]
pub(super) struct StoredManifestFile {
    #[serde(default)]
    pub(super) filename: Option<String>,
    #[serde(default)]
    pub(super) fs_type: Option<String>,
    #[serde(default)]
    pub(super) size_bytes: Option<u64>,
    #[serde(default)]
    pub(super) sha256: Option<String>,
}

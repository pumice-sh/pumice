//! Pure-Rust offline OCI / Docker image parser and layer flattener (ADR-0002).
//!
//! Supports:
//! - OCI Image Layout directories (`oci-layout` + `index.json` + `blobs/sha256/...`)
//! - OCI archive tarballs (`.tar` / `.tar.gz` containing `oci-layout` + `index.json` + `blobs/`)
//! - Docker `docker save` tarballs (`.tar` / `.tar.gz` containing `manifest.json` + config +
//!   layers)
//! - Local container engine image references (`docker:<ref>`, `podman:<ref>`, or bare `<ref>`)
//!   exported via `docker save` / `podman save` into the same flattener pipeline.

mod archive;
mod layer;
mod layout;
mod rootfs;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use self::archive::{export_with_available_engine, export_with_engine, flatten_archive_tar};
pub use self::layer::remove_path_if_exists;
use self::layout::flatten_oci_layout_dir;
pub use self::layout::host_oci_arch;
pub use self::rootfs::{apply_deferred_dir_modes, make_tree_owner_writable, resolve_in_rootfs};

/// Normalized OCI image metadata extracted from the image config JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciImageConfig {
    pub source_ref: String,
    pub oci_digest: String,
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
}

/// Statistics captured while flattening OCI layers into a rootfs directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlattenStats {
    pub layer_count: usize,
    pub files_extracted: u64,
    pub whiteouts_applied: u64,
    pub skipped_device_nodes: u64,
}

/// Result of flattening an OCI/Docker image into a staging rootfs directory.
#[derive(Debug, Clone)]
pub struct FlattenOutcome {
    pub config: OciImageConfig,
    pub stats: FlattenStats,
    /// Deferred directory permissions (`rootfs`-relative paths) to restore before `mke2fs`.
    pub dir_modes: BTreeMap<PathBuf, u32>,
}

/// Flatten an OCI layout directory, OCI/Docker archive tarball, or container engine image
/// reference into `dest_rootfs`.
pub fn flatten_oci_source(
    source: &str,
    dest_rootfs: &Path,
    work_dir: &Path,
) -> Result<FlattenOutcome> {
    fs::create_dir_all(dest_rootfs)
        .with_context(|| format!("failed to create staging rootfs {}", dest_rootfs.display()))?;
    fs::create_dir_all(work_dir)
        .with_context(|| format!("failed to create staging work dir {}", work_dir.display()))?;

    if let Some(reference) = source.strip_prefix("docker:") {
        let tar_path = export_with_engine("docker", reference, work_dir)?;
        return flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir);
    }
    if let Some(reference) = source.strip_prefix("podman:") {
        let tar_path = export_with_engine("podman", reference, work_dir)?;
        return flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir);
    }

    let candidate = Path::new(source);
    if candidate.is_dir() {
        return flatten_oci_layout_dir(candidate, source, dest_rootfs);
    }
    if candidate.is_file() {
        return flatten_archive_tar(candidate, source, dest_rootfs, work_dir);
    }

    let tar_path = export_with_available_engine(source, work_dir)?;
    flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir)
}

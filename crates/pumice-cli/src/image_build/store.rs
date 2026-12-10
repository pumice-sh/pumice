//! Local image store path resolution, image naming, listing, inspection, removal, and CAS GC.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{env, fs};

use anyhow::{Context, Result, bail};
use pumice_cas::{CasError, ImageCasStore, ImageGcStats, ImageManifest};

use super::{
    DEFAULT_KERNEL_CMDLINE, ImageCasSummary, ImageGcReport, ImageInspectView, ImageListEntry,
    ImageRootfsFs, StoredManifest, StoredManifestFile,
};
use crate::client::resolve_assets_dir;
use crate::oci::make_tree_owner_writable;

/// Resolve the local imported images directory:
/// explicit -> `$PUMICE_IMAGES_DIR` -> `$XDG_DATA_HOME/pumice/images`
/// -> `$HOME/.local/share/pumice/images`.
#[must_use]
pub fn resolve_images_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    if let Ok(from_env) = env::var("PUMICE_IMAGES_DIR")
        && !from_env.is_empty()
    {
        return PathBuf::from(from_env);
    }
    if let Ok(xdg_data) = env::var("XDG_DATA_HOME")
        && !xdg_data.is_empty()
    {
        return PathBuf::from(xdg_data).join("pumice").join("images");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("pumice")
            .join("images");
    }
    PathBuf::from(".local/share/pumice/images")
}

/// Resolve the host multi-image CAS store directory beside `images_dir` (`<parent>/image-cas`).
#[must_use]
pub fn resolve_image_cas_dir(images_dir: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(images_dir) {
        return match canon.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("image-cas"),
            _ => canon.join(".image-cas"),
        };
    }
    match images_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("image-cas"),
        Some(_) => PathBuf::from("image-cas"),
        None => images_dir.join(".image-cas"),
    }
}

pub(super) fn cas_summary_from_manifest(
    store_dir: &Path,
    manifest: &ImageManifest,
) -> ImageCasSummary {
    ImageCasSummary {
        store_dir: store_dir.display().to_string(),
        logical_bytes: manifest.logical_bytes,
        unique_stored_bytes: manifest.unique_stored_bytes,
        shared_blob_count: manifest.shared_blob_count,
        unique_blob_count: manifest.unique_blob_count,
        dedup_bytes_saved: manifest.dedup_bytes_saved,
        chunk_count: manifest.chunks.len(),
        entry_count: manifest.entries.len(),
    }
}

/// Validate a local imported image name (safe single path component).
pub fn validate_image_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        bail!("image name must be 1..=128 characters, got '{name}'");
    }
    if name == "." || name == ".." || name == "default" {
        bail!("image name '{name}' is reserved");
    }
    if name.starts_with('.') || name.starts_with('-') {
        bail!("image name '{name}' must not start with '.' or '-'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("image name '{name}' may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

/// Derive a safe image name from an OCI reference or archive path.
#[must_use]
pub fn derive_image_name(source: &str) -> String {
    let trimmed = source
        .strip_prefix("docker:")
        .or_else(|| source.strip_prefix("podman:"))
        .unwrap_or(source)
        .trim_end_matches('/');

    let base = if Path::new(trimmed).exists() {
        Path::new(trimmed)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("image")
            .trim_end_matches(".tar.gz")
            .trim_end_matches(".tgz")
            .trim_end_matches(".tar")
    } else {
        trimmed.rsplit('/').next().unwrap_or(trimmed)
    };

    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let cleaned = out.trim_matches(['.', '-']).to_string();
    if cleaned.is_empty() || cleaned == "default" {
        "imported-image".to_string()
    } else {
        cleaned.chars().take(128).collect()
    }
}

/// Resolve an image identifier (`"default"`, local image name, or path) to an assets directory.
pub fn resolve_image_to_assets_dir(
    image: &str,
    images_dir: Option<&Path>,
    default_assets_dir: Option<&Path>,
) -> Result<PathBuf> {
    if image == "default" {
        return Ok(resolve_assets_dir(default_assets_dir));
    }
    validate_image_name(image)?;
    let dir = resolve_images_dir(images_dir).join(image);
    if !dir.join("manifest.json").is_file() {
        bail!(
            "imported image '{image}' not found in {} (run `pumice image ls`)",
            resolve_images_dir(images_dir).display()
        );
    }
    Ok(dir)
}

/// List all imported images under `images_dir`.
pub fn list_images(images_dir: &Path) -> Result<Vec<ImageListEntry>> {
    if !images_dir.exists() {
        return Ok(Vec::new());
    }
    let cas_dir = resolve_image_cas_dir(images_dir);
    let cas_manifests: BTreeMap<String, (PathBuf, ImageManifest)> =
        if cas_dir.join("manifests").is_dir() {
            let store = ImageCasStore::open(&cas_dir).with_context(|| {
                format!("failed to open image CAS store at {}", cas_dir.display())
            })?;
            let root = store.root().to_path_buf();
            store
                .list_images()
                .context("failed to list image CAS manifests")?
                .into_iter()
                .map(|m| (m.name.clone(), (root.clone(), m)))
                .collect()
        } else {
            BTreeMap::new()
        };

    let mut entries = Vec::new();
    for item in fs::read_dir(images_dir)? {
        let item = item?;
        let path = item.path();
        let Some(name) = item.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with('.') || !path.is_dir() {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        let Ok(raw) = fs::read(&manifest_path) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<StoredManifest>(&raw) else {
            continue;
        };
        let cfg = manifest.image_config.unwrap_or_default();
        let rootfs_meta = manifest.assets.as_ref().and_then(|a| a.rootfs.as_ref());
        let rootfs_fs = infer_stored_rootfs_fs(&path, rootfs_meta);
        let rootfs_filename = rootfs_meta
            .and_then(|r| r.filename.as_deref())
            .unwrap_or_else(|| rootfs_fs.rootfs_filename());
        let rootfs_size_bytes = rootfs_meta
            .and_then(|r| r.size_bytes)
            .or_else(|| {
                fs::metadata(path.join(rootfs_filename))
                    .ok()
                    .map(|m| m.len())
            })
            .unwrap_or(0);
        let cas = cas_manifests
            .get(&name)
            .map(|(root, m)| cas_summary_from_manifest(root, m));
        entries.push(ImageListEntry {
            name,
            asset_version: manifest.asset_version.unwrap_or_else(|| "unknown".into()),
            source_ref: cfg.source_ref,
            oci_digest: cfg.oci_digest,
            rootfs_fs,
            rootfs_size_bytes,
            working_dir: cfg.working_dir,
            image_dir: path.display().to_string(),
            cas,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Inspect a single imported image by name.
pub fn inspect_image(images_dir: &Path, name: &str) -> Result<ImageInspectView> {
    validate_image_name(name)?;
    let dir = images_dir.join(name);
    let manifest_path = dir.join("manifest.json");
    let raw = fs::read(&manifest_path)
        .with_context(|| format!("image '{name}' not found at {}", dir.display()))?;
    let manifest: StoredManifest = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

    let rootfs_meta = manifest.assets.as_ref().and_then(|a| a.rootfs.as_ref());
    let rootfs_fs = infer_stored_rootfs_fs(&dir, rootfs_meta);
    let rootfs_filename = rootfs_meta
        .and_then(|r| r.filename.as_deref())
        .unwrap_or_else(|| rootfs_fs.rootfs_filename());

    let rootfs_size_bytes = rootfs_meta
        .and_then(|r| r.size_bytes)
        .or_else(|| {
            fs::metadata(dir.join(rootfs_filename))
                .ok()
                .map(|m| m.len())
        })
        .unwrap_or(0);
    let rootfs_sha256 = rootfs_meta
        .and_then(|r| r.sha256.clone())
        .or_else(|| manifest.sha256.get(rootfs_filename).cloned())
        .unwrap_or_default();
    let kernel_sha256 = manifest
        .assets
        .as_ref()
        .and_then(|a| a.vmlinux.as_ref())
        .and_then(|v| v.sha256.clone())
        .or_else(|| manifest.sha256.get("vmlinux").cloned())
        .unwrap_or_default();

    let cas_dir = resolve_image_cas_dir(images_dir);
    let cas = if cas_dir.join("manifests").is_dir() {
        let store = ImageCasStore::open(&cas_dir)
            .with_context(|| format!("failed to open image CAS store at {}", cas_dir.display()))?;
        match store.get_image(name) {
            Ok(m) => Some(cas_summary_from_manifest(store.root(), &m)),
            Err(CasError::ImageNotFound(_)) => None,
            Err(err) => return Err(err).context("failed to read image CAS manifest"),
        }
    } else {
        None
    };

    Ok(ImageInspectView {
        name: name.to_string(),
        image_dir: dir.display().to_string(),
        asset_version: manifest.asset_version.unwrap_or_else(|| "unknown".into()),
        kernel_cmdline: manifest
            .kernel_cmdline
            .unwrap_or_else(|| DEFAULT_KERNEL_CMDLINE.into()),
        rootfs_fs,
        rootfs_size_bytes,
        rootfs_sha256,
        kernel_sha256,
        image_config: manifest.image_config.unwrap_or_default(),
        cas,
    })
}

fn infer_stored_rootfs_fs(image_dir: &Path, rootfs: Option<&StoredManifestFile>) -> ImageRootfsFs {
    if let Some(fs_type) = rootfs.and_then(|r| r.fs_type.as_deref()) {
        return match fs_type {
            "erofs" => ImageRootfsFs::Erofs,
            _ => ImageRootfsFs::Ext4,
        };
    }
    if let Some(filename) = rootfs.and_then(|r| r.filename.as_deref())
        && filename.ends_with(".erofs")
    {
        return ImageRootfsFs::Erofs;
    }
    if image_dir.join("rootfs.erofs").exists() && !image_dir.join("rootfs.ext4").exists() {
        return ImageRootfsFs::Erofs;
    }
    ImageRootfsFs::Ext4
}

/// Remove an imported image directory and its CAS manifest (keeping shared blobs intact).
pub fn remove_image(images_dir: &Path, name: &str) -> Result<PathBuf> {
    validate_image_name(name)?;
    let dir = images_dir.join(name);
    let dir_exists = fs::symlink_metadata(&dir).is_ok();
    if dir_exists {
        make_tree_owner_writable(&dir);
        fs::remove_dir_all(&dir)
            .with_context(|| format!("failed to remove image directory {}", dir.display()))?;
    }

    let cas_dir = resolve_image_cas_dir(images_dir);
    let mut removed_cas = false;
    if cas_dir.join("manifests").is_dir() {
        let store = ImageCasStore::open(&cas_dir)
            .with_context(|| format!("failed to open image CAS store at {}", cas_dir.display()))?;
        match store.remove_image(name) {
            Ok(_) => removed_cas = true,
            Err(CasError::ImageNotFound(_)) => {}
            Err(err) => return Err(err).context("failed to remove image CAS manifest"),
        }
    }

    if !dir_exists && !removed_cas {
        bail!("image '{name}' not found at {}", dir.display());
    }
    Ok(dir)
}

/// Garbage-collect unreferenced chunk blobs from the host multi-image CAS store.
pub fn gc_images(images_dir: &Path) -> Result<ImageGcReport> {
    let cas_dir = resolve_image_cas_dir(images_dir);
    if !cas_dir.is_dir() {
        return Ok(ImageGcReport {
            cas_dir: cas_dir.display().to_string(),
            removed_blobs: 0,
            reclaimed_bytes: 0,
            remaining_images: 0,
            remaining_blobs: 0,
        });
    }
    let store = ImageCasStore::open(&cas_dir)
        .with_context(|| format!("failed to open image CAS store at {}", cas_dir.display()))?;

    if images_dir.is_dir() {
        let canonical_images_dir =
            fs::canonicalize(images_dir).unwrap_or_else(|_| images_dir.to_path_buf());
        for manifest in store
            .list_images()
            .context("failed to list image CAS manifests")?
        {
            if manifest.asset_dir.is_empty() {
                continue;
            }
            let asset_path = Path::new(&manifest.asset_dir);
            let belongs_to_images_dir =
                asset_path.starts_with(&canonical_images_dir) || asset_path.starts_with(images_dir);
            if belongs_to_images_dir && !asset_path.join("manifest.json").is_file() {
                match store.remove_image(&manifest.name) {
                    Ok(_) | Err(CasError::ImageNotFound(_)) => {}
                    Err(err) => {
                        return Err(err).context("failed to prune orphaned image CAS manifest");
                    }
                }
            }
        }
    }

    let stats: ImageGcStats = store.gc().context("failed to garbage-collect image CAS")?;
    Ok(ImageGcReport {
        cas_dir: store.root().display().to_string(),
        removed_blobs: stats.removed_blobs,
        reclaimed_bytes: stats.reclaimed_bytes,
        remaining_images: stats.remaining_images,
        remaining_blobs: stats.remaining_blobs,
    })
}

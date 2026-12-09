//! Offline OCI image builder: converts flattened OCI layers into a 2 MiB-aligned read-only DAX
//! `ext4` or `erofs` image with static `pumice-agent`, baked `ENV`/`PATH`/`WORKDIR`, and
//! `manifest.json`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{env, fmt};

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use pumice_cas::{CasError, ImageCasStore, ImageGcStats, ImageManifest, compute_sha256_hex};
use serde::{Deserialize, Serialize};

use crate::client::resolve_assets_dir;
use crate::oci::{
    FlattenStats, OciImageConfig, apply_deferred_dir_modes, flatten_oci_source,
    make_tree_owner_writable, remove_path_if_exists, resolve_in_rootfs,
};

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
const DEFAULT_EROFS_DOCKER_IMAGE: &str = "alpine:3.24";

#[cfg(test)]
const EROFS_SUPER_OFFSET: usize = 1024;
#[cfg(test)]
const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xe2, 0xe1, 0xf5, 0xe0];
#[cfg(test)]
const EROFS_BLKSZBITS_OFFSET: usize = EROFS_SUPER_OFFSET + 12;
#[cfg(test)]
const EROFS_FEATURE_INCOMPAT_OFFSET: usize = EROFS_SUPER_OFFSET + 80;
#[cfg(test)]
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x04;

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
struct StoredManifest {
    #[serde(default)]
    asset_version: Option<String>,
    #[serde(default)]
    kernel_cmdline: Option<String>,
    #[serde(default)]
    image_config: Option<ImageConfigManifest>,
    #[serde(default)]
    assets: Option<StoredManifestAssets>,
    #[serde(default)]
    sha256: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct StoredManifestAssets {
    #[serde(default)]
    vmlinux: Option<StoredManifestFile>,
    #[serde(default)]
    rootfs: Option<StoredManifestFile>,
}

#[derive(Debug, Deserialize)]
struct StoredManifestFile {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    fs_type: Option<String>,
    #[serde(default)]
    size_bytes: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
}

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

fn cas_summary_from_manifest(store_dir: &Path, manifest: &ImageManifest) -> ImageCasSummary {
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

/// Import an OCI/Docker image offline into `<images_dir>/<name>`.
pub fn import_oci_image(opts: &ImportOptions) -> Result<ImportedImageSummary> {
    validate_image_name(&opts.name)?;
    fs::create_dir_all(&opts.images_dir)
        .with_context(|| format!("failed to create images dir {}", opts.images_dir.display()))?;

    let final_dir = opts.images_dir.join(&opts.name);
    if final_dir.exists() && !opts.force {
        bail!(
            "image '{}' already exists at {} (pass --force to overwrite)",
            opts.name,
            final_dir.display()
        );
    }

    let agent_bin = resolve_agent_bin(opts.agent_bin.as_deref())?;
    let kernel_src = resolve_kernel_path(opts.kernel_path.as_deref(), &opts.default_assets_dir)?;

    enum RootfsBuilderTools {
        Ext4 {
            mke2fs_bin: PathBuf,
            e2fsck_bin: PathBuf,
        },
        Erofs(ErofsTooling),
    }

    let builder_tools = match opts.fs {
        ImageRootfsFs::Ext4 => {
            let mke2fs_bin = find_host_tool("mke2fs")
                .or_else(|| find_host_tool("mkfs.ext4"))
                .ok_or_else(|| anyhow!("missing `mke2fs` / `mkfs.ext4` (install e2fsprogs)"))?;
            let e2fsck_bin = find_host_tool("e2fsck")
                .ok_or_else(|| anyhow!("missing `e2fsck` (install e2fsprogs)"))?;
            RootfsBuilderTools::Ext4 {
                mke2fs_bin,
                e2fsck_bin,
            }
        }
        ImageRootfsFs::Erofs => RootfsBuilderTools::Erofs(resolve_erofs_tooling()?),
    };

    let staging_parent = opts.images_dir.join(format!(
        ".importing-{}-{}-{}",
        opts.name,
        std::process::id(),
        now_unix_millis()
    ));
    fs::create_dir_all(&staging_parent)?;
    let _cleanup = StagingGuard::new(staging_parent.clone());

    let rootfs_dir = staging_parent.join("rootfs");
    let work_dir = staging_parent.join("work");
    let out_dir = staging_parent.join("out");
    fs::create_dir_all(&out_dir)?;

    let outcome = flatten_oci_source(&opts.source, &rootfs_dir, &work_dir)?;
    inject_pumice_runtime(&rootfs_dir, &agent_bin, &outcome.config, &opts.name)?;
    apply_deferred_dir_modes(&rootfs_dir, &outcome.dir_modes);

    let rootfs_filename = opts.fs.rootfs_filename();
    let rootfs_img = out_dir.join(rootfs_filename);
    let rootfs_size_bytes = match builder_tools {
        RootfsBuilderTools::Ext4 {
            mke2fs_bin,
            e2fsck_bin,
        } => build_aligned_ext4(
            &rootfs_dir,
            &rootfs_img,
            opts.size_mib,
            &mke2fs_bin,
            &e2fsck_bin,
        )?,
        RootfsBuilderTools::Erofs(tooling) => {
            build_aligned_erofs(&rootfs_dir, &rootfs_img, opts.size_mib, &tooling)?
        }
    };

    let out_kernel = out_dir.join("vmlinux");
    if fs::hard_link(&kernel_src, &out_kernel).is_err() {
        fs::copy(&kernel_src, &out_kernel).with_context(|| {
            format!(
                "failed to copy kernel {} -> {}",
                kernel_src.display(),
                out_kernel.display()
            )
        })?;
    }

    let kernel_size = fs::metadata(&out_kernel)?.len();
    let kernel_sha256 = compute_sha256_hex(&out_kernel)?;
    let rootfs_sha256 = compute_sha256_hex(&rootfs_img)?;

    let short_digest = outcome
        .config
        .oci_digest
        .strip_prefix("sha256:")
        .unwrap_or(&outcome.config.oci_digest)
        .chars()
        .take(12)
        .collect::<String>();
    let asset_version = format!("oci-{}-{short_digest}", opts.name);

    let image_config = ImageConfigManifest {
        name: Some(opts.name.clone()),
        source_ref: Some(outcome.config.source_ref.clone()),
        oci_digest: Some(outcome.config.oci_digest.clone()),
        env: outcome.config.env.clone(),
        working_dir: outcome.config.working_dir.clone(),
        entrypoint: outcome.config.entrypoint.clone(),
        cmd: outcome.config.cmd.clone(),
    };

    let kernel_cmdline = match opts.fs {
        ImageRootfsFs::Ext4 => DEFAULT_KERNEL_CMDLINE.to_string(),
        ImageRootfsFs::Erofs => format!("{DEFAULT_KERNEL_CMDLINE} rootfstype=erofs"),
    };
    let rootfs_asset_json = match opts.fs {
        ImageRootfsFs::Ext4 => serde_json::json!({
            "filename": rootfs_filename,
            "fs_type": "ext4",
            "size_bytes": rootfs_size_bytes,
            "block_size": EXT4_BLOCK_SIZE,
            "aligned_2mib": true,
            "dax_compatible": true,
            "sha256": rootfs_sha256
        }),
        ImageRootfsFs::Erofs => serde_json::json!({
            "filename": rootfs_filename,
            "fs_type": "erofs",
            "size_bytes": rootfs_size_bytes,
            "block_size": EROFS_BLOCK_SIZE,
            "chunk_size": EROFS_CHUNK_SIZE,
            "aligned_2mib": true,
            "dax_compatible": true,
            "sha256": rootfs_sha256
        }),
    };

    let manifest_json = serde_json::json!({
        "schema_version": 1,
        "asset_version": asset_version,
        "arch": std::env::consts::ARCH,
        "kernel_cmdline": kernel_cmdline,
        "pmem_alignment_bytes": PMEM_ALIGNMENT_BYTES,
        "agent_embedded": true,
        "init_mode": "agent",
        "built_at_unix_ms": now_unix_millis(),
        "image_config": image_config,
        "assets": {
            "vmlinux": {
                "filename": "vmlinux",
                "size_bytes": kernel_size,
                "sha256": kernel_sha256
            },
            "rootfs": rootfs_asset_json
        },
        "sha256": {
            "vmlinux": kernel_sha256,
            (rootfs_filename): rootfs_sha256
        }
    });
    fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest_json)?,
    )?;

    let canonical_images_dir =
        fs::canonicalize(&opts.images_dir).unwrap_or_else(|_| opts.images_dir.clone());
    let canonical_dir = canonical_images_dir.join(&opts.name);
    let cas_dir = resolve_image_cas_dir(&opts.images_dir);
    let cas_store = ImageCasStore::open(&cas_dir)
        .with_context(|| format!("failed to open image CAS store at {}", cas_dir.display()))?;
    let cas_manifest = cas_store
        .import_rootfs_dir(
            &opts.name,
            opts.fs.as_str(),
            Some(&canonical_dir),
            &rootfs_dir,
        )
        .with_context(|| {
            format!(
                "failed to index rootfs for '{}' into image CAS store {}",
                opts.name,
                cas_dir.display()
            )
        })?;
    let cas = cas_summary_from_manifest(cas_store.root(), &cas_manifest);

    let backup_dir = if final_dir.exists() {
        let backup = staging_parent.join("backup");
        fs::rename(&final_dir, &backup).with_context(|| {
            format!(
                "failed to stage existing image directory {} for replacement",
                final_dir.display()
            )
        })?;
        Some(backup)
    } else {
        None
    };
    if let Err(err) = fs::rename(&out_dir, &final_dir) {
        if let Some(backup) = backup_dir {
            let _ = fs::rename(&backup, &final_dir);
        } else {
            let _ = cas_store.remove_image(&opts.name);
        }
        return Err(err).with_context(|| {
            format!(
                "failed to install image directory {} -> {}",
                out_dir.display(),
                final_dir.display()
            )
        });
    }

    Ok(ImportedImageSummary {
        name: opts.name.clone(),
        image_dir: canonical_dir.display().to_string(),
        asset_version,
        source_ref: outcome.config.source_ref,
        oci_digest: outcome.config.oci_digest,
        rootfs_fs: opts.fs,
        rootfs_size_bytes,
        rootfs_sha256,
        kernel_sha256,
        working_dir: outcome.config.working_dir,
        env_count: outcome.config.env.len(),
        layers: outcome.stats,
        cas,
        warm_checkpoint_id: None,
    })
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

fn inject_pumice_runtime(
    rootfs: &Path,
    agent_bin: &Path,
    config: &OciImageConfig,
    image_name: &str,
) -> Result<()> {
    for rel in [
        "dev",
        "dev/pts",
        "proc",
        "sys",
        "tmp",
        "run",
        "mnt/rw",
        "mnt/merged",
        "workspace",
        "root",
        "etc",
        "etc/pumice",
        "sbin",
    ] {
        let dir = resolve_in_rootfs(rootfs, Path::new(rel), true)?;
        if !dir.is_dir() {
            fs::create_dir_all(&dir)?;
        }
    }

    let tmp_dir = resolve_in_rootfs(rootfs, Path::new("tmp"), true)?;
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o1777));

    if let Some(ref wd) = config.working_dir {
        let wd_rel = wd.trim_start_matches('/');
        if !wd_rel.is_empty() {
            let wd_path = resolve_in_rootfs(rootfs, Path::new(wd_rel), true)?;
            if !wd_path.is_dir() {
                fs::create_dir_all(&wd_path)?;
            }
        }
    }

    let etc_dir = resolve_in_rootfs(rootfs, Path::new("etc"), true)?;
    let hostname_path = etc_dir.join("hostname");
    if fs::symlink_metadata(&hostname_path).is_err() {
        fs::write(&hostname_path, b"pumice\n")?;
    }
    let hosts_path = etc_dir.join("hosts");
    if fs::symlink_metadata(&hosts_path).is_err() {
        fs::write(
            &hosts_path,
            b"127.0.0.1 localhost pumice\n::1 localhost pumice\n",
        )?;
    }

    let sbin_dir = resolve_in_rootfs(rootfs, Path::new("sbin"), true)?;
    let agent_dst = sbin_dir.join("pumice-agent");
    remove_path_if_exists(&agent_dst)?;
    fs::copy(agent_bin, &agent_dst).with_context(|| {
        format!(
            "failed to install pumice-agent from {} to {}",
            agent_bin.display(),
            agent_dst.display()
        )
    })?;
    fs::set_permissions(&agent_dst, fs::Permissions::from_mode(0o755))?;

    let init_link = sbin_dir.join("init");
    if fs::symlink_metadata(&init_link).is_err() {
        symlink("/sbin/pumice-agent", &init_link)?;
    }

    let pumice_etc = resolve_in_rootfs(rootfs, Path::new("etc/pumice"), true)?;
    let mut env_bytes = Vec::new();
    for (k, v) in &config.env {
        env_bytes.extend_from_slice(k.as_bytes());
        env_bytes.push(b'=');
        env_bytes.extend_from_slice(v.as_bytes());
        env_bytes.push(0);
    }
    let env_path = pumice_etc.join("env");
    remove_path_if_exists(&env_path)?;
    fs::write(&env_path, &env_bytes)?;

    if let Some(ref wd) = config.working_dir {
        let wd_file = pumice_etc.join("workdir");
        remove_path_if_exists(&wd_file)?;
        fs::write(&wd_file, format!("{wd}\n"))?;
    }

    let cfg_manifest = ImageConfigManifest {
        name: Some(image_name.to_string()),
        source_ref: Some(config.source_ref.clone()),
        oci_digest: Some(config.oci_digest.clone()),
        env: config.env.clone(),
        working_dir: config.working_dir.clone(),
        entrypoint: config.entrypoint.clone(),
        cmd: config.cmd.clone(),
    };
    let cfg_path = pumice_etc.join("image-config.json");
    remove_path_if_exists(&cfg_path)?;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_manifest)?)?;

    Ok(())
}

fn build_aligned_ext4(
    rootfs_dir: &Path,
    out_img: &Path,
    explicit_size_mib: Option<u64>,
    mke2fs_bin: &Path,
    e2fsck_bin: &Path,
) -> Result<u64> {
    let (content_bytes, entry_count) = compute_dir_stats(rootfs_dir)?;
    let required_inodes = entry_count
        .saturating_add(entry_count / 4)
        .saturating_add(1024);
    let inode_table_bytes = required_inodes.saturating_mul(512);
    let auto_bytes = content_bytes
        .saturating_add(content_bytes / 3)
        .saturating_add(inode_table_bytes)
        .saturating_add(32 * 1024 * 1024)
        .max(MIN_ROOTFS_BYTES);

    let requested_bytes = if let Some(mib) = explicit_size_mib {
        let bytes = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--size-mib overflow"))?;
        if bytes < auto_bytes {
            bail!(
                "--size-mib ({mib} MiB) is smaller than estimated ext4 image requirement ({} MiB)",
                auto_bytes.div_ceil(1024 * 1024)
            );
        }
        bytes
    } else {
        auto_bytes
    };

    let aligned_bytes = align_up(requested_bytes, PMEM_ALIGNMENT_BYTES);
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(out_img)
        .with_context(|| format!("failed to create {}", out_img.display()))?;
    file.set_len(aligned_bytes)?;
    drop(file);

    let mut cmd = Command::new(mke2fs_bin);
    if mke2fs_bin
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "mke2fs")
    {
        cmd.args(["-t", "ext4"]);
    }
    cmd.args([
        "-q",
        "-F",
        "-b",
        &EXT4_BLOCK_SIZE.to_string(),
        "-L",
        "pumice-rootfs",
        "-O",
        "^has_journal",
    ]);
    // Default `mke2fs` allocates ~1 inode per 16 KiB, which exhausts inodes on small-file-dense
    // Python/Node/SWE-bench images unless `-N` is explicitly raised.
    let default_inodes = aligned_bytes / 16_384;
    if required_inodes > default_inodes {
        cmd.args(["-N", &required_inodes.to_string()]);
    }
    let output = cmd
        .arg("-d")
        .arg(rootfs_dir)
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", mke2fs_bin.display()))?;
    if !output.status.success() {
        bail!(
            "`{}` failed ({}): {}",
            mke2fs_bin.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    let fsck = Command::new(e2fsck_bin)
        .args(["-fn"])
        .arg(out_img)
        .output()
        .with_context(|| format!("failed to execute {}", e2fsck_bin.display()))?;
    if !fsck.status.success() {
        bail!(
            "`e2fsck -fn` failed on generated rootfs ({}): {}",
            fsck.status,
            String::from_utf8_lossy(&fsck.stderr).trim()
        );
    }

    let actual_len = fs::metadata(out_img)?.len();
    if actual_len == 0 || !actual_len.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "generated rootfs.ext4 size ({actual_len} bytes) is not a positive multiple of 2 MiB"
        );
    }
    Ok(actual_len)
}

enum ErofsTooling {
    Host {
        mkfs_erofs: PathBuf,
        fsck_erofs: Option<PathBuf>,
    },
    Docker {
        docker_bin: PathBuf,
        image: String,
    },
}

fn resolve_erofs_tooling() -> Result<ErofsTooling> {
    if let Some(mkfs_erofs) = find_host_tool("mkfs.erofs") {
        return Ok(ErofsTooling::Host {
            mkfs_erofs,
            fsck_erofs: find_host_tool("fsck.erofs"),
        });
    }
    if let Some(docker_bin) = find_host_tool("docker") {
        let image = env::var("PUMICE_EROFS_DOCKER_IMAGE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_EROFS_DOCKER_IMAGE.to_string());
        return Ok(ErofsTooling::Docker { docker_bin, image });
    }
    bail!(
        "missing `mkfs.erofs` (install erofs-utils) and `docker` fallback is unavailable for \
         `--fs erofs`"
    );
}

fn build_aligned_erofs(
    rootfs_dir: &Path,
    out_img: &Path,
    explicit_size_mib: Option<u64>,
    tooling: &ErofsTooling,
) -> Result<u64> {
    match tooling {
        ErofsTooling::Host {
            mkfs_erofs,
            fsck_erofs,
        } => {
            let align_blks = PMEM_ALIGNMENT_BYTES / u64::from(EROFS_BLOCK_SIZE);
            let supports_fsalignblks = Command::new(mkfs_erofs)
                .arg("--help")
                .output()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout).contains("--fsalignblks")
                        || String::from_utf8_lossy(&o.stderr).contains("--fsalignblks")
                })
                .unwrap_or(false);

            let mut cmd = Command::new(mkfs_erofs);
            cmd.args([
                "-d",
                "1",
                "-b",
                &EROFS_BLOCK_SIZE.to_string(),
                "-L",
                "pumice-rootfs",
                &format!("--chunksize={EROFS_CHUNK_SIZE}"),
                "-E",
                "noinline_data",
            ]);
            if supports_fsalignblks {
                cmd.arg(format!("--fsalignblks={align_blks}"));
            }
            cmd.arg(out_img).arg(rootfs_dir);

            let output = cmd
                .output()
                .with_context(|| format!("failed to execute {}", mkfs_erofs.display()))?;
            if !output.status.success() {
                bail!(
                    "{} failed ({}): {}",
                    mkfs_erofs.display(),
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }

            if let Some(fsck_bin) = fsck_erofs {
                let fsck = Command::new(fsck_bin)
                    .arg(out_img)
                    .output()
                    .with_context(|| format!("failed to execute {}", fsck_bin.display()))?;
                if !fsck.status.success() {
                    bail!(
                        "`fsck.erofs` failed on generated rootfs ({}): {}",
                        fsck.status,
                        String::from_utf8_lossy(&fsck.stderr).trim()
                    );
                }
            }
        }
        ErofsTooling::Docker { docker_bin, image } => {
            let out_dir = out_img
                .parent()
                .ok_or_else(|| anyhow!("invalid EROFS output path {}", out_img.display()))?;
            let abs_rootfs_dir = fs::canonicalize(rootfs_dir).with_context(|| {
                format!(
                    "failed to canonicalize staging rootfs {}",
                    rootfs_dir.display()
                )
            })?;
            let abs_out_dir = fs::canonicalize(out_dir).with_context(|| {
                format!(
                    "failed to canonicalize EROFS output dir {}",
                    out_dir.display()
                )
            })?;
            let out_name = out_img
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("non-UTF8 EROFS filename {}", out_img.display()))?;
            let align_blks = PMEM_ALIGNMENT_BYTES / u64::from(EROFS_BLOCK_SIZE);

            // SAFETY: `getuid`/`getgid` are always-safe POSIX getters returning the caller's IDs.
            let uid = unsafe { libc::getuid() };
            // SAFETY: `getgid` has no preconditions.
            let gid = unsafe { libc::getgid() };

            let script = format!(
                "if ! command -v mkfs.erofs >/dev/null 2>&1; then apk add --no-cache erofs-utils \
                 >/dev/null; fi; EXTRA_OPTS=''; if mkfs.erofs --help 2>&1 | grep -q -- \
                 '--fsalignblks'; then EXTRA_OPTS='--fsalignblks={align_blks}'; fi; mkfs.erofs -d \
                 1 -b {EROFS_BLOCK_SIZE} -L pumice-rootfs --chunksize={EROFS_CHUNK_SIZE} -E \
                 noinline_data $EXTRA_OPTS \"/out/{out_name}\" /in; if command -v fsck.erofs \
                 >/dev/null 2>&1; then fsck.erofs \"/out/{out_name}\" >/dev/null; fi; chown \
                 \"{uid}:{gid}\" \"/out/{out_name}\""
            );

            let mut child = Command::new(docker_bin)
                .args(["run", "--rm", "-i", "-v"])
                .arg(format!("{}:/in:ro", abs_rootfs_dir.display()))
                .arg("-v")
                .arg(format!("{}:/out", abs_out_dir.display()))
                .args([image.as_str(), "/bin/sh", "-eu"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| {
                    format!(
                        "failed to launch Docker fallback ({}) with image {image}",
                        docker_bin.display()
                    )
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(script.as_bytes())
                    .context("failed to write EROFS build script to docker stdin")?;
            }
            let output = child
                .wait_with_output()
                .context("failed waiting for docker EROFS build container")?;
            if !output.status.success() {
                bail!(
                    "docker EROFS fallback failed ({}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }
    }

    let actual_bytes = fs::metadata(out_img)
        .with_context(|| format!("EROFS image was not created at {}", out_img.display()))?
        .len();
    let target_bytes = if let Some(mib) = explicit_size_mib {
        let req = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("--size-mib overflow"))?;
        if req < actual_bytes {
            bail!(
                "--size-mib ({mib} MiB) is smaller than built EROFS image ({} MiB)",
                actual_bytes.div_ceil(1024 * 1024)
            );
        }
        req
    } else {
        actual_bytes
    };

    let aligned_bytes = align_up(target_bytes, PMEM_ALIGNMENT_BYTES);
    if actual_bytes != aligned_bytes {
        let file = OpenOptions::new().write(true).open(out_img)?;
        file.set_len(aligned_bytes).with_context(|| {
            format!(
                "failed to pad {} to {aligned_bytes} bytes",
                out_img.display()
            )
        })?;
    }

    validate_erofs_dax_superblock(out_img)
}

/// Validate 2 MiB alignment, EROFS superblock magic, 4 KiB DAX block size (`blkszbits == 12`),
/// `EROFS_FEATURE_INCOMPAT_CHUNKED_FILE`, and absence of compression incompat flags.
pub fn validate_erofs_dax_superblock(path: &Path) -> Result<u64> {
    pumice_cas::validate_erofs_dax_superblock(path).map_err(Into::into)
}

fn compute_dir_stats(root: &Path) -> Result<(u64, u64)> {
    let mut total_bytes = 0u64;
    let mut entry_count = 1u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        total_bytes = total_bytes.saturating_add(4096);
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            entry_count = entry_count.saturating_add(1);
            if meta.is_dir() {
                stack.push(path);
            } else {
                total_bytes = total_bytes.saturating_add(align_up(meta.len().max(1), 4096) + 512);
            }
        }
    }
    Ok((total_bytes, entry_count))
}

const fn align_up(value: u64, alignment: u64) -> u64 {
    value.div_ceil(alignment).saturating_mul(alignment)
}

/// Resolve the static `pumice-agent` binary path.
pub fn resolve_agent_bin(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if is_executable_file(p) {
            return Ok(p.to_path_buf());
        }
        bail!("--agent-bin {} is not an executable file", p.display());
    }
    if let Ok(from_env) = env::var("PUMICE_AGENT_BIN")
        && !from_env.is_empty()
    {
        let p = PathBuf::from(from_env);
        if is_executable_file(&p) {
            return Ok(p);
        }
    }

    let musl_triple = format!("{}-unknown-linux-musl", env::consts::ARCH);
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        if let Some(target_root) = exe_dir.parent() {
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("release")
                    .join("pumice-agent"),
            );
            candidates.push(
                target_root
                    .join(&musl_triple)
                    .join("debug")
                    .join("pumice-agent"),
            );
        }
        candidates.push(exe_dir.join("pumice-agent"));
    }
    candidates.push(
        PathBuf::from("build/cargo_target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );
    candidates.push(
        PathBuf::from("target")
            .join(&musl_triple)
            .join("release/pumice-agent"),
    );

    for cand in candidates {
        if is_executable_file(&cand) && is_static_elf(&cand) {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate static musl `pumice-agent` binary (dynamically linked host binaries are \
         rejected); pass --agent-bin or build it via `cargo build -p pumice-agent --release \
         --target {musl_triple}`"
    );
}

fn is_static_elf(path: &Path) -> bool {
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const PT_INTERP: u32 = 3;

    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 64];
    if file.read_exact(&mut hdr).is_err() {
        return false;
    }
    if hdr[0..4] != ELF_MAGIC || hdr[4] != ELFCLASS64 || hdr[5] != ELFDATA2LSB {
        return false;
    }
    let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap_or([0; 8]));
    let e_phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap_or([0; 2]));
    let e_phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap_or([0; 2]));
    if e_phoff == 0 || e_phentsize < 4 || e_phnum == 0 || e_phnum > 1024 {
        return false;
    }
    for i in 0..u64::from(e_phnum) {
        let off = e_phoff.saturating_add(i.saturating_mul(u64::from(e_phentsize)));
        if file.seek(SeekFrom::Start(off)).is_err() {
            return false;
        }
        let mut p_type_bytes = [0u8; 4];
        if file.read_exact(&mut p_type_bytes).is_err() {
            return false;
        }
        if u32::from_le_bytes(p_type_bytes) == PT_INTERP {
            return false;
        }
    }
    true
}

fn resolve_kernel_path(explicit: Option<&Path>, default_assets_dir: &Path) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        bail!("--kernel {} does not exist or is not a file", p.display());
    }
    let from_default = default_assets_dir.join("vmlinux");
    if from_default.is_file() {
        return Ok(from_default);
    }
    bail!(
        "could not locate `vmlinux` kernel in default assets dir {}; pass --kernel <path>",
        default_assets_dir.display()
    );
}

fn find_host_tool(name: &str) -> Option<PathBuf> {
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(name);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    for fallback in ["/usr/sbin", "/sbin", "/usr/bin", "/usr/local/bin"] {
        let cand = Path::new(fallback).join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn now_unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

struct StagingGuard {
    dir: PathBuf,
}

impl StagingGuard {
    const fn new(dir: PathBuf) -> Self {
        Self { dir }
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.dir.exists() {
            make_tree_owner_writable(&self.dir);
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_derives_image_names() {
        validate_image_name("python-3.12_slim").unwrap();
        validate_image_name("default").unwrap_err();
        validate_image_name("../evil").unwrap_err();
        validate_image_name(".hidden").unwrap_err();
        validate_image_name("-dash").unwrap_err();

        assert_eq!(derive_image_name("python:3.12-slim"), "python-3.12-slim");
        assert_eq!(
            derive_image_name("ghcr.io/org/swe-bench:v1.2"),
            "swe-bench-v1.2"
        );
        assert_eq!(derive_image_name("docker:alpine:3.21"), "alpine-3.21");
    }

    #[test]
    fn aligns_up_to_2mib() {
        assert_eq!(align_up(1, PMEM_ALIGNMENT_BYTES), PMEM_ALIGNMENT_BYTES);
        assert_eq!(
            align_up(PMEM_ALIGNMENT_BYTES, PMEM_ALIGNMENT_BYTES),
            PMEM_ALIGNMENT_BYTES
        );
        assert_eq!(
            align_up(PMEM_ALIGNMENT_BYTES + 1, PMEM_ALIGNMENT_BYTES),
            2 * PMEM_ALIGNMENT_BYTES
        );
    }

    #[test]
    fn inject_pumice_runtime_never_writes_through_dangling_symlinks_to_host() {
        let tmp = tempfile::tempdir().unwrap();
        let host_dir = tmp.path().join("host-secret");
        fs::create_dir_all(&host_dir).unwrap();
        let canary_hostname = host_dir.join("hostname");
        let canary_hosts = host_dir.join("hosts");
        let canary_env = host_dir.join("env");
        let canary_wd = host_dir.join("workdir");
        let canary_cfg = host_dir.join("cfg.json");

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc/pumice")).unwrap();
        symlink(&canary_hostname, rootfs.join("etc/hostname")).unwrap();
        symlink(&canary_hosts, rootfs.join("etc/hosts")).unwrap();
        symlink(&canary_env, rootfs.join("etc/pumice/env")).unwrap();
        symlink(&canary_wd, rootfs.join("etc/pumice/workdir")).unwrap();
        symlink(&canary_cfg, rootfs.join("etc/pumice/image-config.json")).unwrap();

        let fake_agent = tmp.path().join("fake-agent");
        fs::write(&fake_agent, b"agent-bytes").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();

        let mut env_map = BTreeMap::new();
        env_map.insert("FOO".to_string(), "bar".to_string());
        let cfg = OciImageConfig {
            source_ref: "evil:latest".to_string(),
            oci_digest: "sha256:0000".to_string(),
            env: env_map,
            working_dir: Some("/app".to_string()),
            ..OciImageConfig::default()
        };

        inject_pumice_runtime(&rootfs, &fake_agent, &cfg, "evil").unwrap();

        for canary in [
            &canary_hostname,
            &canary_hosts,
            &canary_env,
            &canary_wd,
            &canary_cfg,
        ] {
            assert!(
                !canary.exists(),
                "host escape! symlink target was created: {}",
                canary.display()
            );
        }
        assert!(
            fs::symlink_metadata(rootfs.join("etc/pumice/env"))
                .unwrap()
                .is_file()
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/pumice/workdir")).unwrap(),
            "/app\n"
        );
    }

    #[test]
    fn is_static_elf_distinguishes_static_from_dynamic_interp() {
        let tmp = tempfile::tempdir().unwrap();
        let make_elf = |p_type: u32| -> Vec<u8> {
            let mut bytes = vec![0u8; 64 + 56];
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2;
            bytes[5] = 1;
            bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
            bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
            bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
            bytes[64..68].copy_from_slice(&p_type.to_le_bytes());
            bytes
        };

        let static_bin = tmp.path().join("static-agent");
        fs::write(&static_bin, make_elf(1)).unwrap();
        assert!(is_static_elf(&static_bin));

        let dynamic_bin = tmp.path().join("dynamic-agent");
        fs::write(&dynamic_bin, make_elf(3)).unwrap();
        assert!(!is_static_elf(&dynamic_bin));

        let script = tmp.path().join("script");
        fs::write(&script, b"#!/bin/sh\n").unwrap();
        assert!(!is_static_elf(&script));
    }

    fn write_erofs_fixture(path: &Path, size_bytes: u64, blkszbits: u8, feature_incompat: u32) {
        let mut buf = vec![0u8; usize::try_from(size_bytes).expect("fixture size fits usize")];
        buf[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
        buf[EROFS_BLKSZBITS_OFFSET] = blkszbits;
        buf[EROFS_FEATURE_INCOMPAT_OFFSET..EROFS_FEATURE_INCOMPAT_OFFSET + 4]
            .copy_from_slice(&feature_incompat.to_le_bytes());
        fs::write(path, buf).expect("write erofs fixture");
    }

    #[test]
    fn validate_erofs_dax_superblock_enforces_alignment_block_size_and_chunked_uncompressed() {
        let tmp = tempfile::tempdir().unwrap();
        let valid = tmp.path().join("valid.erofs");
        write_erofs_fixture(
            &valid,
            PMEM_ALIGNMENT_BYTES,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        assert_eq!(
            validate_erofs_dax_superblock(&valid).unwrap(),
            PMEM_ALIGNMENT_BYTES
        );

        let unaligned = tmp.path().join("unaligned.erofs");
        write_erofs_fixture(&unaligned, 4096, 12, EROFS_FEATURE_INCOMPAT_CHUNKED_FILE);
        validate_erofs_dax_superblock(&unaligned).unwrap_err();

        let bad_blk = tmp.path().join("bad-blk.erofs");
        write_erofs_fixture(
            &bad_blk,
            PMEM_ALIGNMENT_BYTES,
            11,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        validate_erofs_dax_superblock(&bad_blk).unwrap_err();

        let not_chunked = tmp.path().join("not-chunked.erofs");
        write_erofs_fixture(&not_chunked, PMEM_ALIGNMENT_BYTES, 12, 0);
        validate_erofs_dax_superblock(&not_chunked).unwrap_err();

        let compressed = tmp.path().join("compressed.erofs");
        write_erofs_fixture(
            &compressed,
            PMEM_ALIGNMENT_BYTES,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | 0x02,
        );
        validate_erofs_dax_superblock(&compressed).unwrap_err();
    }

    #[test]
    fn build_aligned_erofs_pads_to_2mib_and_rejects_undersized_explicit_mib() {
        let tmp = tempfile::tempdir().unwrap();
        let rootfs_dir = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs_dir).unwrap();
        let fake_mkfs = tmp.path().join("mkfs.erofs");

        let script = r#"#!/bin/sh
set -eu
out=""
for arg in "$@"; do
  case "$arg" in
    --help) echo "--fsalignblks"; exit 0 ;;
  esac
done
case "$*" in
  *"-b 4096"*--chunksize=4096*"noinline_data"*) ;;
  *) echo "missing DAX flags: $*" >&2; exit 2 ;;
esac
shift $(( $# - 2 ))
out="$1"
python3 - "$out" <<'PY'
import sys, struct
buf = bytearray(8192)
buf[1024:1028] = b"\xe2\xe1\xf5\xe0"
buf[1036] = 12
struct.pack_into("<I", buf, 1104, 0x04)
open(sys.argv[1], "wb").write(buf)
PY
"#;
        fs::write(&fake_mkfs, script).unwrap();
        fs::set_permissions(&fake_mkfs, fs::Permissions::from_mode(0o755)).unwrap();

        let tooling = ErofsTooling::Host {
            mkfs_erofs: fake_mkfs,
            fsck_erofs: None,
        };
        let out_img = tmp.path().join("rootfs.erofs");
        let built = build_aligned_erofs(&rootfs_dir, &out_img, None, &tooling).unwrap();
        assert_eq!(built, PMEM_ALIGNMENT_BYTES);
        assert_eq!(fs::metadata(&out_img).unwrap().len(), PMEM_ALIGNMENT_BYTES);

        let out_4m = tmp.path().join("rootfs-4m.erofs");
        let built_4m = build_aligned_erofs(&rootfs_dir, &out_4m, Some(4), &tooling).unwrap();
        assert_eq!(built_4m, 4 * 1024 * 1024);
    }

    #[test]
    fn list_and_inspect_recognize_erofs_images() {
        let tmp = tempfile::tempdir().unwrap();
        let img_dir = tmp.path().join("alpine-erofs");
        fs::create_dir_all(&img_dir).unwrap();
        let manifest = serde_json::json!({
            "asset_version": "oci-alpine-erofs-1234",
            "kernel_cmdline": format!("{DEFAULT_KERNEL_CMDLINE} rootfstype=erofs"),
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 100, "sha256": "ksha" },
                "rootfs": {
                    "filename": "rootfs.erofs",
                    "fs_type": "erofs",
                    "size_bytes": PMEM_ALIGNMENT_BYTES,
                    "block_size": EROFS_BLOCK_SIZE,
                    "chunk_size": EROFS_CHUNK_SIZE,
                    "aligned_2mib": true,
                    "dax_compatible": true,
                    "sha256": "ersha"
                }
            },
            "sha256": { "vmlinux": "ksha", "rootfs.erofs": "ersha" }
        });
        fs::write(img_dir.join("manifest.json"), manifest.to_string()).unwrap();

        let listed = list_images(tmp.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].rootfs_fs, ImageRootfsFs::Erofs);
        assert_eq!(listed[0].rootfs_size_bytes, PMEM_ALIGNMENT_BYTES);

        let inspected = inspect_image(tmp.path(), "alpine-erofs").unwrap();
        assert_eq!(inspected.rootfs_fs, ImageRootfsFs::Erofs);
        assert_eq!(inspected.rootfs_sha256, "ersha");
        assert!(inspected.kernel_cmdline.contains("rootfstype=erofs"));
    }
}

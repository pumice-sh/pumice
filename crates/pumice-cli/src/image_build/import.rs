//! End-to-end offline OCI image import pipeline into `<images_dir>/<name>`.

use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use pumice_cas::{ImageCasStore, compute_sha256_hex};

use super::fs_build::{
    ErofsTooling, build_aligned_erofs, build_aligned_ext4, resolve_erofs_tooling,
};
use super::runtime::{
    find_host_tool, inject_pumice_runtime, now_unix_millis, resolve_agent_bin, resolve_kernel_path,
};
use super::store::{cas_summary_from_manifest, resolve_image_cas_dir, validate_image_name};
use super::{
    DEFAULT_KERNEL_CMDLINE, EROFS_BLOCK_SIZE, EROFS_CHUNK_SIZE, EXT4_BLOCK_SIZE,
    ImageConfigManifest, ImageRootfsFs, ImportOptions, ImportedImageSummary, PMEM_ALIGNMENT_BYTES,
};
use crate::oci::{apply_deferred_dir_modes, flatten_oci_source, make_tree_owner_writable};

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

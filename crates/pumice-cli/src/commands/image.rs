//! Offline OCI image management commands (`pumice image import|ls|inspect|rm|gc`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use pumice_proto::v1::{CreateCheckpointRequest, CreateSandboxRequest, RemoveSandboxRequest};

use crate::client::{connect_uds, resolve_assets_dir};
use crate::commands::CommandContext;
use crate::image_build::{
    ImageRootfsFs, ImportOptions, derive_image_name, gc_images, import_oci_image, inspect_image,
    list_images, remove_image, resolve_images_dir,
};
use crate::output::print_json;

#[derive(Debug, Args)]
pub struct ImageArgs {
    #[command(subcommand)]
    pub action: ImageAction,
}

#[derive(Debug, Subcommand)]
pub enum ImageAction {
    /// Import an OCI/Docker image offline into a 2 MiB-aligned RO DAX rootfs image (`ext4` or
    /// `erofs`).
    Import(ImportArgs),
    /// List locally imported offline images.
    Ls(ListImagesArgs),
    /// Inspect metadata and digests for an imported image.
    Inspect(InspectImageArgs),
    /// Remove a locally imported image.
    Rm(RemoveImageArgs),
    /// Reclaim unreferenced chunk blobs from the host multi-image CAS store.
    Gc(GcImagesArgs),
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// OCI layout directory, OCI/Docker archive tarball (.tar/.tar.gz), or image ref (e.g.
    /// `alpine:3.21`).
    pub source: String,

    /// Local image name (defaults to a sanitized name derived from `source`).
    #[arg(long)]
    pub name: Option<String>,

    /// Directory where imported images are stored.
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,

    /// Default offline assets directory used to locate `vmlinux` if `--kernel` is omitted.
    #[arg(long, env = "PUMICE_ASSETS_DIR")]
    pub assets_dir: Option<PathBuf>,

    /// Explicit path to the static musl `pumice-agent` binary.
    #[arg(long, env = "PUMICE_AGENT_BIN")]
    pub agent_bin: Option<PathBuf>,

    /// Explicit path to the uncompressed `vmlinux` kernel image.
    #[arg(long)]
    pub kernel: Option<PathBuf>,

    /// Explicit rootfs size in MiB (rounded up to 2 MiB alignment; auto-sized if omitted).
    #[arg(long)]
    pub size_mib: Option<u64>,

    /// Rootfs filesystem format (`ext4` or `erofs`).
    #[arg(long, value_enum, default_value_t = ImageRootfsFs::Ext4)]
    pub fs: ImageRootfsFs,

    /// Overwrite an existing imported image of the same name.
    #[arg(long)]
    pub force: bool,

    /// Immediately warm-boot via `pumiced` and capture a reusable `C0` baseline checkpoint.
    #[arg(long)]
    pub warm: bool,

    /// vCPU count for `--warm` baseline capture (defaults to daemon setting).
    #[arg(long)]
    pub vcpus: Option<u32>,

    /// Guest RAM in MiB for `--warm` baseline capture (defaults to daemon setting).
    #[arg(long)]
    pub mem_mib: Option<u32>,

    /// Optional checkpoint name for `--warm` baseline capture.
    #[arg(long)]
    pub checkpoint_name: Option<String>,
}

#[derive(Debug, Args)]
pub struct ListImagesArgs {
    /// Directory where imported images are stored.
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InspectImageArgs {
    /// Imported image name.
    pub name: String,

    /// Directory where imported images are stored.
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct RemoveImageArgs {
    /// Imported image name.
    pub name: String,

    /// Directory where imported images are stored.
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct GcImagesArgs {
    /// Directory where imported images are stored.
    #[arg(long, env = "PUMICE_IMAGES_DIR")]
    pub images_dir: Option<PathBuf>,
}

pub async fn execute(ctx: &CommandContext, args: ImageArgs) -> Result<ExitCode> {
    match args.action {
        ImageAction::Import(a) => run_import(ctx, a).await,
        ImageAction::Ls(a) => run_ls(ctx, a),
        ImageAction::Inspect(a) => run_inspect(ctx, a),
        ImageAction::Rm(a) => run_rm(ctx, a),
        ImageAction::Gc(a) => run_gc(ctx, a),
    }
}

async fn run_import(ctx: &CommandContext, args: ImportArgs) -> Result<ExitCode> {
    let name = args.name.unwrap_or_else(|| derive_image_name(&args.source));
    let opts = ImportOptions {
        source: args.source,
        name: name.clone(),
        images_dir: resolve_images_dir(args.images_dir.as_deref()),
        default_assets_dir: resolve_assets_dir(args.assets_dir.as_deref()),
        agent_bin: args.agent_bin,
        kernel_path: args.kernel,
        size_mib: args.size_mib,
        fs: args.fs,
        force: args.force,
    };

    let mut summary = tokio::task::spawn_blocking(move || import_oci_image(&opts))
        .await
        .context("OCI image import worker panicked")??;

    if args.warm {
        let cp_id = warm_capture_baseline(
            ctx,
            &summary.image_dir,
            &summary.name,
            &summary.oci_digest,
            args.vcpus.unwrap_or(0),
            args.mem_mib.unwrap_or(0),
            args.checkpoint_name,
        )
        .await?;
        summary.warm_checkpoint_id = Some(cp_id);
    }

    if ctx.json {
        print_json(&summary)?;
    } else {
        println!(
            "imported image '{}' ({}, {:.1} MiB, {} layer(s)) -> {}",
            summary.name,
            summary.rootfs_fs,
            summary.rootfs_size_bytes as f64 / (1024.0 * 1024.0),
            summary.layers.layer_count,
            summary.image_dir
        );
        if let Some(ref wd) = summary.working_dir {
            println!("  workdir:    {wd}");
        }
        println!("  env vars:   {}", summary.env_count);
        println!("  oci digest: {}", summary.oci_digest);
        println!(
            "  cas store:  {} (logical {}, unique {}, saved {}, {}/{} shared/unique blobs)",
            summary.cas.store_dir,
            format_bytes_human(summary.cas.logical_bytes),
            format_bytes_human(summary.cas.unique_stored_bytes),
            format_bytes_human(summary.cas.dedup_bytes_saved),
            summary.cas.shared_blob_count,
            summary.cas.unique_blob_count
        );
        if let Some(ref cp_id) = summary.warm_checkpoint_id {
            println!("  warm C0:    {cp_id}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn warm_capture_baseline(
    ctx: &CommandContext,
    image_dir: &str,
    image_name: &str,
    oci_digest: &str,
    vcpu_count: u32,
    mem_size_mib: u32,
    checkpoint_name: Option<String>,
) -> Result<String> {
    let mut client = connect_uds(&ctx.socket_path).await?;
    let mut sb_labels = HashMap::new();
    sb_labels.insert("pumice.cold".to_string(), "true".to_string());
    sb_labels.insert("pumice.image".to_string(), image_name.to_string());

    let created = client
        .create_sandbox(CreateSandboxRequest {
            name: format!("warm-{image_name}"),
            vcpu_count,
            mem_size_mib,
            env: HashMap::new(),
            labels: sb_labels,
            assets_dir: image_dir.to_string(),
            boot_timeout_ms: 0,
            network: None,
            workspace: None,
            ..Default::default()
        })
        .await
        .context("failed to boot imported image for --warm C0 capture")?
        .into_inner();
    let sandbox_id = created
        .sandbox
        .map(|s| s.id)
        .filter(|id| !id.is_empty())
        .context("pumiced returned empty sandbox ID during --warm capture")?;

    let mut cp_labels = HashMap::new();
    cp_labels.insert("pumice.baseline".to_string(), "c0".to_string());
    cp_labels.insert("pumice.image".to_string(), image_name.to_string());
    cp_labels.insert("pumice.oci_digest".to_string(), oci_digest.to_string());

    let cp_res = client
        .create_checkpoint(CreateCheckpointRequest {
            sandbox_id: sandbox_id.clone(),
            name: checkpoint_name.unwrap_or_else(|| format!("image-{image_name}")),
            labels: cp_labels,
        })
        .await;

    let _ = client
        .remove_sandbox(RemoveSandboxRequest {
            sandbox_id,
            force: true,
        })
        .await;

    let cp = cp_res
        .context("failed to capture warm C0 checkpoint for imported image")?
        .into_inner()
        .checkpoint
        .context("pumiced returned empty checkpoint metadata")?;
    Ok(cp.id)
}

fn run_ls(ctx: &CommandContext, args: ListImagesArgs) -> Result<ExitCode> {
    let images_dir = resolve_images_dir(args.images_dir.as_deref());
    let images = list_images(&images_dir)?;
    if ctx.json {
        print_json(&images)?;
    } else if images.is_empty() {
        println!("No imported images found in {}", images_dir.display());
    } else {
        println!(
            "{:<24} {:<7} {:<10} {:<12} {:<16} SOURCE",
            "NAME", "FS", "SIZE", "DEDUP SAVED", "WORKDIR"
        );
        for img in &images {
            let size = format!(
                "{:.1} MiB",
                img.rootfs_size_bytes as f64 / (1024.0 * 1024.0)
            );
            let saved = img
                .cas
                .as_ref()
                .map(|c| format_bytes_human(c.dedup_bytes_saved))
                .unwrap_or_else(|| "-".to_string());
            let wd = img.working_dir.as_deref().unwrap_or("/");
            let src = img.source_ref.as_deref().unwrap_or("-");
            println!(
                "{:<24} {:<7} {:<10} {:<12} {:<16} {}",
                img.name,
                img.rootfs_fs.as_str(),
                size,
                saved,
                wd,
                src
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_inspect(ctx: &CommandContext, args: InspectImageArgs) -> Result<ExitCode> {
    let images_dir = resolve_images_dir(args.images_dir.as_deref());
    let view = inspect_image(&images_dir, &args.name)?;
    if ctx.json {
        print_json(&view)?;
    } else {
        println!("Name:        {}", view.name);
        println!("Version:     {}", view.asset_version);
        println!("Directory:   {}", view.image_dir);
        println!("Rootfs FS:   {}", view.rootfs_fs);
        println!(
            "Rootfs Size: {:.1} MiB ({} bytes)",
            view.rootfs_size_bytes as f64 / (1024.0 * 1024.0),
            view.rootfs_size_bytes
        );
        println!("Rootfs SHA:  {}", view.rootfs_sha256);
        println!("Kernel SHA:  {}", view.kernel_sha256);
        if let Some(ref src) = view.image_config.source_ref {
            println!("Source:      {src}");
        }
        if let Some(ref digest) = view.image_config.oci_digest {
            println!("OCI Digest:  {digest}");
        }
        println!(
            "Workdir:     {}",
            view.image_config.working_dir.as_deref().unwrap_or("/")
        );
        if let Some(ref cas) = view.cas {
            println!("CAS Store:   {}", cas.store_dir);
            println!(
                "CAS Logical: {} ({} bytes)",
                format_bytes_human(cas.logical_bytes),
                cas.logical_bytes
            );
            println!(
                "CAS Unique:  {} ({} blobs)",
                format_bytes_human(cas.unique_stored_bytes),
                cas.unique_blob_count
            );
            println!(
                "CAS Shared:  {} blobs (saved {})",
                cas.shared_blob_count,
                format_bytes_human(cas.dedup_bytes_saved)
            );
        }
        if !view.image_config.env.is_empty() {
            println!("Env:");
            for (k, v) in &view.image_config.env {
                println!("  {k}={v}");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_rm(ctx: &CommandContext, args: RemoveImageArgs) -> Result<ExitCode> {
    let images_dir = resolve_images_dir(args.images_dir.as_deref());
    let removed_dir = remove_image(&images_dir, &args.name)?;
    if ctx.json {
        print_json(&serde_json::json!({
            "name": args.name,
            "image_dir": removed_dir.display().to_string(),
            "removed": true,
        }))?;
    } else {
        println!("removed image '{}' ({})", args.name, removed_dir.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn run_gc(ctx: &CommandContext, args: GcImagesArgs) -> Result<ExitCode> {
    let images_dir = resolve_images_dir(args.images_dir.as_deref());
    let report = gc_images(&images_dir)?;
    if ctx.json {
        print_json(&report)?;
    } else {
        println!(
            "image gc ({}): removed {} blob(s), reclaimed {}, remaining {} image(s) / {} blob(s)",
            report.cas_dir,
            report.removed_blobs,
            format_bytes_human(report.reclaimed_bytes),
            report.remaining_images,
            report.remaining_blobs
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

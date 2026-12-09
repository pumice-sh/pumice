//! Offline asset selection, superblock validation, and lightweight symlink view synthesis
//! for benchmarking `ext4` vs `erofs` RO DAX rootfs images without mutating `--assets-dir`.

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use pumice_cas::{
    DAX_BLOCK_SIZE_BYTES, PMEM_ALIGNMENT_BYTES, compute_sha256_hex, validate_erofs_dax_superblock,
};
use serde::Serialize;
use serde_json::{Map, Value, json};

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xe2, 0xe1, 0xf5, 0xe0];

/// ext4 on-disk superblock constants (`fs/ext4/ext4.h`).
const EXT4_SUPER_OFFSET: usize = 1024;
const EXT4_LOG_BLOCK_SIZE_OFFSET: usize = EXT4_SUPER_OFFSET + 0x18;
const EXT4_MAGIC_OFFSET: usize = EXT4_SUPER_OFFSET + 0x38;
const EXT4_SUPER_MAGIC_LE: [u8; 2] = [0x53, 0xef];

/// CLI rootfs selection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum RootfsFsArg {
    /// Auto-detect primary rootfs from `manifest.json` (or `--rootfs-path` superblock).
    Auto,
    /// Benchmark `rootfs.ext4` (or verify `--rootfs-path` is ext4).
    Ext4,
    /// Benchmark `rootfs.erofs` (or verify `--rootfs-path` is uncompressed chunked EROFS DAX).
    Erofs,
    /// Benchmark both `rootfs.ext4` and `rootfs.erofs` sequentially and print a comparison table.
    Both,
}

/// Concrete rootfs filesystem type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RootfsFs {
    Ext4,
    Erofs,
}

impl RootfsFs {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }

    pub(crate) const fn default_filename(self) -> &'static str {
        match self {
            Self::Ext4 => "rootfs.ext4",
            Self::Erofs => "rootfs.erofs",
        }
    }
}

impl fmt::Display for RootfsFs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target selection for a single benchmark suite invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SingleRootfsSelection {
    Auto,
    Specific(RootfsFs),
}

/// Resolved assets directory and verified rootfs metadata for a single `pumiced` run.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedAssets {
    pub daemon_assets_dir: PathBuf,
    pub rootfs_fs: RootfsFs,
    pub rootfs_path: PathBuf,
    pub rootfs_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct HostEnv {
    pub arch: String,
    pub kernel_release: String,
    pub cpu_model: String,
    pub logical_cpus: usize,
    pub kvm_halt_poll_ns: Option<u64>,
    pub seccomp: String,
}

/// Collect static host platform metadata for benchmark reproducibility reports.
pub(crate) fn collect_host_env() -> HostEnv {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());

    let cpu_model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                let (key, val) = line.split_once(':')?;
                let key = key.trim();
                if key == "model name" || key == "Processor" || key == "Hardware" {
                    let v = val.trim();
                    if !v.is_empty() {
                        return Some(v.to_owned());
                    }
                }
                None
            })
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let logical_cpus = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);

    let kvm_halt_poll_ns = fs::read_to_string("/sys/module/kvm/parameters/halt_poll_ns")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());

    HostEnv {
        arch: std::env::consts::ARCH.to_owned(),
        kernel_release,
        cpu_model,
        logical_cpus,
        kvm_halt_poll_ns,
        seccomp: "default-musl".to_owned(),
    }
}

/// Read `/proc/loadavg` as a trimmed single-line string for benchmark reports.
pub(crate) fn read_host_loadavg() -> String {
    fs::read_to_string("/proc/loadavg")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unavailable".to_owned())
}

/// Parse the 1-minute load average from a `/proc/loadavg` string.
pub(crate) fn parse_loadavg_1m(raw: &str) -> Option<f64> {
    raw.split_whitespace().next()?.parse::<f64>().ok()
}

/// Return true when the host exhibited material CPU contention (`loadavg_1m >= 2.0` or `>= 25%`
/// of `logical_cpus`) at the start or end of a benchmark run.
pub(crate) fn is_host_contended(start: &str, end: &str, logical_cpus: usize) -> bool {
    let threshold = ((logical_cpus.max(1) as f64) * 0.25).max(2.0);
    [start, end]
        .into_iter()
        .filter_map(parse_loadavg_1m)
        .any(|load| load >= threshold)
}

/// Validate 2 MiB alignment and superblock invariants, returning `(RootfsFs, size_bytes)`.
pub(crate) fn inspect_rootfs_image(path: &Path) -> Result<(RootfsFs, u64)> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat rootfs image {}", path.display()))?;
    if !meta.is_file() {
        bail!("rootfs path is not a regular file: {}", path.display());
    }
    let size_bytes = meta.len();
    if size_bytes == 0 || !size_bytes.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "rootfs image {} size ({size_bytes} bytes) must be a non-zero multiple of 2 MiB \
             ({PMEM_ALIGNMENT_BYTES})",
            path.display()
        );
    }

    let mut header = [0u8; 2048];
    let mut file = File::open(path)
        .with_context(|| format!("failed to open rootfs image {}", path.display()))?;
    file.read_exact(&mut header)
        .with_context(|| format!("failed to read superblock from {}", path.display()))?;

    if header[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4] == EROFS_SUPER_MAGIC_LE {
        let verified_size = validate_erofs_dax_superblock(path)?;
        return Ok((RootfsFs::Erofs, verified_size));
    }

    if header[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2] == EXT4_SUPER_MAGIC_LE {
        let log_block_size = u32::from_le_bytes([
            header[EXT4_LOG_BLOCK_SIZE_OFFSET],
            header[EXT4_LOG_BLOCK_SIZE_OFFSET + 1],
            header[EXT4_LOG_BLOCK_SIZE_OFFSET + 2],
            header[EXT4_LOG_BLOCK_SIZE_OFFSET + 3],
        ]);
        if log_block_size >= 20 {
            bail!(
                "invalid ext4 s_log_block_size={log_block_size} in {}",
                path.display()
            );
        }
        let block_size = 1024u32 << log_block_size;
        if block_size != DAX_BLOCK_SIZE_BYTES {
            bail!(
                "ext4 rootfs {} block size is {block_size}B, expected {DAX_BLOCK_SIZE_BYTES}B for \
                 FS_DAX",
                path.display()
            );
        }
        return Ok((RootfsFs::Ext4, size_bytes));
    }

    bail!(
        "unrecognized rootfs superblock in {} (expected 4 KiB DAX ext4 or uncompressed chunked \
         EROFS)",
        path.display()
    );
}

/// Fail fast if the kernel config is present in `assets_dir` and lacks required EROFS DAX symbols.
pub(crate) fn verify_kernel_config_for_fs(
    assets_dir: &Path,
    config_name: &str,
    fs: RootfsFs,
) -> Result<()> {
    if fs != RootfsFs::Erofs {
        return Ok(());
    }
    let cfg_path = assets_dir.join(config_name);
    if !cfg_path.exists() {
        return Ok(());
    }
    let cfg = fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed to read {}", cfg_path.display()))?;
    for required in ["CONFIG_EROFS_FS=y", "CONFIG_FS_DAX=y"] {
        if !cfg.lines().any(|line| line.trim() == required) {
            bail!(
                "kernel config {} is missing {required}; rebuild vmlinux with \
                 tools/pumice-assets/build-assets.sh before benchmarking EROFS",
                cfg_path.display()
            );
        }
    }
    Ok(())
}

struct SynthesizedViewPlan {
    manifest: Value,
    vmlinux_name: String,
    vmlinux_src: PathBuf,
    config_name: String,
    config_src: Option<PathBuf>,
    target_rootfs_name: String,
    expected_sha256: String,
    expected_size: u64,
    preserved_chunk_size: Option<u64>,
}

struct PlannedAssets {
    rootfs_fs: RootfsFs,
    rootfs_path: PathBuf,
    rootfs_size_bytes: u64,
    view: Option<SynthesizedViewPlan>,
}

/// Validate that `assets_dir` + `selection` + `explicit_rootfs` can be resolved cleanly without
/// creating any temporary files (used to fail fast before multi-suite `--rootfs-fs both` runs).
pub(crate) fn validate_assets_selection(
    assets_dir: &Path,
    selection: SingleRootfsSelection,
    explicit_rootfs: Option<&Path>,
) -> Result<()> {
    plan_assets_view(assets_dir, selection, explicit_rootfs).map(|_| ())
}

/// Resolve the requested rootfs against `assets_dir`, synthesizing a read-only symlink view
/// in `view_dir` whenever the selected rootfs differs from `manifest.json`'s primary entry.
pub(crate) fn prepare_assets_view(
    assets_dir: &Path,
    selection: SingleRootfsSelection,
    explicit_rootfs: Option<&Path>,
    view_dir: &Path,
) -> Result<ResolvedAssets> {
    let planned = plan_assets_view(assets_dir, selection, explicit_rootfs)?;
    let Some(mut view) = planned.view else {
        return Ok(ResolvedAssets {
            daemon_assets_dir: assets_dir.to_path_buf(),
            rootfs_fs: planned.rootfs_fs,
            rootfs_path: planned.rootfs_path,
            rootfs_size_bytes: planned.rootfs_size_bytes,
        });
    };

    fs::create_dir_all(view_dir)
        .with_context(|| format!("failed to create assets view {}", view_dir.display()))?;

    symlink(&view.vmlinux_src, view_dir.join(&view.vmlinux_name)).with_context(|| {
        format!(
            "failed to symlink {} into {}",
            view.vmlinux_src.display(),
            view_dir.display()
        )
    })?;

    if let Some(config_src) = &view.config_src {
        symlink(config_src, view_dir.join(&view.config_name)).with_context(|| {
            format!(
                "failed to symlink {} into {}",
                config_src.display(),
                view_dir.display()
            )
        })?;
    }

    symlink(
        &planned.rootfs_path,
        view_dir.join(&view.target_rootfs_name),
    )
    .with_context(|| {
        format!(
            "failed to symlink {} into {}",
            planned.rootfs_path.display(),
            view_dir.display()
        )
    })?;

    let mut rootfs_obj = Map::new();
    rootfs_obj.insert("filename".to_owned(), json!(view.target_rootfs_name));
    rootfs_obj.insert("fs_type".to_owned(), json!(planned.rootfs_fs.as_str()));
    rootfs_obj.insert("size_bytes".to_owned(), json!(view.expected_size));
    rootfs_obj.insert("block_size".to_owned(), json!(DAX_BLOCK_SIZE_BYTES));
    if let Some(chunk_size) = view.preserved_chunk_size.or_else(|| {
        (planned.rootfs_fs == RootfsFs::Erofs).then_some(u64::from(DAX_BLOCK_SIZE_BYTES))
    }) {
        rootfs_obj.insert("chunk_size".to_owned(), json!(chunk_size));
    }
    rootfs_obj.insert("aligned_2mib".to_owned(), json!(true));
    rootfs_obj.insert("dax_compatible".to_owned(), json!(true));
    rootfs_obj.insert("sha256".to_owned(), json!(view.expected_sha256));

    let root_obj = view
        .manifest
        .as_object_mut()
        .context("manifest root is not an object")?;
    let assets_entry = root_obj
        .entry("assets".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let assets_obj = assets_entry
        .as_object_mut()
        .context("manifest.assets is not an object")?;
    assets_obj.insert("rootfs".to_owned(), Value::Object(rootfs_obj));

    let sha_entry = root_obj
        .entry("sha256".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let sha_obj = sha_entry
        .as_object_mut()
        .context("manifest.sha256 is not an object")?;
    sha_obj.insert(view.target_rootfs_name, json!(view.expected_sha256));

    let out_manifest = view_dir.join("manifest.json");
    let rendered = serde_json::to_vec_pretty(&view.manifest)?;
    fs::write(&out_manifest, rendered)
        .with_context(|| format!("failed to write {}", out_manifest.display()))?;

    Ok(ResolvedAssets {
        daemon_assets_dir: view_dir.to_path_buf(),
        rootfs_fs: planned.rootfs_fs,
        rootfs_path: planned.rootfs_path,
        rootfs_size_bytes: planned.rootfs_size_bytes,
    })
}

fn plan_assets_view(
    assets_dir: &Path,
    selection: SingleRootfsSelection,
    explicit_rootfs: Option<&Path>,
) -> Result<PlannedAssets> {
    let manifest_path = assets_dir.join("manifest.json");
    let raw_manifest = fs::read(&manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    let manifest: Value = serde_json::from_slice(&raw_manifest)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;
    if !manifest.is_object() {
        bail!("manifest {} must be a JSON object", manifest_path.display());
    }

    let vmlinux_name = manifest_asset_filename(&manifest, "vmlinux")
        .unwrap_or("vmlinux")
        .to_owned();
    let config_name = manifest_asset_filename(&manifest, "kernel_config")
        .unwrap_or("vmlinux.config")
        .to_owned();
    let primary_rootfs_name = manifest_asset_filename(&manifest, "rootfs")
        .unwrap_or("rootfs.ext4")
        .to_owned();
    let primary_path = assets_dir.join(&primary_rootfs_name);

    let chosen_path = match explicit_rootfs {
        Some(path) => fs::canonicalize(path)
            .with_context(|| format!("failed to canonicalize --rootfs-path {}", path.display()))?,
        None => {
            let candidate_name = select_manifest_rootfs_filename(
                assets_dir,
                &manifest,
                &primary_rootfs_name,
                selection,
            );
            let candidate = assets_dir.join(candidate_name);
            if !candidate.exists() {
                bail!(
                    "requested rootfs {} does not exist in {} (build with \
                     `tools/pumice-assets/build-assets.sh --rootfs-fs both`)",
                    candidate_name,
                    assets_dir.display()
                );
            }
            fs::canonicalize(&candidate)
                .with_context(|| format!("failed to canonicalize {}", candidate.display()))?
        }
    };

    let (detected_fs, rootfs_size_bytes) = inspect_rootfs_image(&chosen_path)?;
    if let SingleRootfsSelection::Specific(expected) = selection
        && detected_fs != expected
    {
        bail!(
            "selected --rootfs-fs {expected}, but {} is {detected_fs}",
            chosen_path.display()
        );
    }

    verify_kernel_config_for_fs(assets_dir, &config_name, detected_fs)?;

    let vmlinux_src = fs::canonicalize(assets_dir.join(&vmlinux_name)).with_context(|| {
        format!(
            "missing kernel {} in {}",
            vmlinux_name,
            assets_dir.display()
        )
    })?;

    if primary_path.exists()
        && let Ok(primary_canonical) = fs::canonicalize(&primary_path)
        && primary_canonical == chosen_path
    {
        return Ok(PlannedAssets {
            rootfs_fs: detected_fs,
            rootfs_path: chosen_path,
            rootfs_size_bytes,
            view: None,
        });
    }

    let config_src = {
        let candidate = assets_dir.join(&config_name);
        if candidate.exists() {
            fs::canonicalize(&candidate).ok()
        } else {
            None
        }
    };

    let target_rootfs_name = chosen_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            !n.is_empty() && *n != "manifest.json" && *n != vmlinux_name && *n != config_name
        })
        .unwrap_or_else(|| detected_fs.default_filename())
        .to_owned();

    let (expected_sha256, expected_size, preserved_chunk_size) = resolve_expected_rootfs_digest(
        assets_dir,
        &manifest,
        &chosen_path,
        &target_rootfs_name,
        rootfs_size_bytes,
        explicit_rootfs.is_some(),
    )?;

    Ok(PlannedAssets {
        rootfs_fs: detected_fs,
        rootfs_path: chosen_path,
        rootfs_size_bytes,
        view: Some(SynthesizedViewPlan {
            manifest,
            vmlinux_name,
            vmlinux_src,
            config_name,
            config_src,
            target_rootfs_name,
            expected_sha256,
            expected_size,
            preserved_chunk_size,
        }),
    })
}

fn select_manifest_rootfs_filename<'a>(
    assets_dir: &Path,
    manifest: &'a Value,
    primary_rootfs_name: &'a str,
    selection: SingleRootfsSelection,
) -> &'a str {
    let SingleRootfsSelection::Specific(target_fs) = selection else {
        return primary_rootfs_name;
    };

    let primary_matches = match manifest_asset_fs_type(manifest, "rootfs") {
        Some(fs) => fs == target_fs,
        None => {
            let suffix_match = match target_fs {
                RootfsFs::Ext4 => primary_rootfs_name.ends_with(".ext4"),
                RootfsFs::Erofs => primary_rootfs_name.ends_with(".erofs"),
            };
            suffix_match
                || inspect_rootfs_image(&assets_dir.join(primary_rootfs_name))
                    .is_ok_and(|(fs, _)| fs == target_fs)
        }
    };
    if primary_matches {
        return primary_rootfs_name;
    }

    let secondary_key = match target_fs {
        RootfsFs::Ext4 => "rootfs_ext4",
        RootfsFs::Erofs => "rootfs_erofs",
    };
    manifest_asset_filename(manifest, secondary_key).unwrap_or_else(|| target_fs.default_filename())
}

fn manifest_asset_filename<'a>(manifest: &'a Value, key: &str) -> Option<&'a str> {
    manifest.get("assets")?.get(key)?.get("filename")?.as_str()
}

fn manifest_asset_fs_type(manifest: &Value, key: &str) -> Option<RootfsFs> {
    match manifest.get("assets")?.get(key)?.get("fs_type")?.as_str()? {
        "ext4" => Some(RootfsFs::Ext4),
        "erofs" => Some(RootfsFs::Erofs),
        _ => None,
    }
}

fn resolve_expected_rootfs_digest(
    assets_dir: &Path,
    manifest: &Value,
    chosen_canonical: &Path,
    target_name: &str,
    actual_size: u64,
    allow_compute_digest: bool,
) -> Result<(String, u64, Option<u64>)> {
    for asset_key in ["rootfs", "rootfs_erofs", "rootfs_ext4"] {
        if let Some(entry) = manifest.get("assets").and_then(|a| a.get(asset_key))
            && let Some(filename) = entry.get("filename").and_then(Value::as_str)
            && let Ok(candidate_canonical) = fs::canonicalize(assets_dir.join(filename))
            && candidate_canonical == chosen_canonical
            && let Some(sha) = entry.get("sha256").and_then(Value::as_str).or_else(|| {
                manifest
                    .get("sha256")
                    .and_then(|m| m.get(filename))
                    .and_then(Value::as_str)
            })
        {
            let size = entry
                .get("size_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(actual_size);
            let chunk = entry.get("chunk_size").and_then(Value::as_u64);
            return Ok((sha.to_owned(), size, chunk));
        }
    }

    if let Ok(in_assets_canonical) = fs::canonicalize(assets_dir.join(target_name))
        && in_assets_canonical == chosen_canonical
        && let Some(sha) = manifest
            .get("sha256")
            .and_then(|m| m.get(target_name))
            .and_then(Value::as_str)
    {
        return Ok((sha.to_owned(), actual_size, None));
    }

    if !allow_compute_digest {
        bail!(
            "manifest.json in {} has no SHA-256 entry for {target_name}; rebuild assets or pass \
             --rootfs-path explicitly to benchmark an untracked image",
            assets_dir.display()
        );
    }

    let computed = compute_sha256_hex(chosen_canonical)
        .with_context(|| format!("failed computing sha256 for {}", chosen_canonical.display()))?;
    Ok((computed, actual_size, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EROFS_BLKSZBITS_OFFSET: usize = EROFS_SUPER_OFFSET + 12;
    const EROFS_FEATURE_INCOMPAT_OFFSET: usize = EROFS_SUPER_OFFSET + 80;
    const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x04;

    fn write_ext4_fixture(path: &Path, size_bytes: u64, log_block_size: u32) {
        let mut buf = vec![0u8; usize::try_from(size_bytes).expect("fixture size fits usize")];
        buf[EXT4_LOG_BLOCK_SIZE_OFFSET..EXT4_LOG_BLOCK_SIZE_OFFSET + 4]
            .copy_from_slice(&log_block_size.to_le_bytes());
        buf[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].copy_from_slice(&EXT4_SUPER_MAGIC_LE);
        fs::write(path, buf).expect("write ext4 fixture");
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
    fn inspect_rootfs_image_detects_valid_ext4_and_erofs() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ext4 = tmp.path().join("rootfs.ext4");
        let erofs = tmp.path().join("rootfs.erofs");

        write_ext4_fixture(&ext4, PMEM_ALIGNMENT_BYTES, 2); // 1024 << 2 = 4096
        write_erofs_fixture(
            &erofs,
            PMEM_ALIGNMENT_BYTES,
            12, // 1 << 12 = 4096
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );

        assert_eq!(
            inspect_rootfs_image(&ext4).expect("valid ext4"),
            (RootfsFs::Ext4, PMEM_ALIGNMENT_BYTES)
        );
        assert_eq!(
            inspect_rootfs_image(&erofs).expect("valid erofs"),
            (RootfsFs::Erofs, PMEM_ALIGNMENT_BYTES)
        );
    }

    #[test]
    fn inspect_rootfs_image_rejects_unaligned_and_invalid_dax_headers() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let unaligned = tmp.path().join("unaligned.erofs");
        write_erofs_fixture(&unaligned, 4096, 12, EROFS_FEATURE_INCOMPAT_CHUNKED_FILE);
        assert!(
            inspect_rootfs_image(&unaligned)
                .expect_err("must reject unaligned image")
                .to_string()
                .contains("2 MiB")
        );

        let wrong_blk_erofs = tmp.path().join("blk1k.erofs");
        write_erofs_fixture(
            &wrong_blk_erofs,
            PMEM_ALIGNMENT_BYTES,
            10,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        assert!(
            inspect_rootfs_image(&wrong_blk_erofs)
                .expect_err("must reject non-4KiB EROFS")
                .to_string()
                .contains("FS_DAX")
        );

        let no_chunked = tmp.path().join("nochunk.erofs");
        write_erofs_fixture(&no_chunked, PMEM_ALIGNMENT_BYTES, 12, 0);
        assert!(
            inspect_rootfs_image(&no_chunked)
                .expect_err("must reject non-chunked EROFS")
                .to_string()
                .contains("CHUNKED_FILE")
        );

        for bad_flag in [0x02u32, 0x08, 0x10, 0x20, 0x40] {
            let compressed = tmp.path().join(format!("compressed-{bad_flag:x}.erofs"));
            write_erofs_fixture(
                &compressed,
                PMEM_ALIGNMENT_BYTES,
                12,
                EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | bad_flag,
            );
            assert!(
                inspect_rootfs_image(&compressed)
                    .expect_err("must reject compressed EROFS")
                    .to_string()
                    .contains("compression")
            );
        }

        let wrong_blk_ext4 = tmp.path().join("blk1k.ext4");
        write_ext4_fixture(&wrong_blk_ext4, PMEM_ALIGNMENT_BYTES, 0);
        assert!(
            inspect_rootfs_image(&wrong_blk_ext4)
                .expect_err("must reject non-4KiB ext4")
                .to_string()
                .contains("FS_DAX")
        );

        let unknown = tmp.path().join("unknown.img");
        fs::write(
            &unknown,
            vec![0u8; usize::try_from(PMEM_ALIGNMENT_BYTES).expect("2 MiB fits usize")],
        )
        .expect("write unknown");
        assert!(
            inspect_rootfs_image(&unknown)
                .expect_err("must reject unknown superblock")
                .to_string()
                .contains("unrecognized")
        );
    }

    #[test]
    fn prepare_assets_view_selects_ext4_directly_and_synthesizes_erofs_view() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let assets = tmp.path().join("assets");
        fs::create_dir_all(&assets).expect("mkdir assets");

        fs::write(assets.join("vmlinux"), b"fake-vmlinux").expect("write vmlinux");
        fs::write(
            assets.join("vmlinux.config"),
            "CONFIG_FS_DAX=y\nCONFIG_EROFS_FS=y\n",
        )
        .expect("write config");
        write_ext4_fixture(&assets.join("rootfs.ext4"), PMEM_ALIGNMENT_BYTES, 2);
        write_erofs_fixture(
            &assets.join("rootfs.erofs"),
            PMEM_ALIGNMENT_BYTES,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );

        let manifest = json!({
            "schema_version": 1,
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro rootflags=dax",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 12, "sha256": "aaa" },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": PMEM_ALIGNMENT_BYTES, "sha256": "ext4-expected-sha" },
                "rootfs_erofs": { "filename": "rootfs.erofs", "size_bytes": PMEM_ALIGNMENT_BYTES, "chunk_size": 4096, "sha256": "erofs-expected-sha" }
            },
            "sha256": {
                "vmlinux": "aaa",
                "rootfs.ext4": "ext4-expected-sha",
                "rootfs.erofs": "erofs-expected-sha"
            }
        });
        fs::write(
            assets.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");

        let view_auto = tmp.path().join("view-auto");
        let resolved_auto =
            prepare_assets_view(&assets, SingleRootfsSelection::Auto, None, &view_auto)
                .expect("auto view");
        assert_eq!(resolved_auto.daemon_assets_dir, assets);
        assert_eq!(resolved_auto.rootfs_fs, RootfsFs::Ext4);
        assert!(!view_auto.exists());

        let view_erofs = tmp.path().join("view-erofs");
        let resolved_erofs = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Erofs),
            None,
            &view_erofs,
        )
        .expect("erofs view");
        assert_eq!(resolved_erofs.daemon_assets_dir, view_erofs);
        assert_eq!(resolved_erofs.rootfs_fs, RootfsFs::Erofs);
        assert!(view_erofs.join("vmlinux").exists());
        assert!(view_erofs.join("rootfs.erofs").exists());

        let view_manifest: Value = serde_json::from_slice(
            &fs::read(view_erofs.join("manifest.json")).expect("read view manifest"),
        )
        .expect("parse view manifest");
        assert_eq!(
            view_manifest["assets"]["rootfs"]["filename"].as_str(),
            Some("rootfs.erofs")
        );
        assert_eq!(
            view_manifest["assets"]["rootfs"]["sha256"].as_str(),
            Some("erofs-expected-sha")
        );
        assert_eq!(
            view_manifest["sha256"]["rootfs.erofs"].as_str(),
            Some("erofs-expected-sha")
        );
    }

    #[test]
    fn prepare_assets_view_rejects_pre_erofs_kernel_and_mismatched_explicit_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let assets = tmp.path().join("assets");
        fs::create_dir_all(&assets).expect("mkdir assets");

        fs::write(assets.join("vmlinux"), b"fake-vmlinux").expect("write vmlinux");
        fs::write(
            assets.join("vmlinux.config"),
            "CONFIG_FS_DAX=y\n# CONFIG_EROFS_FS is not set\n",
        )
        .expect("write config");
        write_ext4_fixture(&assets.join("rootfs.ext4"), PMEM_ALIGNMENT_BYTES, 2);
        let external_erofs = tmp.path().join("custom.erofs");
        write_erofs_fixture(
            &external_erofs,
            PMEM_ALIGNMENT_BYTES,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );

        let manifest = json!({
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 12, "sha256": "aaa" },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": PMEM_ALIGNMENT_BYTES, "sha256": "bbb" }
            }
        });
        fs::write(
            assets.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");

        let err = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Auto,
            Some(&external_erofs),
            &tmp.path().join("view1"),
        )
        .expect_err("must reject pre-EROFS kernel config");
        assert!(err.to_string().contains("CONFIG_EROFS_FS=y"));

        fs::write(
            assets.join("vmlinux.config"),
            "CONFIG_FS_DAX=y\nCONFIG_EROFS_FS=y\n",
        )
        .expect("update config");
        let err2 = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Ext4),
            Some(&external_erofs),
            &tmp.path().join("view2"),
        )
        .expect_err("must reject mismatched --rootfs-fs");
        assert!(err2.to_string().contains("selected --rootfs-fs ext4"));

        let view3 = tmp.path().join("view3");
        let resolved = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Erofs),
            Some(&external_erofs),
            &view3,
        )
        .expect("external erofs view");
        assert_eq!(resolved.rootfs_fs, RootfsFs::Erofs);
        let view_manifest: Value = serde_json::from_slice(
            &fs::read(view3.join("manifest.json")).expect("read view3 manifest"),
        )
        .expect("parse view3 manifest");
        let expected_sha = compute_sha256_hex(&external_erofs).expect("sha");
        assert_eq!(
            view_manifest["assets"]["rootfs"]["sha256"].as_str(),
            Some(expected_sha.as_str())
        );
    }

    #[test]
    fn prepare_assets_view_handles_custom_filenames_and_rejects_untracked_manifest_entry() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let assets = tmp.path().join("assets");
        fs::create_dir_all(&assets).expect("mkdir assets");

        fs::write(assets.join("vmlinux"), b"fake-vmlinux").expect("write vmlinux");
        fs::write(
            assets.join("custom.config"),
            "CONFIG_FS_DAX=y\nCONFIG_EROFS_FS=y\n",
        )
        .expect("write custom config");
        write_erofs_fixture(
            &assets.join("base.img"),
            PMEM_ALIGNMENT_BYTES,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        write_ext4_fixture(&assets.join("alt-ext4.img"), PMEM_ALIGNMENT_BYTES, 2);

        let manifest = json!({
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 12, "sha256": "aaa" },
                "kernel_config": { "filename": "custom.config", "size_bytes": 34, "sha256": "ccc" },
                "rootfs": { "filename": "base.img", "fs_type": "erofs", "size_bytes": PMEM_ALIGNMENT_BYTES, "sha256": "erofs-sha" },
                "rootfs_ext4": { "filename": "alt-ext4.img", "fs_type": "ext4", "size_bytes": PMEM_ALIGNMENT_BYTES, "sha256": "ext4-sha" }
            }
        });
        fs::write(
            assets.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");

        let view_erofs = tmp.path().join("view-erofs");
        let resolved_erofs = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Erofs),
            None,
            &view_erofs,
        )
        .expect("primary erofs custom filename");
        assert_eq!(resolved_erofs.daemon_assets_dir, assets);
        assert_eq!(resolved_erofs.rootfs_fs, RootfsFs::Erofs);

        let view_ext4 = tmp.path().join("view-ext4");
        let resolved_ext4 = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Ext4),
            None,
            &view_ext4,
        )
        .expect("secondary ext4 custom filename");
        assert_eq!(resolved_ext4.daemon_assets_dir, view_ext4);
        assert_eq!(resolved_ext4.rootfs_fs, RootfsFs::Ext4);
        assert!(view_ext4.join("custom.config").exists());
        assert!(view_ext4.join("alt-ext4.img").exists());

        let colliding_dir = tmp.path().join("colliding");
        fs::create_dir_all(&colliding_dir).expect("mkdir colliding");
        let colliding_path = colliding_dir.join("custom.config");
        write_ext4_fixture(&colliding_path, PMEM_ALIGNMENT_BYTES, 2);
        let view_collide = tmp.path().join("view-collide");
        let resolved_collide = prepare_assets_view(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Ext4),
            Some(&colliding_path),
            &view_collide,
        )
        .expect("colliding filename avoided");
        assert_eq!(resolved_collide.rootfs_fs, RootfsFs::Ext4);
        assert!(view_collide.join("rootfs.ext4").exists());
        assert!(view_collide.join("custom.config").exists());

        let untracked_manifest = json!({
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 12, "sha256": "aaa" },
                "kernel_config": { "filename": "custom.config" },
                "rootfs": { "filename": "base.img", "fs_type": "erofs", "size_bytes": PMEM_ALIGNMENT_BYTES, "sha256": "erofs-sha" },
                "rootfs_ext4": { "filename": "alt-ext4.img", "fs_type": "ext4" }
            }
        });
        fs::write(
            assets.join("manifest.json"),
            serde_json::to_vec_pretty(&untracked_manifest).expect("serialize untracked"),
        )
        .expect("write untracked manifest");
        let err = validate_assets_selection(
            &assets,
            SingleRootfsSelection::Specific(RootfsFs::Ext4),
            None,
        )
        .expect_err("must reject untracked asset without manifest sha256");
        assert!(err.to_string().contains("no SHA-256 entry"));
    }

    #[test]
    fn host_loadavg_and_contention_detection_work() {
        assert_eq!(parse_loadavg_1m("0.42 0.31 0.25 1/512 9981"), Some(0.42));
        assert_eq!(parse_loadavg_1m("unavailable"), None);

        assert!(!is_host_contended("0.50 0.40 0.30", "1.20 0.80 0.60", 16));
        assert!(is_host_contended("0.50 0.40 0.30", "4.10 3.00 2.00", 16));

        assert!(!is_host_contended("1.90 1.50 1.00", "1.80 1.50 1.00", 4));
        assert!(is_host_contended("2.05 1.50 1.00", "1.80 1.50 1.00", 4));
    }
}

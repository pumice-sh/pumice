//! Host KVM capability probing and offline asset manifest verification.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cgroup::{CgroupDiagnostics, probe_cgroup_diagnostics};

/// Required 2 MiB alignment for `virtio-pmem` RO DAX rootfs images.
pub const PMEM_ALIGNMENT_BYTES: u64 = 2 * 1024 * 1024;
/// Required 4 KiB filesystem block size for `FS_DAX` on x86_64 (`PAGE_SIZE`).
pub const DAX_BLOCK_SIZE_BYTES: u32 = 4096;

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xe2, 0xe1, 0xf5, 0xe0];
#[cfg(test)]
const EROFS_BLKSZBITS_OFFSET: usize = EROFS_SUPER_OFFSET + 12;
#[cfg(test)]
const EROFS_FEATURE_INCOMPAT_OFFSET: usize = EROFS_SUPER_OFFSET + 80;
#[cfg(test)]
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x04;

const EXT4_SUPER_OFFSET: usize = 1024;
const EXT4_MAGIC_OFFSET: usize = EXT4_SUPER_OFFSET + 0x38;
const EXT4_SUPER_MAGIC_LE: [u8; 2] = [0x53, 0xef];

static PROCESS_ROOTFS_FS_MODE: AtomicU8 = AtomicU8::new(0);

/// CLI/daemon rootfs filesystem selection mode (`auto`, `ext4`, or `erofs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum RootfsFsMode {
    /// Auto-detect rootfs from `manifest.json` (`assets.rootfs`, falling back to `rootfs.erofs`
    /// if no ext4 rootfs is configured).
    #[default]
    Auto,
    /// Require an `ext4` DAX rootfs (`assets.rootfs` if ext4, else `assets.rootfs_ext4`).
    Ext4,
    /// Require an `erofs` DAX rootfs (`assets.rootfs` if erofs, else `assets.rootfs_erofs`).
    Erofs,
}

impl RootfsFsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }
}

impl fmt::Display for RootfsFsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete rootfs filesystem type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootfsFs {
    Ext4,
    Erofs,
}

impl RootfsFs {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Erofs => "erofs",
        }
    }

    #[must_use]
    pub const fn default_filename(self) -> &'static str {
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

/// Set the process-wide default [`RootfsFsMode`] configured for `pumiced`.
pub fn set_default_rootfs_fs(mode: RootfsFsMode) {
    let raw = match mode {
        RootfsFsMode::Auto => 0,
        RootfsFsMode::Ext4 => 1,
        RootfsFsMode::Erofs => 2,
    };
    PROCESS_ROOTFS_FS_MODE.store(raw, Ordering::Release);
}

/// Return the process-wide default [`RootfsFsMode`] (defaults to [`RootfsFsMode::Auto`]).
#[must_use]
pub fn default_rootfs_fs() -> RootfsFsMode {
    match PROCESS_ROOTFS_FS_MODE.load(Ordering::Acquire) {
        1 => RootfsFsMode::Ext4,
        2 => RootfsFsMode::Erofs,
        _ => RootfsFsMode::Auto,
    }
}

/// Default kernel command line if absent from `manifest.json`.
#[cfg(target_arch = "aarch64")]
pub const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyAMA0 panic=1 pci=off root=/dev/pmem0 \
                                          ro rootflags=dax init=/sbin/pumice-agent quiet \
                                          cryptomgr.notests=1";

/// Default kernel command line if absent from `manifest.json`.
#[cfg(not(target_arch = "aarch64"))]
pub const DEFAULT_KERNEL_CMDLINE: &str = "console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 \
                                          ro rootflags=dax init=/sbin/pumice-agent quiet \
                                          cryptomgr.notests=1";

const KVM_GET_API_VERSION_IOCTL: libc::Ioctl = 0xAE00;
const KVM_CREATE_VM_IOCTL: libc::Ioctl = 0xAE01;

/// Optional OCI image metadata baked into `manifest.json` by `pumice image import`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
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

/// Parsed offline asset manifest (`manifest.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct AssetManifest {
    #[serde(default)]
    pub asset_version: Option<String>,
    #[serde(default)]
    pub kernel_cmdline: Option<String>,
    #[serde(default)]
    pub agent_embedded: Option<bool>,
    #[serde(default)]
    pub image_config: Option<ImageConfigManifest>,
    #[serde(default)]
    pub assets: Option<ManifestAssets>,
    #[serde(default)]
    pub sha256: BTreeMap<String, String>,
}

/// Structured file metadata inside `manifest.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestAssets {
    #[serde(default)]
    pub vmlinux: Option<ManifestFileEntry>,
    #[serde(default)]
    pub kernel_config: Option<ManifestFileEntry>,
    #[serde(default)]
    pub rootfs: Option<ManifestFileEntry>,
    #[serde(default)]
    pub rootfs_ext4: Option<ManifestFileEntry>,
    #[serde(default)]
    pub rootfs_erofs: Option<ManifestFileEntry>,
}

/// Single asset entry inside `manifest.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ManifestFileEntry {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub fs_type: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub block_size: Option<u64>,
    #[serde(default)]
    pub chunk_size: Option<u64>,
    #[serde(default)]
    pub aligned_2mib: Option<bool>,
    #[serde(default)]
    pub dax_compatible: Option<bool>,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Verified offline base image paths, kernel cmdline, and content digest.
#[derive(Debug, Clone)]
pub struct VerifiedAssets {
    pub assets_dir: PathBuf,
    pub asset_version: String,
    pub kernel_path: PathBuf,
    pub rootfs_path: PathBuf,
    pub kernel_cmdline: String,
    /// Stable hex SHA-256 over the manifest/asset digests, used to key cached `C0` baselines.
    pub manifest_digest: String,
    /// Default environment variables baked from OCI image metadata (`manifest.json`).
    pub default_env: HashMap<String, String>,
    /// Default working directory baked from OCI image metadata (`manifest.json`).
    pub default_cwd: Option<String>,
}

/// Snapshot of host KVM, cgroup v2 governance, and asset readiness exposed by `GetCapabilities`.
#[derive(Debug, Clone)]
pub struct HostStatus {
    pub kvm_available: bool,
    pub kvm_error: Option<String>,
    pub assets_ready: bool,
    pub asset_version: String,
    pub assets_error: Option<String>,
    pub verified_assets: Option<VerifiedAssets>,
    pub vmm_bin: Option<PathBuf>,
    pub cgroup: CgroupDiagnostics,
}

/// Probe host cgroup v2 governance readiness with structured diagnostics.
#[must_use]
pub fn check_cgroup_v2_support() -> CgroupDiagnostics {
    probe_cgroup_diagnostics()
}

/// Probe host KVM usability and verify offline assets in `assets_dir`.
#[must_use]
pub fn probe_host_status(
    kvm_path: &Path,
    assets_dir: &Path,
    vmm_bin: Option<PathBuf>,
) -> HostStatus {
    probe_host_status_with_fs(kvm_path, assets_dir, vmm_bin, default_rootfs_fs())
}

/// Probe host KVM usability and verify offline assets in `assets_dir` for a specific
/// [`RootfsFsMode`].
#[must_use]
pub fn probe_host_status_with_fs(
    kvm_path: &Path,
    assets_dir: &Path,
    vmm_bin: Option<PathBuf>,
    rootfs_fs: RootfsFsMode,
) -> HostStatus {
    let (kvm_available, kvm_error) = match check_kvm_available(kvm_path) {
        Ok(()) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };

    let (assets_ready, asset_version, assets_error, verified_assets) =
        match verify_assets_with_fs(assets_dir, rootfs_fs) {
            Ok(verified) => (true, verified.asset_version.clone(), None, Some(verified)),
            Err(err) => (false, String::new(), Some(err.to_string()), None),
        };

    let cgroup = probe_cgroup_diagnostics();

    HostStatus {
        kvm_available,
        kvm_error,
        assets_ready,
        asset_version,
        assets_error,
        verified_assets,
        vmm_bin,
        cgroup,
    }
}

/// Fast non-allocating check that `/dev/kvm` is openable read/write and answers
/// `KVM_GET_API_VERSION == 12` (avoids the ~10-15ms `synchronize_srcu()` teardown cost of
/// `KVM_CREATE_VM` on latency-critical `fork` paths).
pub fn check_kvm_device_fast(kvm_path: &Path) -> Result<()> {
    let kvm_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .with_context(|| format!("failed to open {} RW", kvm_path.display()))?;

    // SAFETY: `KVM_GET_API_VERSION` takes no arguments and returns the KVM API version integer.
    let api_ver = unsafe {
        libc::ioctl(
            kvm_file.as_raw_fd(),
            KVM_GET_API_VERSION_IOCTL,
            0 as libc::c_ulong,
        )
    };
    if api_ver != 12 {
        if api_ver < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("KVM_GET_API_VERSION ioctl failed on {}", kvm_path.display())
            });
        }
        bail!(
            "unexpected KVM API version {api_ver} on {} (expected 12)",
            kvm_path.display()
        );
    }
    Ok(())
}

/// Verify `/dev/kvm` is openable read/write and accepts a real `KVM_CREATE_VM` ioctl.
pub fn check_kvm_available(kvm_path: &Path) -> Result<()> {
    let kvm_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm_path)
        .with_context(|| format!("failed to open {} RW", kvm_path.display()))?;

    // SAFETY: `KVM_CREATE_VM` with machine type 0 creates a temporary VM fd and takes no pointer.
    let vm_fd = unsafe {
        libc::ioctl(
            kvm_file.as_raw_fd(),
            KVM_CREATE_VM_IOCTL,
            0 as libc::c_ulong,
        )
    };
    if vm_fd < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("KVM_CREATE_VM ioctl failed on {}", kvm_path.display()));
    }
    // SAFETY: `vm_fd` is a freshly returned non-negative file descriptor owned by this call.
    unsafe {
        libc::close(vm_fd);
    }
    Ok(())
}

/// Verify `manifest.json`, `vmlinux`, and 2 MiB-aligned RO DAX rootfs assets under
/// `assets_dir` using the process default [`RootfsFsMode`].
pub fn verify_assets(assets_dir: &Path) -> Result<VerifiedAssets> {
    verify_assets_with_fs(assets_dir, default_rootfs_fs())
}

/// Verify `manifest.json`, `vmlinux`, and 2 MiB-aligned RO DAX rootfs assets under
/// `assets_dir` for the given [`RootfsFsMode`], including EROFS DAX superblock validation when
/// `rootfs.erofs` is selected or present alongside `rootfs.ext4`.
pub fn verify_assets_with_fs(assets_dir: &Path, mode: RootfsFsMode) -> Result<VerifiedAssets> {
    let manifest_path = assets_dir.join("manifest.json");
    let raw = fs::read(&manifest_path)
        .with_context(|| format!("failed to read asset manifest {}", manifest_path.display()))?;
    let manifest: AssetManifest = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse {}", manifest_path.display()))?;

    let kernel_name = manifest
        .assets
        .as_ref()
        .and_then(|a| a.vmlinux.as_ref())
        .and_then(|e| e.filename.as_deref())
        .unwrap_or("vmlinux");
    let kernel_path = assets_dir.join(kernel_name);

    let kernel_sha = verify_single_file(
        &kernel_path,
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.vmlinux.as_ref())
            .and_then(|e| e.sha256.as_deref())
            .or_else(|| manifest.sha256.get(kernel_name).map(String::as_str)),
        manifest
            .assets
            .as_ref()
            .and_then(|a| a.vmlinux.as_ref())
            .and_then(|e| e.size_bytes),
    )?;

    let selection = select_rootfs_entry(assets_dir, &manifest, mode)?;
    let rootfs_path = assets_dir.join(&selection.filename);

    let rootfs_sha = verify_rootfs_file(
        &rootfs_path,
        selection.fs,
        selection
            .entry
            .and_then(|e| e.sha256.as_deref())
            .or_else(|| manifest.sha256.get(&selection.filename).map(String::as_str)),
        selection.entry.and_then(|e| e.size_bytes),
    )?;

    if selection.fs == RootfsFs::Erofs {
        let cfg_name = manifest
            .assets
            .as_ref()
            .and_then(|a| a.kernel_config.as_ref())
            .and_then(|e| e.filename.as_deref())
            .unwrap_or("vmlinux.config");
        verify_kernel_config_for_erofs(assets_dir, cfg_name)?;
    }

    verify_secondary_rootfs_entries(assets_dir, &manifest, &selection.filename)?;
    let selected_fs = selection.fs;

    let raw_cmdline = manifest
        .kernel_cmdline
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KERNEL_CMDLINE.to_string());
    let kernel_cmdline = ensure_kernel_cmdline_for_fs(&raw_cmdline, selected_fs);
    let asset_version = manifest
        .asset_version
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string());

    let (default_env, default_cwd) = if let Some(ref img_cfg) = manifest.image_config {
        let env_map: HashMap<String, String> = img_cfg
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let cwd = img_cfg
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.starts_with('/'))
            .map(str::to_string);
        (env_map, cwd)
    } else {
        (HashMap::new(), None)
    };

    let mut digest_hasher = Sha256::new();
    digest_hasher.update(asset_version.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(kernel_cmdline.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(kernel_sha.as_bytes());
    digest_hasher.update(b"\0");
    digest_hasher.update(rootfs_sha.as_bytes());
    if let Some(ref img_cfg) = manifest.image_config {
        digest_hasher.update(b"\0image_config\0");
        if let Some(ref wd) = default_cwd {
            digest_hasher.update(wd.as_bytes());
        }
        digest_hasher.update(b"\0");
        for (k, v) in &img_cfg.env {
            digest_hasher.update(k.as_bytes());
            digest_hasher.update(b"=");
            digest_hasher.update(v.as_bytes());
            digest_hasher.update(b"\0");
        }
    }
    let out: [u8; 32] = digest_hasher.finalize().into();
    let manifest_digest = pumice_cas::Digest::from_raw(out).to_hex();

    let canonical_assets =
        fs::canonicalize(assets_dir).unwrap_or_else(|_| assets_dir.to_path_buf());
    let canonical_kernel = fs::canonicalize(&kernel_path).unwrap_or(kernel_path);
    let canonical_rootfs = fs::canonicalize(&rootfs_path).unwrap_or(rootfs_path);

    Ok(VerifiedAssets {
        assets_dir: canonical_assets,
        asset_version,
        kernel_path: canonical_kernel,
        rootfs_path: canonical_rootfs,
        kernel_cmdline,
        manifest_digest,
        default_env,
        default_cwd,
    })
}

struct SelectedRootfs<'a> {
    filename: String,
    fs: RootfsFs,
    entry: Option<&'a ManifestFileEntry>,
}

fn select_rootfs_entry<'a>(
    assets_dir: &Path,
    manifest: &'a AssetManifest,
    mode: RootfsFsMode,
) -> Result<SelectedRootfs<'a>> {
    let primary_entry = manifest.assets.as_ref().and_then(|a| a.rootfs.as_ref());
    let ext4_entry = manifest
        .assets
        .as_ref()
        .and_then(|a| a.rootfs_ext4.as_ref());
    let erofs_entry = manifest
        .assets
        .as_ref()
        .and_then(|a| a.rootfs_erofs.as_ref());

    match mode {
        RootfsFsMode::Auto => {
            if let Some(entry) = primary_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.ext4");
                let fs = infer_entry_fs(assets_dir, Some(entry), filename)?;
                return Ok(SelectedRootfs {
                    filename: filename.to_string(),
                    fs,
                    entry: Some(entry),
                });
            }
            if let Some(entry) = ext4_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.ext4");
                if assets_dir.join(filename).exists() || erofs_entry.is_none() {
                    return Ok(SelectedRootfs {
                        filename: filename.to_string(),
                        fs: RootfsFs::Ext4,
                        entry: Some(entry),
                    });
                }
            }
            if let Some(entry) = erofs_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.erofs");
                return Ok(SelectedRootfs {
                    filename: filename.to_string(),
                    fs: RootfsFs::Erofs,
                    entry: Some(entry),
                });
            }
            if !assets_dir.join("rootfs.ext4").exists() && assets_dir.join("rootfs.erofs").exists()
            {
                return Ok(SelectedRootfs {
                    filename: "rootfs.erofs".to_string(),
                    fs: RootfsFs::Erofs,
                    entry: None,
                });
            }
            Ok(SelectedRootfs {
                filename: "rootfs.ext4".to_string(),
                fs: RootfsFs::Ext4,
                entry: None,
            })
        }
        RootfsFsMode::Ext4 => {
            if let Some(entry) = primary_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.ext4");
                if infer_entry_fs(assets_dir, Some(entry), filename)? == RootfsFs::Ext4 {
                    return Ok(SelectedRootfs {
                        filename: filename.to_string(),
                        fs: RootfsFs::Ext4,
                        entry: Some(entry),
                    });
                }
            }
            if let Some(entry) = ext4_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.ext4");
                return Ok(SelectedRootfs {
                    filename: filename.to_string(),
                    fs: RootfsFs::Ext4,
                    entry: Some(entry),
                });
            }
            if assets_dir.join("rootfs.ext4").exists()
                || manifest.sha256.contains_key("rootfs.ext4")
            {
                return Ok(SelectedRootfs {
                    filename: "rootfs.ext4".to_string(),
                    fs: RootfsFs::Ext4,
                    entry: None,
                });
            }
            bail!(
                "requested rootfs_fs=ext4, but {} does not declare or contain an ext4 rootfs",
                assets_dir.display()
            );
        }
        RootfsFsMode::Erofs => {
            if let Some(entry) = primary_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.erofs");
                if infer_entry_fs(assets_dir, Some(entry), filename)? == RootfsFs::Erofs {
                    return Ok(SelectedRootfs {
                        filename: filename.to_string(),
                        fs: RootfsFs::Erofs,
                        entry: Some(entry),
                    });
                }
            }
            if let Some(entry) = erofs_entry {
                let filename = entry.filename.as_deref().unwrap_or("rootfs.erofs");
                return Ok(SelectedRootfs {
                    filename: filename.to_string(),
                    fs: RootfsFs::Erofs,
                    entry: Some(entry),
                });
            }
            if assets_dir.join("rootfs.erofs").exists()
                || manifest.sha256.contains_key("rootfs.erofs")
            {
                return Ok(SelectedRootfs {
                    filename: "rootfs.erofs".to_string(),
                    fs: RootfsFs::Erofs,
                    entry: None,
                });
            }
            bail!(
                "requested rootfs_fs=erofs, but {} does not declare or contain an erofs rootfs",
                assets_dir.display()
            );
        }
    }
}

fn infer_entry_fs(
    assets_dir: &Path,
    entry: Option<&ManifestFileEntry>,
    filename: &str,
) -> Result<RootfsFs> {
    if let Some(fs_type) = entry.and_then(|e| e.fs_type.as_deref()) {
        return match fs_type {
            "ext4" => Ok(RootfsFs::Ext4),
            "erofs" => Ok(RootfsFs::Erofs),
            other => bail!("unsupported rootfs fs_type '{other}' in manifest.json"),
        };
    }
    let path = assets_dir.join(filename);
    if path.is_file()
        && let Ok(Some(detected)) = detect_rootfs_superblock_fs(&path)
    {
        return Ok(detected);
    }
    if filename.ends_with(".erofs") {
        Ok(RootfsFs::Erofs)
    } else {
        Ok(RootfsFs::Ext4)
    }
}

fn verify_rootfs_file(
    path: &Path,
    fs_type: RootfsFs,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
) -> Result<String> {
    let sha = verify_single_file(path, expected_sha256, expected_size)?;
    let rootfs_len = fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .len();
    if rootfs_len == 0 || !rootfs_len.is_multiple_of(PMEM_ALIGNMENT_BYTES) {
        bail!(
            "rootfs image {} size ({rootfs_len} bytes) is not a positive multiple of 2 MiB",
            path.display()
        );
    }
    if let Some(detected) = detect_rootfs_superblock_fs(path)?
        && detected != fs_type
    {
        bail!(
            "rootfs image {} has {detected} superblock, expected {fs_type}",
            path.display()
        );
    }
    if fs_type == RootfsFs::Erofs {
        validate_erofs_dax_superblock(path)?;
    }
    Ok(sha)
}

fn verify_secondary_rootfs_entries(
    assets_dir: &Path,
    manifest: &AssetManifest,
    primary_filename: &str,
) -> Result<()> {
    let mut checked = std::collections::HashSet::new();
    checked.insert(primary_filename.to_string());

    let secondary_entries: [(&str, Option<&ManifestFileEntry>, RootfsFs); 2] = [
        (
            "rootfs.erofs",
            manifest
                .assets
                .as_ref()
                .and_then(|a| a.rootfs_erofs.as_ref()),
            RootfsFs::Erofs,
        ),
        (
            "rootfs.ext4",
            manifest
                .assets
                .as_ref()
                .and_then(|a| a.rootfs_ext4.as_ref()),
            RootfsFs::Ext4,
        ),
    ];

    for (default_name, entry_opt, _default_fs) in secondary_entries {
        if let Some(entry) = entry_opt {
            let filename = entry.filename.as_deref().unwrap_or(default_name);
            if !checked.insert(filename.to_string()) {
                continue;
            }
            let path = assets_dir.join(filename);
            if !path.exists() {
                continue;
            }
            let fs_type = infer_entry_fs(assets_dir, Some(entry), filename)?;
            let expected_sha = entry
                .sha256
                .as_deref()
                .or_else(|| manifest.sha256.get(filename).map(String::as_str));
            verify_rootfs_file(&path, fs_type, expected_sha, entry.size_bytes)?;
        } else if checked.insert(default_name.to_string()) {
            let path = assets_dir.join(default_name);
            if path.exists() && manifest.sha256.contains_key(default_name) {
                verify_rootfs_file(
                    &path,
                    _default_fs,
                    manifest.sha256.get(default_name).map(String::as_str),
                    None,
                )?;
            }
        }
    }

    Ok(())
}

/// Detect whether `path` starts with an EROFS or ext4 superblock (`Ok(None)` for unrecognized or
/// zeroed synthetic test fixtures).
pub fn detect_rootfs_superblock_fs(path: &Path) -> Result<Option<RootfsFs>> {
    let meta = fs::metadata(path)
        .with_context(|| format!("failed to stat rootfs image {}", path.display()))?;
    if !meta.is_file() || meta.len() < 2048 {
        return Ok(None);
    }
    let mut header = [0u8; 2048];
    let mut file = File::open(path)
        .with_context(|| format!("failed to open rootfs image {}", path.display()))?;
    file.read_exact(&mut header)
        .with_context(|| format!("failed to read superblock from {}", path.display()))?;

    if header[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4] == EROFS_SUPER_MAGIC_LE {
        return Ok(Some(RootfsFs::Erofs));
    }
    if header[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2] == EXT4_SUPER_MAGIC_LE {
        return Ok(Some(RootfsFs::Ext4));
    }
    Ok(None)
}

/// Validate 2 MiB alignment, EROFS superblock magic, 4 KiB DAX block size (`blkszbits == 12`),
/// `EROFS_FEATURE_INCOMPAT_CHUNKED_FILE`, and absence of compression incompat flags.
pub fn validate_erofs_dax_superblock(path: &Path) -> Result<u64> {
    pumice_cas::validate_erofs_dax_superblock(path).map_err(Into::into)
}

fn verify_kernel_config_for_erofs(assets_dir: &Path, config_name: &str) -> Result<()> {
    let cfg_path = assets_dir.join(config_name);
    if !cfg_path.exists() {
        return Ok(());
    }
    let cfg = fs::read_to_string(&cfg_path)
        .with_context(|| format!("failed to read kernel config {}", cfg_path.display()))?;
    for required in ["CONFIG_EROFS_FS=y", "CONFIG_FS_DAX=y"] {
        if !cfg.lines().any(|line| line.trim() == required) {
            bail!(
                "kernel config {} is missing {required}; rebuild vmlinux with EROFS DAX support",
                cfg_path.display()
            );
        }
    }
    Ok(())
}

/// Normalize kernel boot arguments for `fs`, ensuring `rootfstype=erofs` when booting EROFS and
/// preserving existing `ext4` cmdlines verbatim when no conflicting `rootfstype=` token exists.
#[must_use]
pub fn ensure_kernel_cmdline_for_fs(cmdline: &str, fs: RootfsFs) -> String {
    let desired_token = match fs {
        RootfsFs::Ext4 => "rootfstype=ext4",
        RootfsFs::Erofs => "rootfstype=erofs",
    };

    let mut tokens: Vec<&str> = cmdline.split_whitespace().collect();
    let mut saw_rootfstype = false;
    let mut changed = false;
    for tok in &mut tokens {
        if tok.starts_with("rootfstype=") {
            saw_rootfstype = true;
            if *tok != desired_token {
                *tok = desired_token;
                changed = true;
            }
        }
    }

    match fs {
        RootfsFs::Ext4 => {
            if changed {
                tokens.join(" ")
            } else {
                cmdline.to_string()
            }
        }
        RootfsFs::Erofs => {
            if !saw_rootfstype {
                tokens.push(desired_token);
                changed = true;
            }
            if changed {
                tokens.join(" ")
            } else {
                cmdline.to_string()
            }
        }
    }
}

fn verify_single_file(
    path: &Path,
    expected_sha256: Option<&str>,
    expected_size: Option<u64>,
) -> Result<String> {
    let meta =
        fs::metadata(path).with_context(|| format!("missing asset file {}", path.display()))?;
    if !meta.is_file() {
        bail!("asset path {} is not a regular file", path.display());
    }
    if let Some(size) = expected_size
        && meta.len() != size
    {
        bail!(
            "asset {} size mismatch: expected {size} bytes, got {} bytes",
            path.display(),
            meta.len()
        );
    }
    let actual_sha = compute_sha256_hex(path)?;
    if let Some(expected) = expected_sha256
        && !actual_sha.eq_ignore_ascii_case(expected)
    {
        bail!(
            "asset {} SHA-256 mismatch: expected {expected}, got {actual_sha}",
            path.display()
        );
    }
    Ok(actual_sha)
}

/// Compute lowercase hexadecimal SHA-256 digest of a file.
pub fn compute_sha256_hex(path: &Path) -> Result<String> {
    pumice_cas::compute_sha256_hex(path).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_assets_validates_digests_and_2mib_alignment() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        fs::write(&rootfs, vec![0u8; 2 * 1024 * 1024]).unwrap();

        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();
        let manifest = serde_json::json!({
            "asset_version": "test-v1",
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), manifest.to_string()).unwrap();

        let verified = verify_assets(tmp.path()).unwrap();
        assert_eq!(verified.asset_version, "test-v1");
        assert_eq!(verified.manifest_digest.len(), 64);

        let mut corrupted = vec![0u8; 2 * 1024 * 1024];
        corrupted[0] = 0xAA;
        fs::write(&rootfs, corrupted).unwrap();
        let err = verify_assets(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"), "err={err}");
    }

    #[test]
    fn verify_assets_rejects_unaligned_rootfs() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"k").unwrap();
        fs::write(&rootfs, vec![0u8; 4096]).unwrap();

        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();
        let manifest = serde_json::json!({
            "asset_version": "unaligned-v1",
            "sha256": { "vmlinux": k_sha, "rootfs.ext4": r_sha }
        });
        fs::write(tmp.path().join("manifest.json"), manifest.to_string()).unwrap();

        let err = verify_assets(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("2 MiB"), "err={err}");
    }

    #[test]
    fn verify_assets_extracts_oci_image_config_and_hashes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let rootfs = tmp.path().join("rootfs.ext4");
        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        fs::write(&rootfs, vec![0u8; 2 * 1024 * 1024]).unwrap();
        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let r_sha = compute_sha256_hex(&rootfs).unwrap();

        let base_manifest = serde_json::json!({
            "asset_version": "oci-app-1234",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), base_manifest.to_string()).unwrap();
        let base_verified = verify_assets(tmp.path()).unwrap();
        assert!(base_verified.default_env.is_empty());
        assert!(base_verified.default_cwd.is_none());

        let oci_manifest = serde_json::json!({
            "asset_version": "oci-app-1234",
            "image_config": {
                "name": "app",
                "source_ref": "app:latest",
                "oci_digest": "sha256:deadbeef",
                "env": { "PATH": "/opt/venv/bin:/usr/bin", "FOO": "bar" },
                "working_dir": "/testbed"
            },
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "size_bytes": 2 * 1024 * 1024, "sha256": r_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), oci_manifest.to_string()).unwrap();
        let oci_verified = verify_assets(tmp.path()).unwrap();
        assert_eq!(oci_verified.default_cwd.as_deref(), Some("/testbed"));
        assert_eq!(
            oci_verified.default_env.get("FOO").map(String::as_str),
            Some("bar")
        );
        assert_ne!(base_verified.manifest_digest, oci_verified.manifest_digest);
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
    fn verify_assets_validates_dual_ext4_and_erofs_manifests_and_dax_superblock() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let kconfig = tmp.path().join("vmlinux.config");
        let ext4 = tmp.path().join("rootfs.ext4");
        let erofs = tmp.path().join("rootfs.erofs");

        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        fs::write(&kconfig, "CONFIG_EROFS_FS=y\nCONFIG_FS_DAX=y\n").unwrap();
        fs::write(&ext4, vec![0u8; 2 * 1024 * 1024]).unwrap();
        write_erofs_fixture(
            &erofs,
            2 * 1024 * 1024,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );

        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let cfg_sha = compute_sha256_hex(&kconfig).unwrap();
        let ext4_sha = compute_sha256_hex(&ext4).unwrap();
        let erofs_sha = compute_sha256_hex(&erofs).unwrap();

        let manifest = serde_json::json!({
            "asset_version": "dual-v1",
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro rootflags=dax",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "kernel_config": { "filename": "vmlinux.config", "size_bytes": kconfig.metadata().unwrap().len(), "sha256": cfg_sha },
                "rootfs": { "filename": "rootfs.ext4", "fs_type": "ext4", "size_bytes": 2 * 1024 * 1024, "sha256": ext4_sha },
                "rootfs_erofs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 2 * 1024 * 1024, "sha256": erofs_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), manifest.to_string()).unwrap();

        let auto_v = verify_assets_with_fs(tmp.path(), RootfsFsMode::Auto).unwrap();
        assert_eq!(auto_v.rootfs_path.file_name().unwrap(), "rootfs.ext4");
        assert!(!auto_v.kernel_cmdline.contains("rootfstype=erofs"));

        let erofs_v = verify_assets_with_fs(tmp.path(), RootfsFsMode::Erofs).unwrap();
        assert_eq!(erofs_v.rootfs_path.file_name().unwrap(), "rootfs.erofs");
        assert!(erofs_v.kernel_cmdline.contains("rootfstype=erofs"));
        assert_ne!(auto_v.manifest_digest, erofs_v.manifest_digest);

        write_erofs_fixture(
            &erofs,
            2 * 1024 * 1024,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | 0x02,
        );
        let bad_sha = compute_sha256_hex(&erofs).unwrap();
        let manifest_compressed = serde_json::json!({
            "asset_version": "dual-v1",
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro rootflags=dax",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "fs_type": "ext4", "size_bytes": 2 * 1024 * 1024, "sha256": ext4_sha },
                "rootfs_erofs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 2 * 1024 * 1024, "sha256": bad_sha }
            }
        });
        fs::write(
            tmp.path().join("manifest.json"),
            manifest_compressed.to_string(),
        )
        .unwrap();
        let err = verify_assets_with_fs(tmp.path(), RootfsFsMode::Auto).unwrap_err();
        assert!(err.to_string().contains("compression"), "err={err}");

        write_erofs_fixture(&erofs, 2 * 1024 * 1024, 12, 0);
        let err_chunk = validate_erofs_dax_superblock(&erofs).unwrap_err();
        assert!(
            err_chunk.to_string().contains("CHUNKED_FILE"),
            "err={err_chunk}"
        );

        write_erofs_fixture(
            &erofs,
            2 * 1024 * 1024,
            11,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        let err_blk = validate_erofs_dax_superblock(&erofs).unwrap_err();
        assert!(err_blk.to_string().contains("2048B"), "err={err_blk}");
    }

    #[test]
    fn ensure_kernel_cmdline_handles_rootfstype_transitions() {
        assert_eq!(
            ensure_kernel_cmdline_for_fs("console=ttyS0 root=/dev/pmem0 ro", RootfsFs::Ext4),
            "console=ttyS0 root=/dev/pmem0 ro"
        );
        assert_eq!(
            ensure_kernel_cmdline_for_fs("console=ttyS0 root=/dev/pmem0 ro", RootfsFs::Erofs),
            "console=ttyS0 root=/dev/pmem0 ro rootfstype=erofs"
        );
        assert_eq!(
            ensure_kernel_cmdline_for_fs("console=ttyS0 rootfstype=ext4 ro", RootfsFs::Erofs),
            "console=ttyS0 rootfstype=erofs ro"
        );
    }

    #[test]
    fn verify_assets_rejects_superblock_mismatch_and_bad_erofs_kconfig() {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let kconfig = tmp.path().join("vmlinux.config");
        let ext4_path = tmp.path().join("rootfs.ext4");
        let erofs_path = tmp.path().join("rootfs.erofs");

        fs::write(&kernel, b"fake-vmlinux-bytes").unwrap();
        write_erofs_fixture(
            &ext4_path,
            2 * 1024 * 1024,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        let k_sha = compute_sha256_hex(&kernel).unwrap();
        let spoof_sha = compute_sha256_hex(&ext4_path).unwrap();
        let spoof_manifest = serde_json::json!({
            "asset_version": "spoof-v1",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "rootfs": { "filename": "rootfs.ext4", "fs_type": "ext4", "size_bytes": 2 * 1024 * 1024, "sha256": spoof_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), spoof_manifest.to_string()).unwrap();
        let mismatch_err = verify_assets_with_fs(tmp.path(), RootfsFsMode::Ext4).unwrap_err();
        assert!(
            mismatch_err.to_string().contains("expected ext4"),
            "err={mismatch_err}"
        );

        fs::remove_file(&ext4_path).unwrap();
        write_erofs_fixture(
            &erofs_path,
            2 * 1024 * 1024,
            12,
            EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
        );
        fs::write(&kconfig, "CONFIG_EROFS_FS=m\nCONFIG_FS_DAX=y\n").unwrap();
        let erofs_sha = compute_sha256_hex(&erofs_path).unwrap();
        let erofs_manifest = serde_json::json!({
            "asset_version": "erofs-only-v1",
            "kernel_cmdline": "console=ttyS0 root=/dev/pmem0 ro rootflags=dax",
            "assets": {
                "vmlinux": { "filename": "vmlinux", "size_bytes": 18, "sha256": k_sha },
                "kernel_config": { "filename": "vmlinux.config", "size_bytes": kconfig.metadata().unwrap().len() },
                "rootfs": { "filename": "rootfs.erofs", "fs_type": "erofs", "size_bytes": 2 * 1024 * 1024, "sha256": erofs_sha }
            }
        });
        fs::write(tmp.path().join("manifest.json"), erofs_manifest.to_string()).unwrap();
        let kcfg_err = verify_assets_with_fs(tmp.path(), RootfsFsMode::Erofs).unwrap_err();
        assert!(
            kcfg_err.to_string().contains("CONFIG_EROFS_FS=y"),
            "err={kcfg_err}"
        );

        fs::write(&kconfig, "CONFIG_EROFS_FS=y\nCONFIG_FS_DAX=y\n").unwrap();
        let verified_auto = verify_assets_with_fs(tmp.path(), RootfsFsMode::Auto).unwrap();
        assert_eq!(
            verified_auto.rootfs_path.file_name().unwrap(),
            "rootfs.erofs"
        );
        assert!(verified_auto.kernel_cmdline.contains("rootfstype=erofs"));
    }

    #[test]
    fn probe_host_status_reports_structured_cgroup_diagnostics_without_failing() {
        let tmp = tempfile::tempdir().unwrap();
        let status = probe_host_status(Path::new("/nonexistent/kvm"), tmp.path(), None);
        assert!(!status.kvm_available);
        assert!(!status.assets_ready);
        assert_eq!(status.cgroup, check_cgroup_v2_support());
    }

    #[test]
    fn default_kernel_cmdline_matches_target_arch_serial_console() {
        if cfg!(target_arch = "aarch64") {
            assert!(DEFAULT_KERNEL_CMDLINE.contains("console=ttyAMA0"));
            assert!(!DEFAULT_KERNEL_CMDLINE.contains("console=ttyS0"));
        } else {
            assert!(DEFAULT_KERNEL_CMDLINE.contains("console=ttyS0"));
        }
        assert!(DEFAULT_KERNEL_CMDLINE.contains("root=/dev/pmem0"));
        assert!(DEFAULT_KERNEL_CMDLINE.contains("rootflags=dax"));
        assert!(DEFAULT_KERNEL_CMDLINE.contains("init=/sbin/pumice-agent"));
    }
}

//! OCI tar layer extraction, whiteout handling, permissions, and transparent decompression.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};

use super::archive::command_exists;
use super::rootfs::{make_tree_owner_writable, resolve_existing_dir_in_rootfs, resolve_in_rootfs};
use super::{FlattenOutcome, FlattenStats, OciImageConfig};

const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";
const WHITEOUT_PREFIX: &str = ".wh.";

pub(super) fn flatten_layer_list(
    layer_paths: &[PathBuf],
    dest_rootfs: &Path,
    config: OciImageConfig,
) -> Result<FlattenOutcome> {
    let mut stats = FlattenStats {
        layer_count: layer_paths.len(),
        ..FlattenStats::default()
    };
    let mut dir_modes = BTreeMap::new();

    for (idx, layer_path) in layer_paths.iter().enumerate() {
        apply_layer_tar(layer_path, dest_rootfs, &mut stats, &mut dir_modes).with_context(
            || {
                format!(
                    "failed to apply OCI layer {}/{} ({})",
                    idx + 1,
                    layer_paths.len(),
                    layer_path.display()
                )
            },
        )?;
    }

    Ok(FlattenOutcome {
        config,
        stats,
        dir_modes,
    })
}

pub(super) fn apply_layer_tar(
    layer_path: &Path,
    rootfs: &Path,
    stats: &mut FlattenStats,
    dir_modes: &mut BTreeMap<PathBuf, u32>,
) -> Result<()> {
    {
        let reader = open_maybe_compressed(layer_path)?;
        let mut archive = Archive::new(reader);
        for entry_res in archive.entries()? {
            let entry = entry_res?;
            let rel = sanitize_tar_rel_path(&entry.path()?)?;
            let Some(name) = rel.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
            if name == OPAQUE_WHITEOUT {
                if let Some(resolved_parent) = resolve_existing_dir_in_rootfs(rootfs, parent_rel)? {
                    clear_dir_contents(&resolved_parent)?;
                    stats.whiteouts_applied += 1;
                }
            } else if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX)
                && !target_name.is_empty()
                && let Some(resolved_parent) = resolve_existing_dir_in_rootfs(rootfs, parent_rel)?
            {
                let target_path = resolved_parent.join(target_name);
                if remove_path_if_exists(&target_path)? {
                    stats.whiteouts_applied += 1;
                }
            }
        }
    }

    let reader = open_maybe_compressed(layer_path)?;
    let mut archive = Archive::new(reader);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let rel = sanitize_tar_rel_path(&entry.path()?)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        if rel
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.starts_with(WHITEOUT_PREFIX))
        {
            continue;
        }

        let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
        let file_name = rel
            .file_name()
            .ok_or_else(|| anyhow!("missing filename for '{}'", rel.display()))?;
        let resolved_parent = resolve_in_rootfs(rootfs, parent_rel, true)?;
        let dest = resolved_parent.join(file_name);
        let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;

        match entry.header().entry_type() {
            EntryType::Directory => {
                extract_dir_entry(rootfs, &rel, &dest, mode, dir_modes)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                let _ = remove_path_if_exists(&dest)?;
                let mut out = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&dest)
                    .with_context(|| format!("failed to create file {}", dest.display()))?;
                io::copy(&mut entry, &mut out)?;
                let _ = fs::set_permissions(
                    &dest,
                    fs::Permissions::from_mode(effective_file_mode(mode)),
                );
                stats.files_extracted += 1;
            }
            EntryType::Symlink => {
                let target = entry
                    .link_name()?
                    .ok_or_else(|| anyhow!("symlink '{}' missing link target", rel.display()))?;
                let _ = remove_path_if_exists(&dest)?;
                symlink(&target, &dest)
                    .with_context(|| format!("failed to create symlink {}", dest.display()))?;
                stats.files_extracted += 1;
            }
            EntryType::Link => {
                let target_raw = entry
                    .link_name()?
                    .ok_or_else(|| anyhow!("hardlink '{}' missing link target", rel.display()))?;
                let target_rel = sanitize_tar_rel_path(&target_raw)?;
                let target_name = target_rel.file_name().ok_or_else(|| {
                    anyhow!(
                        "hardlink '{}' has empty target '{}'",
                        rel.display(),
                        target_raw.display()
                    )
                })?;
                let target_parent_rel = target_rel.parent().unwrap_or_else(|| Path::new(""));
                let resolved_target =
                    resolve_in_rootfs(rootfs, target_parent_rel, false)?.join(target_name);
                if paths_refer_to_same_entry(&dest, &resolved_target) {
                    stats.files_extracted += 1;
                    continue;
                }
                let _ = remove_path_if_exists(&dest)?;
                fs::hard_link(&resolved_target, &dest).with_context(|| {
                    format!(
                        "failed to hardlink {} -> {}",
                        dest.display(),
                        resolved_target.display()
                    )
                })?;
                stats.files_extracted += 1;
            }
            EntryType::Char | EntryType::Block | EntryType::Fifo => {
                stats.skipped_device_nodes += 1;
            }
            _ => {}
        }
    }

    Ok(())
}

fn extract_dir_entry(
    rootfs: &Path,
    rel: &Path,
    dest: &Path,
    mode: u32,
    dir_modes: &mut BTreeMap<PathBuf, u32>,
) -> Result<()> {
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => {
            ensure_owner_rwx(dest)?;
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            // Preserve usr-merge directory symlinks (e.g. `/sbin -> usr/sbin`) when an upper
            // layer includes a directory header for `sbin/`.
            let resolved = resolve_in_rootfs(rootfs, rel, false)?;
            if resolved.is_dir() {
                ensure_owner_rwx(&resolved)?;
            } else {
                remove_path_if_exists(dest)?;
                fs::create_dir(dest)?;
            }
        }
        Ok(_) => {
            remove_path_if_exists(dest)?;
            fs::create_dir(dest)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(dest)
                .with_context(|| format!("failed to create directory {}", dest.display()))?;
        }
        Err(err) => return Err(err.into()),
    }
    dir_modes.insert(rel.to_path_buf(), mode);
    Ok(())
}

fn clear_dir_contents(dir: &Path) -> Result<()> {
    ensure_owner_rwx(dir)?;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        remove_path_if_exists(&entry.path())?;
    }
    Ok(())
}

/// Remove a file, symlink, or directory tree at `path` without following a symlink at `path`.
pub fn remove_path_if_exists(path: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    if meta.is_dir() {
        make_tree_owner_writable(path);
        fs::remove_dir_all(path)
            .with_context(|| format!("failed to remove directory {}", path.display()))?;
    } else {
        fs::remove_file(path)
            .with_context(|| format!("failed to remove file {}", path.display()))?;
    }
    Ok(true)
}

pub(super) fn paths_refer_to_same_entry(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b)) else {
        return false;
    };
    ma.dev() == mb.dev() && ma.ino() == mb.ino()
}

fn is_unprivileged() -> bool {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    unsafe { libc::geteuid() != 0 }
}

fn effective_file_mode(mode: u32) -> u32 {
    let clean = mode & 0o7777;
    // Unprivileged `mke2fs -d` must be able to read every regular file (e.g. `0000` `/etc/shadow`).
    if is_unprivileged() {
        clean | 0o400
    } else {
        clean
    }
}

pub(super) fn effective_dir_mode(mode: u32) -> u32 {
    let clean = mode & 0o7777;
    // Unprivileged `mke2fs -d` must be able to traverse and list every directory.
    if is_unprivileged() {
        clean | 0o500
    } else {
        clean
    }
}

pub(super) fn ensure_owner_rwx(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.is_dir() {
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o700) != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700))?;
        }
    }
    Ok(())
}

pub(super) fn sanitize_tar_rel_path(raw: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(s) => out.push(s),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                bail!("tar archive contains unsafe path '{}'", raw.display());
            }
        }
    }
    Ok(out)
}

struct ChildStdoutReader {
    child: Child,
    stdout: ChildStdout,
}

impl Read for ChildStdoutReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdout.read(buf)
    }
}

impl Drop for ChildStdoutReader {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) fn open_maybe_compressed(path: &Path) -> Result<Box<dyn Read>> {
    let mut peek =
        File::open(path).with_context(|| format!("failed to open archive {}", path.display()))?;
    let mut magic = [0u8; 6];
    let n = peek.read(&mut magic)?;
    if n >= 2 && magic[..2] == [0x1f, 0x8b] {
        let file = File::open(path)
            .with_context(|| format!("failed to reopen archive {}", path.display()))?;
        return Ok(Box::new(GzDecoder::new(file)));
    }
    if n >= 4 && magic[..4] == [0x28, 0xb5, 0x2f, 0xfd] {
        if !command_exists("zstd") {
            bail!(
                "OCI archive '{}' is zstd-compressed, which requires `zstd` in PATH",
                path.display()
            );
        }
        let mut child = Command::new("zstd")
            .args(["-dc", "--"])
            .arg(path)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("failed to spawn `zstd -dc` for {}", path.display()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("missing stdout pipe from `zstd -dc`"))?;
        return Ok(Box::new(ChildStdoutReader { child, stdout }));
    }
    if n >= 6 && magic == [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] {
        bail!(
            "OCI archive '{}' uses unsupported xz compression (expected uncompressed, gzip, or \
             zstd)",
            path.display()
        );
    }
    let file =
        File::open(path).with_context(|| format!("failed to reopen archive {}", path.display()))?;
    Ok(Box::new(file))
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

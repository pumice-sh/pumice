//! CoW reflink (`FICLONE`) and sparse extent-preserving copy engine.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{DiskError, Result};
use crate::path_guard::{open_regular_readonly_nofollow, resolve_single_child};
use crate::types::{CloneMethod, CloneReport, DiskUsage, OverwritePolicy};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Linux `_IOW(0x94, 9, int)` (`FICLONE` ioctl number on x86_64/aarch64).
const FICLONE_IOCTL: libc::Ioctl = 0x4004_9409;

const ZERO_SKIP_BLOCK: usize = 4096;
const SCAN_CHUNK_SIZE: usize = 64 * 1024;

struct TempFileGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl<'a> TempFileGuard<'a> {
    const fn new(path: &'a Path) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// Inspect logical (`st_size`) and physical (`st_blocks * 512`) byte usage for `path`.
///
/// Rejects symlinks and non-regular files.
///
/// # Errors
/// Returns [`DiskError::NotFound`], [`DiskError::UnsafePath`], or [`DiskError::Io`].
pub fn file_usage(path: &Path, quota_bytes: Option<u64>) -> Result<DiskUsage> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(DiskError::NotFound(path.to_path_buf()));
        }
        Err(err) => {
            return Err(DiskError::io(format!("stat {}", path.display()), err));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(DiskError::UnsafePath(format!(
            "disk image must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    Ok(usage_from_metadata(&meta, quota_bytes))
}

pub(crate) fn usage_from_metadata(meta: &fs::Metadata, quota_bytes: Option<u64>) -> DiskUsage {
    DiskUsage {
        logical_bytes: meta.len(),
        allocated_bytes: meta.blocks().saturating_mul(512),
        block_size: meta.blksize(),
        quota_bytes,
    }
}

/// Clone `src` to `dst` using `FICLONE` when supported, falling back to sparse extent copy.
///
/// Always writes to a sibling temporary file and atomically promotes it so failures never leave
/// a partially written destination image.
///
/// # Errors
/// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`], [`DiskError::UnsafePath`],
/// or [`DiskError::Io`].
pub fn clone_image(
    src: &Path,
    dst: &Path,
    overwrite: OverwritePolicy,
    quota_bytes: Option<u64>,
) -> Result<CloneReport> {
    clone_image_inner(src, dst, overwrite, quota_bytes, false, 0o600)
}

pub(crate) fn clone_image_with_mode(
    src: &Path,
    dst: &Path,
    overwrite: OverwritePolicy,
    quota_bytes: Option<u64>,
    mode: u32,
) -> Result<CloneReport> {
    clone_image_inner(src, dst, overwrite, quota_bytes, false, mode)
}

/// Clone `src` to `dst`, forcing the sparse extent-copy path (used for fallback verification).
///
/// # Errors
/// Returns [`DiskError`] on invalid paths, collisions under [`OverwritePolicy::FailIfExists`],
/// or I/O failures.
pub fn clone_image_sparse_only(
    src: &Path,
    dst: &Path,
    overwrite: OverwritePolicy,
    quota_bytes: Option<u64>,
) -> Result<CloneReport> {
    clone_image_inner(src, dst, overwrite, quota_bytes, true, 0o600)
}

fn resolve_dst_parent(dst: &Path) -> Result<&Path> {
    match dst.parent() {
        Some(p) if p.as_os_str().is_empty() => Ok(Path::new(".")),
        Some(p) => Ok(p),
        None => Err(DiskError::UnsafePath(format!(
            "destination has no parent: {}",
            dst.display()
        ))),
    }
}

fn clone_image_inner(
    src: &Path,
    dst: &Path,
    overwrite: OverwritePolicy,
    quota_bytes: Option<u64>,
    force_sparse: bool,
    mode: u32,
) -> Result<CloneReport> {
    let src_file = open_regular_readonly_nofollow(src)?;
    let src_meta = src_file
        .metadata()
        .map_err(|e| DiskError::io(format!("stat source {}", src.display()), e))?;
    let logical_len = src_meta.len();

    let dst_parent = resolve_dst_parent(dst)?;
    let dst_name = dst
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| DiskError::UnsafePath(format!("invalid dst name: {}", dst.display())))?;
    let validated_dst = resolve_single_child(dst_parent, dst_name)?;

    if overwrite == OverwritePolicy::FailIfExists {
        match fs::symlink_metadata(&validated_dst) {
            Ok(_) => return Err(DiskError::AlreadyExists(validated_dst)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(DiskError::io(
                    format!("checking destination {}", validated_dst.display()),
                    err,
                ));
            }
        }
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{dst_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = resolve_single_child(dst_parent, &tmp_name)?;
    let mut tmp_guard = TempFileGuard::new(&tmp_path);

    let dst_file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp_path)
        .map_err(|e| DiskError::io(format!("creating temp clone {}", tmp_path.display()), e))?;

    let method = if !force_sparse && try_ficlone(src_file.as_raw_fd(), dst_file.as_raw_fd())? {
        CloneMethod::Reflink
    } else {
        sparse_copy_fd(&src_file, &dst_file, logical_len)?;
        CloneMethod::SparseCopy
    };

    dst_file
        .sync_all()
        .map_err(|e| DiskError::io(format!("syncing clone {}", tmp_path.display()), e))?;
    dst_file
        .set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| {
            DiskError::io(
                format!("setting permissions on clone {}", tmp_path.display()),
                e,
            )
        })?;
    let dst_meta = dst_file
        .metadata()
        .map_err(|e| DiskError::io(format!("stat clone {}", tmp_path.display()), e))?;
    drop(dst_file);

    match overwrite {
        OverwritePolicy::FailIfExists => {
            if let Err(err) = fs::hard_link(&tmp_path, &validated_dst) {
                if err.kind() == io::ErrorKind::AlreadyExists {
                    return Err(DiskError::AlreadyExists(validated_dst));
                }
                return Err(DiskError::io(
                    format!("linking clone to {}", validated_dst.display()),
                    err,
                ));
            }
            let _ = fs::remove_file(&tmp_path);
            tmp_guard.disarm();
        }
        OverwritePolicy::Replace => {
            fs::rename(&tmp_path, &validated_dst).map_err(|e| {
                DiskError::io(format!("renaming clone to {}", validated_dst.display()), e)
            })?;
            tmp_guard.disarm();
        }
    }

    Ok(CloneReport {
        src: src.to_path_buf(),
        dst: validated_dst,
        method,
        usage: usage_from_metadata(&dst_meta, quota_bytes),
    })
}

fn try_ficlone(src_fd: RawFd, dst_fd: RawFd) -> Result<bool> {
    // SAFETY: `dst_fd` and `src_fd` are valid open file descriptors; `FICLONE` takes `c_int`
    // source fd as its ioctl argument.
    let rc = unsafe { libc::ioctl(dst_fd, FICLONE_IOCTL, src_fd) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EXDEV | libc::EINVAL | libc::ENOSYS) => {
            Ok(false)
        }
        _ => Err(DiskError::io("FICLONE ioctl failed", err)),
    }
}

fn sparse_copy_fd(src: &File, dst: &File, logical_len: u64) -> Result<()> {
    dst.set_len(logical_len)
        .map_err(|e| DiskError::io("setting sparse destination length", e))?;
    if logical_len == 0 {
        return Ok(());
    }

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut offset: u64 = 0;
    let mut use_copy_file_range = true;

    while offset < logical_len {
        let Ok(seek_off) = libc::off_t::try_from(offset) else {
            return Err(DiskError::InvalidSize(
                "disk image exceeds off_t range".to_string(),
            ));
        };

        // SAFETY: `src_fd` is a valid readable fd; `SEEK_DATA` probes next non-hole offset.
        let data_res = unsafe { libc::lseek(src_fd, seek_off, libc::SEEK_DATA) };
        if data_res < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => {
                    // Trailing hole up to `logical_len`: destination is already truncated sparsely.
                    break;
                }
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOTTY | libc::ENOSYS) => {
                    return sparse_scan_copy(src, dst, offset, logical_len);
                }
                _ => {
                    return Err(DiskError::io("lseek(SEEK_DATA) during sparse copy", err));
                }
            }
        }
        let data_off = u64::try_from(data_res)
            .map_err(|_| DiskError::InvalidSize("negative lseek(SEEK_DATA) result".to_string()))?;
        if data_off >= logical_len {
            break;
        }

        // SAFETY: `src_fd` is valid; `SEEK_HOLE` finds the end of the current data extent.
        let hole_res = unsafe { libc::lseek(src_fd, data_res, libc::SEEK_HOLE) };
        let hole_off = if hole_res < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => logical_len,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOTTY | libc::ENOSYS) => {
                    return sparse_scan_copy(src, dst, data_off, logical_len);
                }
                _ => {
                    return Err(DiskError::io("lseek(SEEK_HOLE) during sparse copy", err));
                }
            }
        } else {
            u64::try_from(hole_res)
                .unwrap_or(logical_len)
                .min(logical_len)
        };

        if hole_off > data_off {
            let extent_len = hole_off - data_off;
            copy_extent(
                src,
                dst,
                src_fd,
                dst_fd,
                data_off,
                extent_len,
                &mut use_copy_file_range,
            )?;
        }
        offset = hole_off;
    }

    Ok(())
}

fn copy_extent(
    src: &File,
    dst: &File,
    src_fd: RawFd,
    dst_fd: RawFd,
    start_off: u64,
    extent_len: u64,
    use_copy_file_range: &mut bool,
) -> Result<()> {
    let mut copied: u64 = 0;
    if *use_copy_file_range {
        let mut src_off = libc::off64_t::try_from(start_off)
            .map_err(|_| DiskError::InvalidSize("offset exceeds off64_t".to_string()))?;
        let mut dst_off = src_off;
        while copied < extent_len {
            let rem = usize::try_from(extent_len - copied).unwrap_or(usize::MAX);
            // SAFETY: `src_fd` and `dst_fd` are distinct valid fds; `src_off` and `dst_off` are
            // valid pointers to non-aliasing `off64_t` offsets.
            let n = unsafe {
                libc::copy_file_range(src_fd, &raw mut src_off, dst_fd, &raw mut dst_off, rem, 0)
            };
            if n > 0 {
                let delta = u64::try_from(n).unwrap_or(0);
                copied = copied.saturating_add(delta);
                continue;
            }
            if n == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ENOSYS | libc::EXDEV | libc::EOPNOTSUPP | libc::EINVAL) => {
                    *use_copy_file_range = false;
                    break;
                }
                _ => {
                    return Err(DiskError::io("copy_file_range during sparse copy", err));
                }
            }
        }
    }

    if copied < extent_len {
        let rem_start = start_off.saturating_add(copied);
        let rem_end = start_off.saturating_add(extent_len);
        sparse_scan_copy(src, dst, rem_start, rem_end)?;
    }

    Ok(())
}

fn sparse_scan_copy(src: &File, dst: &File, start_off: u64, end_off: u64) -> Result<()> {
    let mut buf = vec![0u8; SCAN_CHUNK_SIZE];
    let mut pos = start_off;
    while pos < end_off {
        let want = usize::try_from(end_off - pos)
            .unwrap_or(SCAN_CHUNK_SIZE)
            .min(buf.len());
        let n = src
            .read_at(&mut buf[..want], pos)
            .map_err(|e| DiskError::io("reading source extent during sparse copy", e))?;
        if n == 0 {
            break;
        }
        let mut sub = 0usize;
        while sub < n {
            let block_len = (n - sub).min(ZERO_SKIP_BLOCK);
            let slice = &buf[sub..sub + block_len];
            if !is_all_zero(slice) {
                let write_off = pos.saturating_add(u64::try_from(sub).unwrap_or(0));
                dst.write_all_at(slice, write_off).map_err(|e| {
                    DiskError::io("writing destination block during sparse copy", e)
                })?;
            }
            sub += block_len;
        }
        pos = pos.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    Ok(())
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sparse_scan_copy_punches_holes_for_all_zero_blocks() {
        let dir = TempDir::new().unwrap();
        let src_path = dir.path().join("dense_zeros.raw");
        let dst_path = dir.path().join("punched.raw");

        let total = 2 * 1024 * 1024u64;
        {
            let mut src = File::create(&src_path).unwrap();
            let mut buf = vec![0u8; usize::try_from(total).unwrap()];
            buf[0..4].copy_from_slice(b"HEAD");
            buf[1024 * 1024..1024 * 1024 + 4].copy_from_slice(b"TAIL");
            src.write_all(&buf).unwrap();
            src.sync_all().unwrap();
        }

        let src_file = File::open(&src_path).unwrap();
        let dst_file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&dst_path)
            .unwrap();
        dst_file.set_len(total).unwrap();
        sparse_scan_copy(&src_file, &dst_file, 0, total).unwrap();
        dst_file.sync_all().unwrap();

        let src_usage = file_usage(&src_path, None).unwrap();
        let dst_usage = file_usage(&dst_path, None).unwrap();
        assert_eq!(dst_usage.logical_bytes, total);
        assert!(
            dst_usage.allocated_bytes < src_usage.allocated_bytes / 4,
            "expected punched holes: src={src_usage:?}, dst={dst_usage:?}"
        );

        let mut head = [0u8; 4];
        dst_file.read_exact_at(&mut head, 0).unwrap();
        assert_eq!(&head, b"HEAD");
        dst_file.read_exact_at(&mut head, 1024 * 1024).unwrap();
        assert_eq!(&head, b"TAIL");
    }

    #[test]
    fn resolve_dst_parent_normalizes_single_filename() {
        assert_eq!(
            resolve_dst_parent(Path::new("workspace.raw")).unwrap(),
            Path::new(".")
        );
        assert_eq!(
            resolve_dst_parent(Path::new("/tmp/workspace.raw")).unwrap(),
            Path::new("/tmp")
        );
        assert!(matches!(
            resolve_dst_parent(Path::new("/")),
            Err(DiskError::UnsafePath(_))
        ));
    }
}

//! Canonical hardened `.tar` / `.tar.gz` validation, extraction, and guest path checks
//! enforcing Invariant I7 across `pumice-cas`, `pumice-daemon`, and `pumice-cli`.
//!
//! Rejects path traversal (`..`), leading `/` and Windows prefixes, hard links, device/FIFO nodes,
//! symlink escape chains (multi-hop and dangling), symlink overwrites, and count/byte bombs.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

use crate::types::Compression;

/// Default maximum total decompressed bytes accepted from an untrusted archive (512 MiB).
pub const DEFAULT_MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum entry count accepted from an untrusted archive.
pub const DEFAULT_MAX_COPY_FILES: u32 = 50_000;

const MAX_SYMLINK_RESOLVE_DEPTH: usize = 32;

/// Resource limits enforced on untrusted archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    pub max_bytes: u64,
    pub max_files: u32,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_COPY_BYTES,
            max_files: DEFAULT_MAX_COPY_FILES,
        }
    }
}

impl ExtractLimits {
    /// Apply request-provided limits, substituting defaults when `0` is passed.
    #[must_use]
    pub const fn from_request(max_bytes: u64, max_files: u32) -> Self {
        Self {
            max_bytes: if max_bytes == 0 {
                DEFAULT_MAX_COPY_BYTES
            } else {
                max_bytes
            },
            max_files: if max_files == 0 {
                DEFAULT_MAX_COPY_FILES
            } else {
                max_files
            },
        }
    }
}

/// Summary statistics returned after validating or extracting a tar archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveStats {
    pub total_bytes: u64,
    pub total_files: u64,
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

/// Validate a guest filesystem path supplied by a gRPC or CLI request.
pub fn validate_guest_path(guest_path: &str) -> io::Result<()> {
    if guest_path.is_empty() {
        return Err(invalid_data("guest_path must not be empty"));
    }
    if guest_path.contains('\0') {
        return Err(invalid_data("guest_path must not contain NUL bytes"));
    }
    if !guest_path.starts_with('/') {
        return Err(invalid_data(format!(
            "guest_path must be absolute: {guest_path}"
        )));
    }
    if Path::new(guest_path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(invalid_data(format!(
            "guest_path must not contain '..': {guest_path}"
        )));
    }
    Ok(())
}

/// Validate an untrusted `.tar` or `.tar.gz` byte slice in memory without writing to disk.
pub fn validate_tar_bytes(
    data: &[u8],
    compression: Compression,
    limits: ExtractLimits,
) -> io::Result<ArchiveStats> {
    match compression {
        Compression::Gzip => validate_tar_reader(GzDecoder::new(data), limits),
        Compression::None => validate_tar_reader(data, limits),
    }
}

/// Safely extract a `.tar` or `.tar.gz` byte payload into `dest_root` enforcing Invariant I7.
pub fn extract_tar_safe(
    dest_root: &Path,
    data: &[u8],
    compression: Compression,
    limits: ExtractLimits,
) -> io::Result<ArchiveStats> {
    extract_tar_bytes_opts(dest_root, data, compression, limits, true)
}

/// Safely extract a `.tar` or `.tar.gz` file into `dest_root`, rejecting symlinks altogether
/// (used for offline asset bundles that must contain only regular files and directories).
pub fn extract_tar_file_no_symlinks(
    archive_path: &Path,
    dest_root: &Path,
    limits: ExtractLimits,
) -> io::Result<ArchiveStats> {
    let mut probe = [0u8; 2];
    let mut f = File::open(archive_path)?;
    let n = f.read(&mut probe)?;
    drop(f);

    fs::create_dir_all(dest_root)?;
    let canonical_root = fs::canonicalize(dest_root)?;
    let file = File::open(archive_path)?;
    if n == 2 && probe == [0x1f, 0x8b] {
        extract_tar_reader(&canonical_root, GzDecoder::new(file), limits, false)
    } else {
        extract_tar_reader(&canonical_root, file, limits, false)
    }
}

fn extract_tar_bytes_opts(
    dest_root: &Path,
    data: &[u8],
    compression: Compression,
    limits: ExtractLimits,
    allow_symlinks: bool,
) -> io::Result<ArchiveStats> {
    fs::create_dir_all(dest_root)?;
    let canonical_root = fs::canonicalize(dest_root)?;
    match compression {
        Compression::Gzip => extract_tar_reader(
            &canonical_root,
            GzDecoder::new(data),
            limits,
            allow_symlinks,
        ),
        Compression::None => extract_tar_reader(&canonical_root, data, limits, allow_symlinks),
    }
}

fn validate_tar_reader<R: Read>(reader: R, limits: ExtractLimits) -> io::Result<ArchiveStats> {
    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut total_entries: u64 = 0;
    let mut total_files: u64 = 0;
    let mut seen_symlinks: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut seen_non_dirs: BTreeSet<PathBuf> = BTreeSet::new();

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        let rel_path = sanitize_relative_path(&raw_path)?;

        if rel_path.as_os_str().is_empty() {
            if entry_type == EntryType::Directory {
                continue;
            }
            return Err(invalid_data(
                "unsafe tar entry rejected: empty relative path",
            ));
        }

        total_entries = total_entries.saturating_add(1);
        if total_entries > u64::from(limits.max_files) {
            return Err(invalid_data(format!(
                "archive exceeds max_files limit ({})",
                limits.max_files
            )));
        }

        check_virtual_ancestors(&rel_path, &seen_symlinks, &seen_non_dirs)?;
        if seen_symlinks.contains_key(&rel_path) {
            return Err(invalid_data(format!(
                "unsafe tar entry rejected: refuses to overwrite symlink {}",
                rel_path.display()
            )));
        }

        match entry_type {
            EntryType::Directory => {}
            EntryType::Regular | EntryType::Continuous => {
                total_files = total_files.saturating_add(1);
                let remaining = limits.max_bytes.saturating_sub(total_bytes);
                let actual = copy_with_limit(&mut entry, &mut io::sink(), remaining)?;
                total_bytes = total_bytes.saturating_add(actual);
                seen_non_dirs.insert(rel_path);
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()?
                    .ok_or_else(|| invalid_data("tar symlink missing target"))?
                    .into_owned();
                validate_virtual_symlink(&rel_path, &link_target, &seen_symlinks)?;
                seen_symlinks.insert(rel_path.clone(), link_target);
                seen_non_dirs.insert(rel_path);
            }
            EntryType::Link => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: hard links are not allowed ({})",
                    raw_path.display()
                )));
            }
            other => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: unsupported type {other:?} ({})",
                    raw_path.display()
                )));
            }
        }
    }

    Ok(ArchiveStats {
        total_bytes,
        total_files,
    })
}

fn extract_tar_reader<R: Read>(
    canonical_root: &Path,
    reader: R,
    limits: ExtractLimits,
    allow_symlinks: bool,
) -> io::Result<ArchiveStats> {
    let mut archive = Archive::new(reader);
    let mut total_bytes: u64 = 0;
    let mut total_entries: u64 = 0;
    let mut total_files: u64 = 0;

    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let raw_path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        let rel_path = sanitize_relative_path(&raw_path)?;

        if rel_path.as_os_str().is_empty() {
            if entry_type == EntryType::Directory {
                continue;
            }
            return Err(invalid_data(
                "unsafe tar entry rejected: empty relative path",
            ));
        }

        total_entries = total_entries.saturating_add(1);
        if total_entries > u64::from(limits.max_files) {
            return Err(invalid_data(format!(
                "archive exceeds max_files limit ({})",
                limits.max_files
            )));
        }

        ensure_no_symlink_components(canonical_root, &rel_path)?;

        match entry_type {
            EntryType::Directory => {
                let target = create_dir_chain_no_symlinks(canonical_root, &rel_path)?;
                if let Ok(mode) = entry.header().mode() {
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
                }
            }
            EntryType::Regular | EntryType::Continuous => {
                total_files = total_files.saturating_add(1);
                let parent_dir = match rel_path.parent() {
                    Some(rel_parent) if !rel_parent.as_os_str().is_empty() => {
                        create_dir_chain_no_symlinks(canonical_root, rel_parent)?
                    }
                    _ => canonical_root.to_path_buf(),
                };
                let leaf = rel_path
                    .file_name()
                    .ok_or_else(|| invalid_data("tar regular file missing filename"))?;
                let target = parent_dir.join(leaf);

                if let Ok(meta) = fs::symlink_metadata(&target)
                    && meta.file_type().is_symlink()
                {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: refuses to overwrite symlink {}",
                        target.display()
                    )));
                }

                let mut out = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&target)?;

                let remaining = limits.max_bytes.saturating_sub(total_bytes);
                let written = copy_with_limit(&mut entry, &mut out, remaining)?;
                total_bytes = total_bytes.saturating_add(written);

                if let Ok(mode) = entry.header().mode() {
                    let _ = out.set_permissions(fs::Permissions::from_mode(mode & 0o777));
                }
            }
            EntryType::Symlink => {
                if !allow_symlinks {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: symlinks are not allowed ({})",
                        raw_path.display()
                    )));
                }
                let link_target = entry
                    .link_name()?
                    .ok_or_else(|| invalid_data("tar symlink missing target"))?
                    .into_owned();
                let parent_dir = match rel_path.parent() {
                    Some(rel_parent) if !rel_parent.as_os_str().is_empty() => {
                        create_dir_chain_no_symlinks(canonical_root, rel_parent)?
                    }
                    _ => canonical_root.to_path_buf(),
                };
                validate_symlink_target_on_disk(
                    canonical_root,
                    &parent_dir,
                    &rel_path,
                    &link_target,
                )?;
                let leaf = rel_path
                    .file_name()
                    .ok_or_else(|| invalid_data("tar symlink missing filename"))?;
                let target = parent_dir.join(leaf);
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_symlink() {
                        return Err(invalid_data(format!(
                            "unsafe tar entry rejected: refuses to overwrite existing symlink {}",
                            target.display()
                        )));
                    }
                    fs::remove_file(&target)?;
                }
                symlink(&link_target, &target)?;
            }
            EntryType::Link => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: hard links are not allowed ({})",
                    raw_path.display()
                )));
            }
            other => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: unsupported type {other:?} ({})",
                    raw_path.display()
                )));
            }
        }
    }

    Ok(ArchiveStats {
        total_bytes,
        total_files,
    })
}

fn sanitize_relative_path(path: &Path) -> io::Result<PathBuf> {
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: path traversal component in {}",
                    path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: absolute path in {}",
                    path.display()
                )));
            }
        }
    }
    Ok(clean)
}

fn check_virtual_ancestors(
    rel_path: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
    seen_non_dirs: &BTreeSet<PathBuf>,
) -> io::Result<()> {
    let mut cur = PathBuf::new();
    let mut comps = rel_path.components().peekable();
    while let Some(comp) = comps.next() {
        let Component::Normal(part) = comp else {
            return Err(invalid_data(format!(
                "unsafe tar entry rejected: non-normal component in {}",
                rel_path.display()
            )));
        };
        cur.push(part);
        if comps.peek().is_some() {
            if seen_symlinks.contains_key(&cur) {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: {} traverses symlink {}",
                    rel_path.display(),
                    cur.display()
                )));
            }
            if seen_non_dirs.contains(&cur) {
                return Err(invalid_data(format!(
                    "unsafe tar entry rejected: ancestor {} is not a directory",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_virtual_symlink(
    link_path: &Path,
    link_target: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
) -> io::Result<()> {
    if link_target.is_absolute() {
        return Err(invalid_data(format!(
            "unsafe tar symlink rejected: absolute target {}",
            link_target.display()
        )));
    }
    let parent = link_path.parent().unwrap_or_else(|| Path::new(""));
    let mut stack: Vec<OsString> = parent
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p.to_os_string()),
            _ => None,
        })
        .collect();
    resolve_virtual_components(&mut stack, link_path, link_target, seen_symlinks, 0)
}

fn resolve_virtual_components(
    stack: &mut Vec<OsString>,
    link_path: &Path,
    target: &Path,
    seen_symlinks: &BTreeMap<PathBuf, PathBuf>,
    depth: usize,
) -> io::Result<()> {
    if depth > MAX_SYMLINK_RESOLVE_DEPTH {
        return Err(invalid_data(format!(
            "unsafe tar symlink rejected: symlink loop resolving {}",
            link_path.display()
        )));
    }
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                stack.push(p.to_os_string());
                let cur: PathBuf = stack.iter().collect();
                if let Some(next_target) = seen_symlinks.get(&cur) {
                    stack.pop();
                    resolve_virtual_components(
                        stack,
                        link_path,
                        next_target,
                        seen_symlinks,
                        depth + 1,
                    )?;
                }
            }
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(invalid_data(format!(
                        "unsafe tar symlink rejected: {} -> {} escapes root",
                        link_path.display(),
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_data(format!(
                    "unsafe tar symlink rejected: absolute target {}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_components(canonical_root: &Path, rel_path: &Path) -> io::Result<()> {
    let mut cur = canonical_root.to_path_buf();
    let mut components = rel_path.components().peekable();
    while let Some(comp) = components.next() {
        let Component::Normal(part) = comp else {
            return Err(invalid_data(format!(
                "unsafe tar entry rejected: non-normal component in {}",
                rel_path.display()
            )));
        };
        let is_leaf = components.peek().is_none();
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: {} traverses or overwrites symlink {}",
                        rel_path.display(),
                        cur.display()
                    )));
                }
                if !is_leaf && !meta.is_dir() {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn create_dir_chain_no_symlinks(canonical_root: &Path, rel_dir: &Path) -> io::Result<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    for comp in rel_dir.components() {
        let Component::Normal(part) = comp else {
            return Err(invalid_data(format!(
                "unsafe tar entry rejected: non-normal directory component in {}",
                rel_dir.display()
            )));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: ancestor {} is a symlink",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(invalid_data(format!(
                        "unsafe tar entry rejected: ancestor {} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => fs::create_dir(&cur)?,
            Err(err) => return Err(err),
        }
    }
    let resolved = fs::canonicalize(&cur)?;
    if !resolved.starts_with(canonical_root) {
        return Err(invalid_data(format!(
            "unsafe tar entry rejected: {} escapes destination root {}",
            cur.display(),
            canonical_root.display()
        )));
    }
    Ok(resolved)
}

fn validate_symlink_target_on_disk(
    canonical_root: &Path,
    canonical_parent: &Path,
    link_path: &Path,
    link_target: &Path,
) -> io::Result<()> {
    if link_target.is_absolute() {
        return Err(invalid_data(format!(
            "unsafe tar symlink rejected: absolute target {}",
            link_target.display()
        )));
    }
    let mut normalized = canonical_parent.to_path_buf();
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                normalized.push(p);
                if let Ok(meta) = fs::symlink_metadata(&normalized)
                    && meta.file_type().is_symlink()
                {
                    let resolved = fs::canonicalize(&normalized)?;
                    if !resolved.starts_with(canonical_root) {
                        return Err(invalid_data(format!(
                            "unsafe tar symlink rejected: {} -> {} escapes root",
                            link_path.display(),
                            link_target.display()
                        )));
                    }
                    normalized = resolved;
                }
            }
            Component::ParentDir => {
                if !normalized.pop() || !normalized.starts_with(canonical_root) {
                    return Err(invalid_data(format!(
                        "unsafe tar symlink rejected: {} -> {} escapes root",
                        link_path.display(),
                        link_target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid_data(format!(
                    "unsafe tar symlink rejected: absolute component in {}",
                    link_target.display()
                )));
            }
        }
    }
    if !normalized.starts_with(canonical_root) {
        return Err(invalid_data(format!(
            "unsafe tar symlink rejected: {} -> {} escapes root",
            link_path.display(),
            link_target.display()
        )));
    }
    Ok(())
}

fn copy_with_limit<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    remaining: u64,
) -> io::Result<u64> {
    let mut buf = [0u8; 16 * 1024];
    let mut written: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk_len = u64::try_from(n).unwrap_or(u64::MAX);
        written = written.saturating_add(chunk_len);
        if written > remaining {
            return Err(invalid_data("archive exceeds max_bytes limit"));
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tar::{Builder, Header};

    fn make_raw_tar_with_path(
        raw_name: &[u8],
        entry_type: EntryType,
        link: Option<&str>,
    ) -> Vec<u8> {
        let mut hdr = Header::new_gnu();
        hdr.set_size(0);
        hdr.set_mode(0o644);
        hdr.set_entry_type(entry_type);
        let bytes = hdr.as_mut_bytes();
        bytes[..raw_name.len()].copy_from_slice(raw_name);
        if let Some(target) = link {
            let tb = target.as_bytes();
            bytes[157..157 + tb.len()].copy_from_slice(tb);
        }
        hdr.set_cksum();

        let mut out = Vec::new();
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(&[0u8; 1024]);
        out
    }

    #[test]
    fn rejects_path_traversal_and_absolute_paths() {
        let trav = make_raw_tar_with_path(b"../escape.txt", EntryType::Regular, None);
        let err =
            validate_tar_bytes(&trav, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("path traversal"), "err={err}");

        let abs = make_raw_tar_with_path(b"/etc/passwd", EntryType::Regular, None);
        let err =
            validate_tar_bytes(&abs, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("absolute path"), "err={err}");
    }

    #[test]
    fn rejects_symlink_chain_tar_slip_in_memory_and_on_disk() {
        let mut builder = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "d", ".").unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "d/pwn", "../escaped.txt")
            .unwrap();

        let mut h3 = Header::new_gnu();
        h3.set_size(6);
        h3.set_mode(0o644);
        h3.set_entry_type(EntryType::Regular);
        builder.append_data(&mut h3, "pwn", &b"pwned!"[..]).unwrap();

        let raw_tar = builder.into_inner().unwrap();

        let mem_err =
            validate_tar_bytes(&raw_tar, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(mem_err.to_string().contains("symlink"), "err={mem_err}");

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let disk_err =
            extract_tar_safe(&dest, &raw_tar, Compression::None, ExtractLimits::default())
                .unwrap_err();
        assert!(disk_err.to_string().contains("symlink"), "err={disk_err}");
        assert!(!outer.path().join("escaped.txt").exists());
    }

    #[test]
    fn rejects_multi_hop_symlink_escape() {
        let mut builder = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        builder.append_link(&mut h1, "a/b/sub", "../..").unwrap();

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        builder
            .append_link(&mut h2, "a/b/esc", "sub/../escaped.txt")
            .unwrap();

        let raw = builder.into_inner().unwrap();
        let mem_err =
            validate_tar_bytes(&raw, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(
            mem_err.to_string().contains("escapes root"),
            "err={mem_err}"
        );

        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        let disk_err =
            extract_tar_safe(&dest, &raw, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(
            disk_err.to_string().contains("escapes root"),
            "err={disk_err}"
        );
    }

    #[test]
    fn rejects_dangling_symlink_overwrite_hardlinks_devices_limits_and_disallowed_symlinks() {
        let outer = tempfile::tempdir().unwrap();
        let dest = outer.path().join("dest");
        fs::create_dir_all(&dest).unwrap();
        symlink("../escaped.txt", dest.join("pwn")).unwrap();

        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_gnu();
        h.set_size(4);
        h.set_mode(0o644);
        h.set_entry_type(EntryType::Regular);
        b.append_data(&mut h, "pwn", &b"boom"[..]).unwrap();
        let raw = b.into_inner().unwrap();
        let err =
            extract_tar_safe(&dest, &raw, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("symlink"), "err={err}");
        assert!(!outer.path().join("escaped.txt").exists());

        let hard = make_raw_tar_with_path(b"link", EntryType::Link, Some("target"));
        let err =
            validate_tar_bytes(&hard, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("hard links"), "err={err}");

        let fifo = make_raw_tar_with_path(b"pipe", EntryType::Fifo, None);
        let err =
            validate_tar_bytes(&fifo, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("unsupported type"), "err={err}");

        let cdev = make_raw_tar_with_path(b"null", EntryType::Char, None);
        let err =
            validate_tar_bytes(&cdev, Compression::None, ExtractLimits::default()).unwrap_err();
        assert!(err.to_string().contains("unsupported type"), "err={err}");

        let mut b2 = Builder::new(Vec::new());
        for i in 0..3 {
            let mut hdr = Header::new_gnu();
            hdr.set_size(10);
            hdr.set_mode(0o644);
            hdr.set_entry_type(EntryType::Regular);
            b2.append_data(&mut hdr, format!("f{i}.txt"), &[b'x'; 10][..])
                .unwrap();
        }
        let raw2 = b2.into_inner().unwrap();
        let count_err = validate_tar_bytes(
            &raw2,
            Compression::None,
            ExtractLimits {
                max_bytes: 1024,
                max_files: 2,
            },
        )
        .unwrap_err();
        assert!(
            count_err.to_string().contains("max_files"),
            "err={count_err}"
        );

        let size_err = validate_tar_bytes(
            &raw2,
            Compression::None,
            ExtractLimits {
                max_bytes: 20,
                max_files: 10,
            },
        )
        .unwrap_err();
        assert!(size_err.to_string().contains("max_bytes"), "err={size_err}");

        let sym_tar = outer.path().join("in-tree-sym.tar");
        {
            let f = File::create(&sym_tar).unwrap();
            let mut sb = Builder::new(f);
            let mut sh = Header::new_gnu();
            sh.set_size(0);
            sh.set_mode(0o777);
            sh.set_entry_type(EntryType::Symlink);
            sb.append_link(&mut sh, "alias", "real").unwrap();
            sb.finish().unwrap();
        }
        let sym_dest = outer.path().join("no-sym-dest");
        let sym_err = extract_tar_file_no_symlinks(&sym_tar, &sym_dest, ExtractLimits::default())
            .unwrap_err();
        assert!(sym_err.to_string().contains("symlinks are not allowed"));
    }

    #[test]
    fn validates_and_extracts_gzip_tar_archive() {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = Builder::new(encoder);
        let mut hdr = Header::new_gnu();
        hdr.set_size(5);
        hdr.set_mode(0o644);
        hdr.set_entry_type(EntryType::Regular);
        builder
            .append_data(&mut hdr, "hello.txt", &b"hello"[..])
            .unwrap();
        let gzipped = builder.into_inner().unwrap().finish().unwrap();

        let stats = validate_tar_bytes(&gzipped, Compression::Gzip, ExtractLimits::default())
            .expect("valid gzipped tar");
        assert_eq!(stats.total_bytes, 5);
        assert_eq!(stats.total_files, 1);

        let dest = tempfile::tempdir().unwrap();
        let extracted = extract_tar_safe(
            dest.path(),
            &gzipped,
            Compression::Gzip,
            ExtractLimits::default(),
        )
        .expect("extract gzipped tar");
        assert_eq!(extracted, stats);
        assert_eq!(fs::read(dest.path().join("hello.txt")).unwrap(), b"hello");
    }
}

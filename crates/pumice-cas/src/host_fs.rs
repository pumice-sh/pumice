//! Hardened host filesystem operations enforcing `O_NOFOLLOW` and canonical root confinement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{CasError, Result};
use crate::object::FlatEntry;
use crate::path_guard::{reject_special_file_type, validate_rel_path_policy};
use crate::types::{CasLimits, Digest, EntryMode, GitDirPolicy, RelPath};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Whether [`ensure_no_symlink_components`] rejects a symlink at the leaf component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafSymlinkCheck {
    Reject,
    Allow,
}

/// Counters collected while safely walking a host directory.
#[derive(Debug, Default)]
pub(crate) struct WalkCounters {
    pub(crate) seen_entries: u64,
    pub(crate) files: u64,
    pub(crate) dirs: u64,
    pub(crate) symlinks: u64,
    pub(crate) total_bytes: u64,
}

/// Canonicalize an existing root directory and verify it is a directory.
pub(crate) fn canonicalize_root(root: &Path) -> Result<PathBuf> {
    let canonical = fs::canonicalize(root)
        .map_err(|e| CasError::io(format!("canonicalize root {}", root.display()), e))?;
    let meta = fs::symlink_metadata(&canonical)
        .map_err(|e| CasError::io(format!("stat root {}", canonical.display()), e))?;
    if !meta.is_dir() {
        return Err(CasError::InvalidPath(format!(
            "workspace root is not a directory: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Ensure no ancestor component of `rel` under `canonical_root` is a symlink or non-directory.
pub(crate) fn ensure_no_symlink_components(
    canonical_root: &Path,
    rel: &RelPath,
    leaf_check: LeafSymlinkCheck,
) -> Result<()> {
    let mut cur = canonical_root.to_path_buf();
    let mut segments = rel.segments().peekable();
    while let Some(seg) = segments.next() {
        let is_leaf = segments.peek().is_none();
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !is_leaf || leaf_check == LeafSymlinkCheck::Reject {
                        return Err(CasError::UnsafePath(format!(
                            "{rel} traverses or overwrites symlink {}",
                            cur.display()
                        )));
                    }
                } else if !is_leaf && !meta.is_dir() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor {} of {rel} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(CasError::io(format!("inspect path {}", cur.display()), err));
            }
        }
    }
    Ok(())
}

/// Create a chain of subdirectories under `canonical_root`, rejecting any symlink or non-directory.
pub(crate) fn create_dir_chain_no_symlinks(
    canonical_root: &Path,
    rel_dir: &RelPath,
) -> Result<PathBuf> {
    let mut cur = canonical_root.to_path_buf();
    for seg in rel_dir.segments() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor directory {} is a symlink",
                        cur.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(CasError::UnsafePath(format!(
                        "ancestor {} is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| CasError::io(format!("create directory {}", cur.display()), e))?;
            }
            Err(err) => {
                return Err(CasError::io(
                    format!("inspect directory {}", cur.display()),
                    err,
                ));
            }
        }
    }

    let resolved = fs::canonicalize(&cur)
        .map_err(|e| CasError::io(format!("canonicalize directory {}", cur.display()), e))?;
    if !resolved.starts_with(canonical_root) {
        return Err(CasError::UnsafePath(format!(
            "directory {} escapes root {}",
            cur.display(),
            canonical_root.display()
        )));
    }
    Ok(resolved)
}

/// Open an existing regular file under `canonical_root` for reading with `O_NOFOLLOW`.
pub(crate) fn open_file_nofollow_read(canonical_root: &Path, rel: &RelPath) -> Result<File> {
    let full = canonical_root.join(rel.to_path_buf());
    #[cfg(target_os = "linux")]
    let file = match linux_openat2::open_file_beneath(canonical_root, rel)? {
        Some(file) => file,
        None => open_file_nofollow_read_fallback(canonical_root, rel, &full)?,
    };
    #[cfg(not(target_os = "linux"))]
    let file = open_file_nofollow_read_fallback(canonical_root, rel, &full)?;

    let meta = file
        .metadata()
        .map_err(|e| CasError::io(format!("fstat {}", full.display()), e))?;
    reject_special_file_type(&full, meta.file_type())?;
    if !meta.is_file() {
        return Err(CasError::UnsafePath(format!(
            "expected regular file at {}",
            full.display()
        )));
    }
    Ok(file)
}

fn open_file_nofollow_read_fallback(
    canonical_root: &Path,
    rel: &RelPath,
    full: &Path,
) -> Result<File> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(full)
        .map_err(|e| {
            if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                CasError::UnsafePath(format!("O_NOFOLLOW rejected {}: {e}", full.display()))
            } else {
                CasError::io(format!("open file with O_NOFOLLOW {}", full.display()), e)
            }
        })
}

/// Atomically write a regular file under `canonical_root` using `O_NOFOLLOW` temp file + rename.
pub(crate) fn write_file_atomic_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    content: &[u8],
    mode: EntryMode,
) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    let parent_rel = rel.parent();
    let parent_dir = match parent_rel.as_ref() {
        Some(parent) => create_dir_chain_no_symlinks(canonical_root, parent)?,
        None => canonical_root.to_path_buf(),
    };
    let target = parent_dir.join(rel.file_name());
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".pumice-cas-tmp-{}-{seq}", std::process::id());

    #[cfg(target_os = "linux")]
    if let Some(parent_fd) =
        linux_openat2::open_parent_dir_beneath(canonical_root, parent_rel.as_ref())?
    {
        return linux_openat2::write_file_atomic_in_dir(
            &parent_fd,
            rel.file_name(),
            &tmp_name,
            content,
            mode,
            &target,
        );
    }

    write_file_atomic_nofollow_fallback(&parent_dir, &target, &tmp_name, content, mode)
}

fn write_file_atomic_nofollow_fallback(
    parent_dir: &Path,
    target: &Path,
    tmp_name: &str,
    content: &[u8],
    mode: EntryMode,
) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite symlink {}",
                target.display()
            )));
        }
        if meta.is_dir() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite directory with file at {}",
                target.display()
            )));
        }
    }

    let tmp_path = parent_dir.join(tmp_name);

    let write_res = (|| -> Result<()> {
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| CasError::io(format!("create temp file {}", tmp_path.display()), e))?;
        out.write_all(content)
            .map_err(|e| CasError::io(format!("write temp file {}", tmp_path.display()), e))?;
        out.set_permissions(fs::Permissions::from_mode(mode.bits()))
            .map_err(|e| CasError::io(format!("chmod temp file {}", tmp_path.display()), e))?;
        drop(out);

        fs::rename(&tmp_path, target).map_err(|e| {
            CasError::io(
                format!(
                    "atomic rename {} -> {}",
                    tmp_path.display(),
                    target.display()
                ),
                e,
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Safely create a symlink under `canonical_root` after on-disk confinement validation.
pub(crate) fn create_symlink_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    target: &str,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let parent_dir = match rel.parent() {
        Some(parent) => create_dir_chain_no_symlinks(canonical_root, &parent)?,
        None => canonical_root.to_path_buf(),
    };
    validate_symlink_target_on_disk(
        canonical_root,
        &parent_dir,
        rel,
        target,
        max_depth,
        git_policy,
    )?;

    let dest = parent_dir.join(rel.file_name());
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() {
            let existing = fs::read_link(&dest)
                .map_err(|e| CasError::io(format!("read_link {}", dest.display()), e))?;
            if existing == Path::new(target) {
                return Ok(());
            }
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite existing symlink {}",
                dest.display()
            )));
        }
        if meta.is_dir() {
            return Err(CasError::UnsafePath(format!(
                "refusing to overwrite directory with symlink {}",
                dest.display()
            )));
        }
        fs::remove_file(&dest).map_err(|e| {
            CasError::io(format!("remove file before symlink {}", dest.display()), e)
        })?;
    }

    symlink(target, &dest)
        .map_err(|e| CasError::io(format!("create symlink {} -> {target}", dest.display()), e))
}

/// Validate a symlink target against the on-disk directory hierarchy under `canonical_root`.
///
/// Uses iterative `read_link` component resolution instead of `fs::canonicalize` so valid chained
/// or dangling relative symlinks staying within `canonical_root` are accepted regardless of
/// materialization order, while escapes, cycles, and `.git` traversals are rejected.
pub(crate) fn validate_symlink_target_on_disk(
    canonical_root: &Path,
    canonical_parent: &Path,
    rel_link: &RelPath,
    target: &str,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    if target.is_empty() || target.contains('\0') {
        return Err(CasError::UnsafePath(format!(
            "invalid symlink target for {rel_link}"
        )));
    }
    let link_target = Path::new(target);
    if link_target.is_absolute() {
        return Err(CasError::UnsafePath(format!(
            "absolute symlink target rejected: {rel_link} -> {target}"
        )));
    }

    let mut normalized = canonical_parent.to_path_buf();
    let mut hops = 0usize;
    resolve_on_disk_components(
        canonical_root,
        &mut normalized,
        rel_link,
        link_target,
        &mut hops,
        max_depth,
        git_policy,
    )?;

    if !normalized.starts_with(canonical_root) {
        return Err(CasError::UnsafePath(format!(
            "symlink {rel_link} -> {target} escapes root"
        )));
    }
    if git_policy == GitDirPolicy::Protect
        && let Ok(rel_resolved) = normalized.strip_prefix(canonical_root)
        && rel_resolved.components().any(|c| {
            matches!(c, Component::Normal(s) if s.to_str().is_some_and(|v| v.eq_ignore_ascii_case(".git")))
        })
    {
        return Err(CasError::ProtectedPath(format!(
            "symlink {rel_link} -> {target} resolves into protected .git path"
        )));
    }

    Ok(())
}

fn resolve_on_disk_components(
    canonical_root: &Path,
    normalized: &mut PathBuf,
    rel_link: &RelPath,
    target: &Path,
    hops: &mut usize,
    max_depth: usize,
    git_policy: GitDirPolicy,
) -> Result<()> {
    for comp in target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(p) => {
                if git_policy == GitDirPolicy::Protect
                    && p.to_str().is_some_and(|s| s.eq_ignore_ascii_case(".git"))
                {
                    return Err(CasError::ProtectedPath(format!(
                        "symlink {rel_link} -> {} references protected .git component",
                        target.display()
                    )));
                }
                normalized.push(p);
                if let Ok(meta) = fs::symlink_metadata(&*normalized)
                    && meta.file_type().is_symlink()
                {
                    *hops += 1;
                    if *hops > max_depth {
                        return Err(CasError::UnsafePath(format!(
                            "symlink depth exceeded on disk for {rel_link}"
                        )));
                    }
                    let next_target = fs::read_link(&*normalized).map_err(|e| {
                        CasError::io(format!("read_link {}", normalized.display()), e)
                    })?;
                    if next_target.is_absolute() {
                        return Err(CasError::UnsafePath(format!(
                            "symlink {rel_link} traverses absolute symlink {}",
                            normalized.display()
                        )));
                    }
                    normalized.pop();
                    resolve_on_disk_components(
                        canonical_root,
                        normalized,
                        rel_link,
                        &next_target,
                        hops,
                        max_depth,
                        git_policy,
                    )?;
                }
            }
            Component::ParentDir => {
                if *normalized == canonical_root
                    || !normalized.pop()
                    || !normalized.starts_with(canonical_root)
                {
                    return Err(CasError::UnsafePath(format!(
                        "symlink {rel_link} -> {} escapes root",
                        target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(CasError::UnsafePath(format!(
                    "absolute symlink component rejected: {rel_link} -> {}",
                    target.display()
                )));
            }
        }
    }
    Ok(())
}

/// Safely set permission bits on an existing non-symlink directory under `canonical_root`.
pub(crate) fn set_dir_mode_nofollow(
    canonical_root: &Path,
    rel: &RelPath,
    mode: EntryMode,
) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Reject)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| CasError::io(format!("stat dir {}", full.display()), e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CasError::UnsafePath(format!(
            "refusing to chmod non-directory {}",
            full.display()
        )));
    }
    fs::set_permissions(&full, fs::Permissions::from_mode(mode.bits()))
        .map_err(|e| CasError::io(format!("chmod dir {}", full.display()), e))
}

/// If an existing non-symlink directory at `rel` lacks owner `rwx` (`0o700`), temporarily add
/// `0o700` and return its original masked [`EntryMode`] so the caller can restore it afterward.
pub(crate) fn ensure_dir_owner_writable(
    canonical_root: &Path,
    rel: &RelPath,
) -> Result<Option<EntryMode>> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(CasError::io(format!("stat dir {}", full.display()), e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Ok(None);
    }
    let orig = EntryMode::from_raw(meta.permissions().mode());
    if (orig.bits() & 0o700) == 0o700 {
        return Ok(None);
    }
    let writable = EntryMode::from_raw(orig.bits() | 0o700);
    fs::set_permissions(&full, fs::Permissions::from_mode(writable.bits()))
        .map_err(|e| CasError::io(format!("temporarily chmod dir {}", full.display()), e))?;
    Ok(Some(orig))
}

/// Remove a file, symlink, or empty directory under `canonical_root` without following symlinks.
pub(crate) fn remove_path_nofollow(canonical_root: &Path, rel: &RelPath) -> Result<()> {
    let full = canonical_root.join(rel.to_path_buf());
    #[cfg(target_os = "linux")]
    {
        let parent_rel = rel.parent();
        match linux_openat2::open_parent_dir_beneath(canonical_root, parent_rel.as_ref()) {
            Ok(Some(parent_fd)) => {
                return linux_openat2::remove_path_in_dir(&parent_fd, rel.file_name(), &full);
            }
            Ok(None) => {}
            Err(CasError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }

    remove_path_nofollow_fallback(canonical_root, rel, &full)
}

fn remove_path_nofollow_fallback(canonical_root: &Path, rel: &RelPath, full: &Path) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    match fs::symlink_metadata(full) {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                match fs::remove_dir(full) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => Ok(()),
                    Err(err) => Err(CasError::io(
                        format!("remove directory {}", full.display()),
                        err,
                    )),
                }
            } else {
                fs::remove_file(full)
                    .map_err(|e| CasError::io(format!("remove file {}", full.display()), e))
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CasError::io(
            format!("inspect path for removal {}", full.display()),
            err,
        )),
    }
}

/// Recursively remove a directory tree under `canonical_root` without following any symlinks.
pub(crate) fn remove_dir_tree_nofollow(canonical_root: &Path, rel: &RelPath) -> Result<()> {
    ensure_no_symlink_components(canonical_root, rel, LeafSymlinkCheck::Allow)?;
    let full = canonical_root.join(rel.to_path_buf());
    let meta = match fs::symlink_metadata(&full) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(CasError::io(format!("stat {}", full.display()), e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fs::remove_file(&full)
            .map_err(|e| CasError::io(format!("remove {}", full.display()), e));
    }

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o700) != 0o700 {
        fs::set_permissions(&full, fs::Permissions::from_mode(mode | 0o700))
            .map_err(|e| CasError::io(format!("chmod dir for removal {}", full.display()), e))?;
    }

    let entries =
        fs::read_dir(&full).map_err(|e| CasError::io(format!("read_dir {}", full.display()), e))?;
    for entry_res in entries {
        let entry =
            entry_res.map_err(|e| CasError::io(format!("read_dir entry {}", full.display()), e))?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(CasError::InvalidPath(format!(
                "non-UTF-8 entry in {}",
                full.display()
            )));
        };
        let child_rel = rel.join_segment(name_str)?;
        remove_dir_tree_nofollow(canonical_root, &child_rel)?;
    }

    fs::remove_dir(&full).map_err(|e| CasError::io(format!("remove_dir {}", full.display()), e))
}

/// Read up to `limit` bytes from `reader`, failing with [`CasError::LimitExceeded`] if exceeded.
pub(crate) fn read_bytes_with_limit<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CasError::io("read bounded stream", e))?;
        if n == 0 {
            break;
        }
        let chunk = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(chunk);
        if total > limit {
            return Err(CasError::LimitExceeded(format!(
                "stream exceeded byte limit ({limit})"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Canonical hardened host directory walker shared by CAS snapshotting and drift scanning.
///
/// Uses `symlink_metadata`, rejects special devices/FIFOs/sockets, opens regular files with
/// `O_NOFOLLOW`, enforces `limits` and `git_policy`, and delegates file-byte handling to
/// `on_file` (either persisting blobs or computing read-only digests).
pub(crate) fn walk_host_dir_safe<F>(
    canonical_root: &Path,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
    ignore_names: &BTreeSet<String>,
    on_file: &mut F,
) -> Result<(BTreeMap<RelPath, FlatEntry>, WalkCounters)>
where
    F: FnMut(&[u8]) -> Result<Digest>,
{
    let mut entries = BTreeMap::new();
    let mut counters = WalkCounters::default();
    walk_rec(
        canonical_root,
        None,
        limits,
        git_policy,
        ignore_names,
        &mut entries,
        &mut counters,
        on_file,
    )?;
    Ok((entries, counters))
}

#[expect(
    clippy::too_many_arguments,
    reason = "recursive directory walker threads immutable policies and mutable accumulators without heap wrapper"
)]
fn walk_rec<F>(
    canonical_root: &Path,
    rel_dir: Option<&RelPath>,
    limits: &CasLimits,
    git_policy: GitDirPolicy,
    ignore_names: &BTreeSet<String>,
    entries: &mut BTreeMap<RelPath, FlatEntry>,
    counters: &mut WalkCounters,
    on_file: &mut F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<Digest>,
{
    let cur_dir = match rel_dir {
        Some(rel) => canonical_root.join(rel.to_path_buf()),
        None => canonical_root.to_path_buf(),
    };

    let mut dir_entries: Vec<fs::DirEntry> = fs::read_dir(&cur_dir)
        .map_err(|e| CasError::io(format!("read_dir {}", cur_dir.display()), e))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| CasError::io(format!("read_dir entry {}", cur_dir.display()), e))?;
    dir_entries.sort_by_key(fs::DirEntry::file_name);

    for entry in dir_entries {
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            return Err(CasError::InvalidPath(format!(
                "non-UTF-8 filename in {}",
                cur_dir.display()
            )));
        };
        if ignore_names.contains(name) {
            continue;
        }

        let child_rel = match rel_dir {
            Some(parent) => parent.join_segment(name)?,
            None => RelPath::parse(name)?,
        };
        validate_rel_path_policy(&child_rel, limits, git_policy)?;

        counters.seen_entries = counters.seen_entries.saturating_add(1);
        if counters.seen_entries > u64::from(limits.max_files) {
            return Err(CasError::LimitExceeded(format!(
                "directory walk exceeded max_files ({})",
                limits.max_files
            )));
        }

        let child_path = cur_dir.join(name);
        let meta = fs::symlink_metadata(&child_path)
            .map_err(|e| CasError::io(format!("lstat {}", child_path.display()), e))?;
        let ft = meta.file_type();
        reject_special_file_type(&child_path, ft)?;

        if ft.is_symlink() {
            let raw_target = fs::read_link(&child_path)
                .map_err(|e| CasError::io(format!("read_link {}", child_path.display()), e))?;
            let target = raw_target
                .to_str()
                .ok_or_else(|| {
                    CasError::UnsafePath(format!("non-UTF-8 symlink target at {child_rel}"))
                })?
                .to_owned();
            entries.insert(child_rel, FlatEntry::Symlink { target });
            counters.symlinks = counters.symlinks.saturating_add(1);
        } else if ft.is_dir() {
            let mode = EntryMode::from_raw(meta.permissions().mode());
            entries.insert(child_rel.clone(), FlatEntry::Dir { mode });
            counters.dirs = counters.dirs.saturating_add(1);
            walk_rec(
                canonical_root,
                Some(&child_rel),
                limits,
                git_policy,
                ignore_names,
                entries,
                counters,
                on_file,
            )?;
        } else if ft.is_file() {
            let mut file = open_file_nofollow_read(canonical_root, &child_rel)?;
            let remaining = limits.max_bytes.saturating_sub(counters.total_bytes);
            let limit = remaining.min(limits.max_file_bytes);
            let bytes = read_bytes_with_limit(&mut file, limit)?;
            let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            counters.total_bytes = counters.total_bytes.saturating_add(size);

            let digest = on_file(&bytes)?;
            let mode = EntryMode::from_raw(meta.permissions().mode());
            entries.insert(child_rel, FlatEntry::File { digest, size, mode });
            counters.files = counters.files.saturating_add(1);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux_openat2 {
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write};
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    use crate::error::{CasError, Result};
    use crate::types::{EntryMode, RelPath};

    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_CONFINED: u64 = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;

    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    fn cstr(value: &str) -> Result<CString> {
        CString::new(value)
            .map_err(|_| CasError::InvalidPath(format!("NUL byte in path component {value:?}")))
    }

    fn open_root_dir(canonical_root: &Path) -> Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(canonical_root)
            .map_err(|e| CasError::io(format!("open root dir {}", canonical_root.display()), e))
    }

    /// Safe wrapper around `SYS_openat2` enforcing `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
    ///
    /// Returns `Ok(None)` when the kernel returns `ENOSYS` so callers can fall back to the
    /// component-wise `O_NOFOLLOW` walk on older/container kernels.
    pub(super) fn openat2_beneath(
        dir_fd: RawFd,
        rel: &str,
        flags: libc::c_int,
    ) -> std::result::Result<Option<File>, io::Error> {
        let c_rel = CString::new(rel).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in relative path")
        })?;
        let raw_flags = u32::try_from(flags)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid open flags"))?;
        let how = OpenHow {
            flags: u64::from(raw_flags),
            mode: 0,
            resolve: RESOLVE_CONFINED,
        };
        // SAFETY: `dir_fd` is an open directory descriptor, `c_rel` is NUL-terminated, and
        // `how` points to an initialized `OpenHow` struct matching `size_of::<OpenHow>()`.
        let ret = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir_fd,
                c_rel.as_ptr(),
                std::ptr::from_ref(&how),
                size_of::<OpenHow>(),
            )
        };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOSYS) {
                return Ok(None);
            }
            return Err(err);
        }
        let fd = RawFd::try_from(ret)
            .map_err(|_| io::Error::other("openat2 returned out-of-range file descriptor"))?;
        // SAFETY: `openat2` succeeded and returned a newly owned fd opened with `O_CLOEXEC`.
        let file = unsafe { File::from_raw_fd(fd) };
        Ok(Some(file))
    }

    fn map_openat2_error(err: io::Error, context: &str, rel_desc: &str) -> CasError {
        if matches!(
            err.raw_os_error(),
            Some(libc::ELOOP | libc::EXDEV | libc::ENOTDIR)
        ) {
            CasError::UnsafePath(format!("openat2 rejected {rel_desc}: {err}"))
        } else {
            CasError::io(context.to_owned(), err)
        }
    }

    pub(super) fn open_file_beneath(canonical_root: &Path, rel: &RelPath) -> Result<Option<File>> {
        let root_fd = open_root_dir(canonical_root)?;
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        match openat2_beneath(root_fd.as_raw_fd(), rel.as_str(), flags) {
            Ok(opt) => Ok(opt),
            Err(err) => {
                let full = canonical_root.join(rel.to_path_buf());
                Err(map_openat2_error(
                    err,
                    &format!("open file with openat2 {}", full.display()),
                    rel.as_str(),
                ))
            }
        }
    }

    pub(super) fn open_parent_dir_beneath(
        canonical_root: &Path,
        parent: Option<&RelPath>,
    ) -> Result<Option<File>> {
        let root_fd = open_root_dir(canonical_root)?;
        let Some(parent_rel) = parent else {
            return Ok(Some(root_fd));
        };
        let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        match openat2_beneath(root_fd.as_raw_fd(), parent_rel.as_str(), flags) {
            Ok(opt) => Ok(opt),
            Err(err) => {
                let full = canonical_root.join(parent_rel.to_path_buf());
                Err(map_openat2_error(
                    err,
                    &format!("open parent dir with openat2 {}", full.display()),
                    parent_rel.as_str(),
                ))
            }
        }
    }

    fn fstatat_nofollow(
        parent_fd: &File,
        name: &CString,
    ) -> std::result::Result<Option<libc::stat>, io::Error> {
        // SAFETY: `libc::stat` is a plain C struct; zero-initialization before `fstatat` is valid.
        let mut st: libc::stat = unsafe { zeroed() };
        // SAFETY: `parent_fd` is an open directory fd, `name` is NUL-terminated, and `st` is valid
        // writable memory for `libc::stat`.
        let rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name.as_ptr(),
                std::ptr::from_mut(&mut st),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(Some(st));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(err)
        }
    }

    pub(super) fn write_file_atomic_in_dir(
        parent_fd: &File,
        leaf: &str,
        tmp_name: &str,
        content: &[u8],
        mode: EntryMode,
        target_display: &Path,
    ) -> Result<()> {
        let c_leaf = cstr(leaf)?;
        let c_tmp = cstr(tmp_name)?;

        match fstatat_nofollow(parent_fd, &c_leaf) {
            Ok(Some(st)) => {
                let kind = st.st_mode & libc::S_IFMT;
                if kind == libc::S_IFLNK {
                    return Err(CasError::UnsafePath(format!(
                        "refusing to overwrite symlink {}",
                        target_display.display()
                    )));
                }
                if kind == libc::S_IFDIR {
                    return Err(CasError::UnsafePath(format!(
                        "refusing to overwrite directory with file at {}",
                        target_display.display()
                    )));
                }
            }
            Ok(None) => {}
            Err(err) => {
                return Err(CasError::io(
                    format!("stat target {}", target_display.display()),
                    err,
                ));
            }
        }

        // SAFETY: `parent_fd` is an open directory fd and `c_tmp` is a valid NUL-terminated name.
        let fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(CasError::io(
                format!("create temp file in {}", target_display.display()),
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: `openat` succeeded and returned a newly owned fd opened with `O_CLOEXEC`.
        let mut out = unsafe { File::from_raw_fd(fd) };

        let write_res = (|| -> Result<()> {
            out.write_all(content).map_err(|e| {
                CasError::io(
                    format!("write temp file for {}", target_display.display()),
                    e,
                )
            })?;
            out.set_permissions(fs::Permissions::from_mode(mode.bits()))
                .map_err(|e| {
                    CasError::io(
                        format!("chmod temp file for {}", target_display.display()),
                        e,
                    )
                })?;
            drop(out);

            // SAFETY: `parent_fd` is an open directory fd and both names are NUL-terminated.
            let rc = unsafe {
                libc::renameat(
                    parent_fd.as_raw_fd(),
                    c_tmp.as_ptr(),
                    parent_fd.as_raw_fd(),
                    c_leaf.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(CasError::io(
                    format!("atomic rename to {}", target_display.display()),
                    io::Error::last_os_error(),
                ));
            }
            Ok(())
        })();

        if write_res.is_err() {
            // SAFETY: Best-effort cleanup of temp file inside `parent_fd`.
            unsafe {
                let _ = libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
        }
        write_res
    }

    pub(super) fn remove_path_in_dir(
        parent_fd: &File,
        leaf: &str,
        target_display: &Path,
    ) -> Result<()> {
        let c_leaf = cstr(leaf)?;
        let st = match fstatat_nofollow(parent_fd, &c_leaf) {
            Ok(Some(st)) => st,
            Ok(None) => return Ok(()),
            Err(err) => {
                return Err(CasError::io(
                    format!("inspect path for removal {}", target_display.display()),
                    err,
                ));
            }
        };

        let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
        let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
        // SAFETY: `parent_fd` is an open directory fd and `c_leaf` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_leaf.as_ptr(), flags) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        if is_dir
            && (err.kind() == io::ErrorKind::DirectoryNotEmpty
                || matches!(err.raw_os_error(), Some(libc::ENOTEMPTY | libc::EEXIST)))
        {
            return Ok(());
        }
        Err(CasError::io(
            format!("remove path {}", target_display.display()),
            err,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn openat2_and_nofollow_helpers_enforce_beneath_and_no_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("ws");
        let outside = tmp.path().join("outside.txt");
        fs::create_dir_all(root.join("sub")).expect("mkdir");
        fs::write(&outside, b"secret").expect("write outside");
        fs::write(root.join("sub/ok.txt"), b"ok").expect("write ok");
        symlink(&outside, root.join("sub/link.txt")).expect("symlink leaf");
        symlink(tmp.path(), root.join("esc_dir")).expect("symlink dir");

        let canonical_root = canonicalize_root(&root).expect("canonical");

        let mut f =
            open_file_nofollow_read(&canonical_root, &RelPath::parse("sub/ok.txt").expect("rel"))
                .expect("read ok.txt");
        let mut content = String::new();
        f.read_to_string(&mut content).expect("read string");
        assert_eq!(content, "ok");

        let err = open_file_nofollow_read(
            &canonical_root,
            &RelPath::parse("sub/link.txt").expect("rel"),
        )
        .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let err = open_file_nofollow_read(
            &canonical_root,
            &RelPath::parse("esc_dir/outside.txt").expect("rel"),
        )
        .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let root_fd = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&canonical_root)
                .expect("open root");
            match linux_openat2::openat2_beneath(
                root_fd.as_raw_fd(),
                "../outside.txt",
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(Some(_)) => panic!("openat2 allowed ../outside.txt escape"),
                Ok(None) => {}
                Err(err) => assert_eq!(err.raw_os_error(), Some(libc::EXDEV)),
            }
        }

        let new_rel = RelPath::parse("sub/new.txt").expect("rel");
        write_file_atomic_nofollow(&canonical_root, &new_rel, b"v1", EntryMode::from_raw(0o640))
            .expect("atomic write");
        assert_eq!(
            fs::read_to_string(canonical_root.join("sub/new.txt")).expect("read new"),
            "v1"
        );
        remove_path_nofollow(&canonical_root, &new_rel).expect("remove new");
        assert!(!canonical_root.join("sub/new.txt").exists());

        let err = write_file_atomic_nofollow(
            &canonical_root,
            &RelPath::parse("sub/link.txt").expect("rel"),
            b"overwrite",
            EntryMode::regular_default(),
        )
        .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let err = open_file_nofollow_read(&canonical_root, &RelPath::parse("sub").expect("rel"))
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        remove_path_nofollow(
            &canonical_root,
            &RelPath::parse("missing/nested.txt").expect("rel"),
        )
        .expect("remove missing");
        symlink(&outside, canonical_root.join("top_link")).expect("top link");
        remove_path_nofollow(&canonical_root, &RelPath::parse("top_link").expect("rel"))
            .expect("remove top_link");
        assert!(outside.exists(), "outside target must remain untouched");
        assert!(!canonical_root.join("top_link").exists());

        let fb_rel = RelPath::parse("sub/fallback.txt").expect("rel");
        let fb_parent = canonical_root.join("sub");
        let fb_target = fb_parent.join("fallback.txt");
        write_file_atomic_nofollow_fallback(
            &fb_parent,
            &fb_target,
            ".tmp-fb-test",
            b"fallback-v1",
            EntryMode::from_raw(0o640),
        )
        .expect("fallback write");
        let mut fb_file = open_file_nofollow_read_fallback(&canonical_root, &fb_rel, &fb_target)
            .expect("fallback read");
        let mut fb_text = String::new();
        fb_file.read_to_string(&mut fb_text).expect("read fallback");
        assert_eq!(fb_text, "fallback-v1");
        remove_path_nofollow_fallback(&canonical_root, &fb_rel, &fb_target)
            .expect("fallback remove");
        assert!(!fb_target.exists());

        let err = open_file_nofollow_read_fallback(
            &canonical_root,
            &RelPath::parse("sub/link.txt").expect("rel"),
            &canonical_root.join("sub/link.txt"),
        )
        .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");
    }
}

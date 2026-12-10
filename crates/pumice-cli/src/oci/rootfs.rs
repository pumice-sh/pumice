//! Safe rootfs-confined path and symlink resolution plus deferred directory permissions.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::layer::{effective_dir_mode, ensure_owner_rwx, remove_path_if_exists};

const MAX_SYMLINK_HOPS: usize = 40;

fn parse_rootfs_components(rel_path: &Path) -> Result<Vec<String>> {
    let mut queue = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(s) => queue.push(s.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                bail!(
                    "unsafe path traversal component in '{}'",
                    rel_path.display()
                );
            }
        }
    }
    Ok(queue)
}

fn expand_rootfs_symlink(
    target: &Path,
    queue: &mut Vec<String>,
    idx: &mut usize,
    resolved: &mut Vec<String>,
) -> Result<()> {
    let mut expanded = Vec::new();
    if target.is_absolute() {
        resolved.clear();
    }
    for comp in target.components() {
        match comp {
            Component::Normal(s) => expanded.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => expanded.push("..".to_string()),
            Component::CurDir | Component::RootDir => {}
            Component::Prefix(_) => {
                bail!("unsupported symlink target '{}'", target.display());
            }
        }
    }
    expanded.extend_from_slice(&queue[*idx..]);
    *queue = expanded;
    *idx = 0;
    Ok(())
}

/// Resolve a relative path strictly inside `rootfs`, following both relative and absolute
/// symlinks relative to `rootfs` so host filesystem paths are never touched.
///
/// When `create_missing` is true, non-existent path components are created as directories.
pub fn resolve_in_rootfs(rootfs: &Path, rel_path: &Path, create_missing: bool) -> Result<PathBuf> {
    let mut queue = parse_rootfs_components(rel_path)?;
    let mut resolved: Vec<String> = Vec::new();
    let mut hops = 0usize;
    let mut idx = 0usize;
    while idx < queue.len() {
        let seg = queue[idx].clone();
        idx += 1;
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }

        let candidate = build_rootfs_path(rootfs, &resolved, Some(&seg));
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "symlink loop detected while resolving '{}' in rootfs",
                        rel_path.display()
                    );
                }
                let target = fs::read_link(&candidate)
                    .with_context(|| format!("failed to read symlink {}", candidate.display()))?;
                expand_rootfs_symlink(&target, &mut queue, &mut idx, &mut resolved)?;
            }
            Ok(meta) if meta.is_dir() => {
                ensure_owner_rwx(&candidate)?;
                resolved.push(seg);
            }
            Ok(_) => {
                if create_missing {
                    remove_path_if_exists(&candidate)?;
                    fs::create_dir(&candidate).with_context(|| {
                        format!("failed to create directory {}", candidate.display())
                    })?;
                    resolved.push(seg);
                } else {
                    if idx < queue.len() {
                        bail!(
                            "cannot traverse through non-directory '{}' while resolving '{}'",
                            candidate.display(),
                            rel_path.display()
                        );
                    }
                    resolved.push(seg);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if create_missing {
                    fs::create_dir(&candidate).with_context(|| {
                        format!("failed to create directory {}", candidate.display())
                    })?;
                    resolved.push(seg);
                } else {
                    resolved.push(seg);
                    for rest in &queue[idx..] {
                        if rest == ".." {
                            resolved.pop();
                        } else if !rest.is_empty() && rest != "." {
                            resolved.push(rest.clone());
                        }
                    }
                    break;
                }
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to stat {}", candidate.display()));
            }
        }
    }

    Ok(build_rootfs_path(rootfs, &resolved, None))
}

pub(super) fn resolve_existing_dir_in_rootfs(
    rootfs: &Path,
    rel_path: &Path,
) -> Result<Option<PathBuf>> {
    let mut queue = parse_rootfs_components(rel_path)?;
    let mut resolved: Vec<String> = Vec::new();
    let mut hops = 0usize;
    let mut idx = 0usize;
    while idx < queue.len() {
        let seg = queue[idx].clone();
        idx += 1;
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }

        let candidate = build_rootfs_path(rootfs, &resolved, Some(&seg));
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "symlink loop detected while resolving '{}' in rootfs",
                        rel_path.display()
                    );
                }
                let target = fs::read_link(&candidate)
                    .with_context(|| format!("failed to read symlink {}", candidate.display()))?;
                expand_rootfs_symlink(&target, &mut queue, &mut idx, &mut resolved)?;
            }
            Ok(meta) if meta.is_dir() => {
                ensure_owner_rwx(&candidate)?;
                resolved.push(seg);
            }
            Ok(_) => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| format!("failed to stat {}", candidate.display()));
            }
        }
    }

    let final_path = build_rootfs_path(rootfs, &resolved, None);
    match fs::symlink_metadata(&final_path) {
        Ok(meta) if meta.is_dir() => {
            ensure_owner_rwx(&final_path)?;
            Ok(Some(final_path))
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("failed to stat {}", final_path.display())),
    }
}

/// Recursively add owner `rwx` permissions across `root` so cleanup and `mke2fs` never fail on
/// read-only directories extracted from OCI layers.
pub fn make_tree_owner_writable(root: &Path) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let _ = ensure_owner_rwx(&dir);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.is_dir()
            {
                stack.push(path);
            }
        }
    }
}

/// Restore deferred directory permissions recorded during layer flattening.
pub fn apply_deferred_dir_modes(rootfs: &Path, dir_modes: &BTreeMap<PathBuf, u32>) {
    let mut entries: Vec<(&PathBuf, u32)> = dir_modes.iter().map(|(p, &m)| (p, m)).collect();
    entries.sort_by(|a, b| {
        b.0.components()
            .count()
            .cmp(&a.0.components().count())
            .then_with(|| a.0.cmp(b.0))
    });
    for (rel, mode) in entries {
        let Ok(resolved) = resolve_in_rootfs(rootfs, rel, false) else {
            continue;
        };
        if let Ok(meta) = fs::symlink_metadata(&resolved)
            && meta.is_dir()
        {
            let _ = fs::set_permissions(
                &resolved,
                fs::Permissions::from_mode(effective_dir_mode(mode)),
            );
        }
    }
}

pub(super) fn build_rootfs_path(rootfs: &Path, segments: &[String], tail: Option<&str>) -> PathBuf {
    let mut out = rootfs.to_path_buf();
    for seg in segments {
        out.push(seg);
    }
    if let Some(t) = tail {
        out.push(t);
    }
    out
}

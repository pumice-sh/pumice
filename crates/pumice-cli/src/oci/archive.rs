//! Container engine export (`docker save` / `podman save`) and outer archive unpacking.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use tar::{Archive, EntryType};

use super::FlattenOutcome;
use super::layer::{
    open_maybe_compressed, paths_refer_to_same_entry, remove_path_if_exists, sanitize_tar_rel_path,
};
use super::layout::{flatten_docker_save_dir, flatten_oci_layout_dir};
use super::rootfs::build_rootfs_path;

pub(super) fn export_with_available_engine(reference: &str, work_dir: &Path) -> Result<PathBuf> {
    if command_exists("docker") {
        export_with_engine("docker", reference, work_dir)
    } else if command_exists("podman") {
        export_with_engine("podman", reference, work_dir)
    } else {
        bail!(
            "OCI source '{reference}' does not exist on disk and neither `docker` nor `podman` is \
             available in PATH"
        );
    }
}

pub(super) fn export_with_engine(
    engine: &str,
    reference: &str,
    work_dir: &Path,
) -> Result<PathBuf> {
    if reference.trim().is_empty() {
        bail!("OCI image reference must not be empty");
    }
    let out_tar = work_dir.join("engine-save.tar");
    let out_file = File::create(&out_tar)
        .with_context(|| format!("failed to create {}", out_tar.display()))?;
    let output = Command::new(engine)
        .args(["save", reference])
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::piped())
        .output()
        .with_context(|| format!("failed to invoke `{engine} save {reference}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`{engine} save {reference}` failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(out_tar)
}

pub(super) fn command_exists(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file()
            && let Ok(meta) = fs::metadata(&cand)
            && (meta.permissions().mode() & 0o111) != 0
        {
            return true;
        }
    }
    false
}

pub(super) fn flatten_archive_tar(
    tar_path: &Path,
    source_ref: &str,
    dest_rootfs: &Path,
    work_dir: &Path,
) -> Result<FlattenOutcome> {
    let unpacked = work_dir.join("archive");
    fs::create_dir_all(&unpacked)
        .with_context(|| format!("failed to create {}", unpacked.display()))?;

    unpack_outer_archive(tar_path, &unpacked)?;

    if unpacked.join("index.json").is_file() && unpacked.join("blobs").is_dir() {
        flatten_oci_layout_dir(&unpacked, source_ref, dest_rootfs)
    } else if unpacked.join("manifest.json").is_file() {
        flatten_docker_save_dir(&unpacked, source_ref, dest_rootfs)
    } else {
        bail!(
            "archive '{}' is neither an OCI layout (`index.json` + `blobs/`) nor a Docker save \
             archive (`manifest.json`)",
            tar_path.display()
        );
    }
}

fn unpack_outer_archive(tar_path: &Path, dest: &Path) -> Result<()> {
    let reader = open_maybe_compressed(tar_path)?;
    let mut archive = Archive::new(reader);
    for entry_res in archive
        .entries()
        .with_context(|| format!("failed to read tar archive {}", tar_path.display()))?
    {
        let mut entry = entry_res.context("failed to read archive entry")?;
        let raw_path = entry.path().context("failed to read entry path")?;
        let rel = sanitize_tar_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest.join(&rel);
        ensure_no_symlink_ancestors(dest, &rel)?;
        match entry.header().entry_type() {
            EntryType::Directory => {
                if let Ok(meta) = fs::symlink_metadata(&out_path)
                    && !meta.is_dir()
                {
                    remove_path_if_exists(&out_path)?;
                }
                fs::create_dir_all(&out_path)?;
            }
            EntryType::Regular | EntryType::Continuous => {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = remove_path_if_exists(&out_path)?;
                let mut file = File::create(&out_path)
                    .with_context(|| format!("failed to create {}", out_path.display()))?;
                io::copy(&mut entry, &mut file)?;
            }
            EntryType::Symlink => {
                let target = entry.link_name()?.ok_or_else(|| {
                    anyhow!("symlink entry '{}' missing link target", rel.display())
                })?;
                if target.is_absolute()
                    || target
                        .components()
                        .any(|c| matches!(c, Component::ParentDir))
                {
                    let resolved =
                        resolve_relative_within(dest, out_path.parent().unwrap_or(dest), &target)?;
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = remove_path_if_exists(&out_path);
                    symlink(&resolved, &out_path)?;
                } else {
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = remove_path_if_exists(&out_path);
                    symlink(&target, &out_path)?;
                }
            }
            EntryType::Link => {
                let target_raw = entry
                    .link_name()?
                    .ok_or_else(|| anyhow!("hardlink entry '{}' missing target", rel.display()))?;
                let target_rel = sanitize_tar_rel_path(&target_raw)?;
                ensure_no_symlink_ancestors(dest, &target_rel)?;
                let target_path = dest.join(&target_rel);
                if paths_refer_to_same_entry(&out_path, &target_path) {
                    continue;
                }
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = remove_path_if_exists(&out_path);
                fs::hard_link(&target_path, &out_path)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(base: &Path, rel: &Path) -> Result<()> {
    let mut cur = base.to_path_buf();
    let Some(parent) = rel.parent() else {
        return Ok(());
    };
    for comp in parent.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                bail!(
                    "outer OCI archive traverses through symlink '{}'",
                    cur.display()
                );
            }
        }
    }
    Ok(())
}

fn resolve_relative_within(base: &Path, from_dir: &Path, target: &Path) -> Result<PathBuf> {
    if target.is_absolute() {
        bail!(
            "outer OCI archive contains absolute symlink target '{}'",
            target.display()
        );
    }
    let rel_from = from_dir
        .strip_prefix(base)
        .unwrap_or_else(|_| Path::new(""));
    let mut stack: Vec<String> = rel_from
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for comp in target.components() {
        match comp {
            Component::Normal(s) => stack.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    bail!(
                        "outer OCI archive symlink '{}' escapes archive root",
                        target.display()
                    );
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("invalid symlink target '{}'", target.display());
            }
        }
    }
    Ok(build_rootfs_path(base, &stack, None))
}

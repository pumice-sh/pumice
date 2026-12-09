//! Pure-Rust offline OCI / Docker image parser and layer flattener (ADR-0002).
//!
//! Supports:
//! - OCI Image Layout directories (`oci-layout` + `index.json` + `blobs/sha256/...`)
//! - OCI archive tarballs (`.tar` / `.tar.gz` containing `oci-layout` + `index.json` + `blobs/`)
//! - Docker `docker save` tarballs (`.tar` / `.tar.gz` containing `manifest.json` + config +
//!   layers)
//! - Local container engine image references (`docker:<ref>`, `podman:<ref>`, or bare `<ref>`)
//!   exported via `docker save` / `podman save` into the same flattener pipeline.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, EntryType};

const MAX_SYMLINK_HOPS: usize = 40;
const MAX_INDEX_DEPTH: usize = 4;
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";
const WHITEOUT_PREFIX: &str = ".wh.";

/// Normalized OCI image metadata extracted from the image config JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciImageConfig {
    pub source_ref: String,
    pub oci_digest: String,
    pub architecture: Option<String>,
    pub os: Option<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
}

/// Statistics captured while flattening OCI layers into a rootfs directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlattenStats {
    pub layer_count: usize,
    pub files_extracted: u64,
    pub whiteouts_applied: u64,
    pub skipped_device_nodes: u64,
}

/// Result of flattening an OCI/Docker image into a staging rootfs directory.
#[derive(Debug, Clone)]
pub struct FlattenOutcome {
    pub config: OciImageConfig,
    pub stats: FlattenStats,
    /// Deferred directory permissions (`rootfs`-relative paths) to restore before `mke2fs`.
    pub dir_modes: BTreeMap<PathBuf, u32>,
}

#[derive(Debug, Deserialize)]
struct OciIndex {
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciConfigBlob {
    #[serde(default)]
    architecture: Option<String>,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    config: Option<OciContainerConfig>,
}

#[derive(Debug, Default, Deserialize)]
struct OciContainerConfig {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct DockerSaveManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

/// Flatten an OCI layout directory, OCI/Docker archive tarball, or container engine image
/// reference into `dest_rootfs`.
pub fn flatten_oci_source(
    source: &str,
    dest_rootfs: &Path,
    work_dir: &Path,
) -> Result<FlattenOutcome> {
    fs::create_dir_all(dest_rootfs)
        .with_context(|| format!("failed to create staging rootfs {}", dest_rootfs.display()))?;
    fs::create_dir_all(work_dir)
        .with_context(|| format!("failed to create staging work dir {}", work_dir.display()))?;

    if let Some(reference) = source.strip_prefix("docker:") {
        let tar_path = export_with_engine("docker", reference, work_dir)?;
        return flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir);
    }
    if let Some(reference) = source.strip_prefix("podman:") {
        let tar_path = export_with_engine("podman", reference, work_dir)?;
        return flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir);
    }

    let candidate = Path::new(source);
    if candidate.is_dir() {
        return flatten_oci_layout_dir(candidate, source, dest_rootfs);
    }
    if candidate.is_file() {
        return flatten_archive_tar(candidate, source, dest_rootfs, work_dir);
    }

    let tar_path = export_with_available_engine(source, work_dir)?;
    flatten_archive_tar(&tar_path, source, dest_rootfs, work_dir)
}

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

fn resolve_existing_dir_in_rootfs(rootfs: &Path, rel_path: &Path) -> Result<Option<PathBuf>> {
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

fn build_rootfs_path(rootfs: &Path, segments: &[String], tail: Option<&str>) -> PathBuf {
    let mut out = rootfs.to_path_buf();
    for seg in segments {
        out.push(seg);
    }
    if let Some(t) = tail {
        out.push(t);
    }
    out
}

fn export_with_available_engine(reference: &str, work_dir: &Path) -> Result<PathBuf> {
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

fn export_with_engine(engine: &str, reference: &str, work_dir: &Path) -> Result<PathBuf> {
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

fn command_exists(name: &str) -> bool {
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

fn flatten_archive_tar(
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

fn flatten_oci_layout_dir(
    layout_dir: &Path,
    source_ref: &str,
    dest_rootfs: &Path,
) -> Result<FlattenOutcome> {
    let index_path = layout_dir.join("index.json");
    let raw = fs::read(&index_path)
        .with_context(|| format!("failed to read OCI index {}", index_path.display()))?;
    let index: OciIndex = serde_json::from_slice(&raw)
        .with_context(|| format!("failed to parse OCI index {}", index_path.display()))?;
    if index.manifests.is_empty() {
        bail!("OCI index '{}' contains no manifests", index_path.display());
    }

    let (manifest_digest, manifest) = resolve_oci_manifest(layout_dir, &index.manifests, 0)?;
    let config_path = blob_path_for_digest(layout_dir, &manifest.config.digest)?;
    let config_raw = fs::read(&config_path)
        .with_context(|| format!("failed to read OCI config blob {}", config_path.display()))?;
    let config_blob: OciConfigBlob = serde_json::from_slice(&config_raw)
        .with_context(|| format!("failed to parse OCI config blob {}", config_path.display()))?;

    let mut layer_paths = Vec::with_capacity(manifest.layers.len());
    for layer in &manifest.layers {
        layer_paths.push(blob_path_for_digest(layout_dir, &layer.digest)?);
    }

    let config = build_oci_image_config(source_ref, manifest_digest, config_blob);
    validate_target_platform(&config)?;
    flatten_layer_list(&layer_paths, dest_rootfs, config)
}

fn resolve_oci_manifest(
    layout_dir: &Path,
    descriptors: &[OciDescriptor],
    depth: usize,
) -> Result<(String, OciManifest)> {
    if depth > MAX_INDEX_DEPTH {
        bail!("OCI image index nesting exceeded limit ({MAX_INDEX_DEPTH})");
    }
    let chosen = select_platform_descriptor(descriptors).ok_or_else(|| {
        anyhow!(
            "OCI index contains no linux/{} manifest descriptor (skipping attestation/foreign \
             platform manifests)",
            host_oci_arch()
        )
    })?;
    let blob_path = blob_path_for_digest(layout_dir, &chosen.digest)?;
    let raw = fs::read(&blob_path)
        .with_context(|| format!("failed to read OCI manifest blob {}", blob_path.display()))?;

    let is_index =
        chosen.media_type.contains("image.index") || chosen.media_type.contains("manifest.list");
    if is_index {
        let nested: OciIndex = serde_json::from_slice(&raw)
            .with_context(|| format!("failed to parse nested OCI index {}", blob_path.display()))?;
        return resolve_oci_manifest(layout_dir, &nested.manifests, depth + 1);
    }

    if let Ok(manifest) = serde_json::from_slice::<OciManifest>(&raw) {
        return Ok((chosen.digest.clone(), manifest));
    }
    if let Ok(nested) = serde_json::from_slice::<OciIndex>(&raw) {
        return resolve_oci_manifest(layout_dir, &nested.manifests, depth + 1);
    }
    bail!(
        "OCI blob '{}' ({}) is neither an image manifest nor an image index",
        chosen.digest,
        blob_path.display()
    );
}

fn is_attestation_or_unknown_descriptor(d: &OciDescriptor) -> bool {
    if d.annotations
        .get("vnd.docker.reference.type")
        .is_some_and(|v| v == "attestation-manifest")
    {
        return true;
    }
    if let Some(ref p) = d.platform
        && (p.architecture == "unknown" || p.os == "unknown")
    {
        return true;
    }
    false
}

fn normalize_oci_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn select_platform_descriptor(descriptors: &[OciDescriptor]) -> Option<&OciDescriptor> {
    let target_arch = host_oci_arch();
    let candidates: Vec<&OciDescriptor> = descriptors
        .iter()
        .filter(|d| !is_attestation_or_unknown_descriptor(d))
        .collect();

    if let Some(found) = candidates.iter().copied().find(|d| {
        d.platform.as_ref().is_some_and(|p| {
            (p.os.is_empty() || p.os == "linux")
                && normalize_oci_arch(&p.architecture) == target_arch
        })
    }) {
        return Some(found);
    }

    // 2. Nested multi-arch index without an outer platform tag (common in BuildKit/Docker 25+).
    if let Some(found) = candidates.iter().copied().find(|d| {
        d.platform.is_none()
            && (d.media_type.contains("image.index") || d.media_type.contains("manifest.list"))
    }) {
        return Some(found);
    }

    candidates.into_iter().find(|d| d.platform.is_none())
}

/// Host CPU architecture in OCI naming (`amd64`, `arm64`, ...).
#[must_use]
pub fn host_oci_arch() -> &'static str {
    normalize_oci_arch(std::env::consts::ARCH)
}

fn validate_target_platform(config: &OciImageConfig) -> Result<()> {
    if let Some(ref os) = config.os {
        let trimmed = os.trim();
        if !trimmed.is_empty() && trimmed != "linux" && trimmed != "unknown" {
            bail!(
                "unsupported OCI image OS '{trimmed}' (Pumice KVM microVMs require linux/{})",
                host_oci_arch()
            );
        }
    }
    if let Some(ref arch) = config.architecture {
        let trimmed = arch.trim();
        let norm = normalize_oci_arch(trimmed);
        if !norm.is_empty() && norm != "unknown" && norm != host_oci_arch() {
            bail!(
                "OCI image architecture '{trimmed}' does not match host architecture '{}'",
                host_oci_arch()
            );
        }
    }
    Ok(())
}

fn blob_path_for_digest(layout_dir: &Path, digest: &str) -> Result<PathBuf> {
    let Some((algo, hex)) = digest.split_once(':') else {
        bail!("invalid OCI digest '{digest}': expected '<algo>:<hex>'");
    };
    if algo != "sha256" || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("unsupported or malformed OCI digest '{digest}'");
    }
    let path = layout_dir.join("blobs").join(algo).join(hex);
    if !path.is_file() {
        bail!("missing OCI blob '{}' at {}", digest, path.display());
    }
    Ok(path)
}

fn flatten_docker_save_dir(
    archive_dir: &Path,
    source_ref: &str,
    dest_rootfs: &Path,
) -> Result<FlattenOutcome> {
    let manifest_path = archive_dir.join("manifest.json");
    let raw = fs::read(&manifest_path).with_context(|| {
        format!(
            "failed to read Docker save manifest {}",
            manifest_path.display()
        )
    })?;
    let entries: Vec<DockerSaveManifestEntry> =
        serde_json::from_slice(&raw).with_context(|| {
            format!(
                "failed to parse Docker save manifest {}",
                manifest_path.display()
            )
        })?;
    let entry = entries
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("Docker save manifest.json is empty"))?;

    let config_rel = sanitize_tar_rel_path(Path::new(&entry.config))?;
    let config_path = archive_dir.join(&config_rel);
    let config_raw = fs::read(&config_path)
        .with_context(|| format!("failed to read image config {}", config_path.display()))?;
    let config_blob: OciConfigBlob = serde_json::from_slice(&config_raw)
        .with_context(|| format!("failed to parse image config {}", config_path.display()))?;

    let oci_digest = format!("sha256:{}", sha256_hex(&config_raw));
    let mut layer_paths = Vec::with_capacity(entry.layers.len());
    for layer in &entry.layers {
        let rel = sanitize_tar_rel_path(Path::new(layer))?;
        let path = archive_dir.join(rel);
        if !path.is_file() {
            bail!("missing Docker layer tar '{}'", path.display());
        }
        layer_paths.push(path);
    }

    let config = build_oci_image_config(source_ref, oci_digest, config_blob);
    validate_target_platform(&config)?;
    flatten_layer_list(&layer_paths, dest_rootfs, config)
}

fn build_oci_image_config(
    source_ref: &str,
    oci_digest: String,
    blob: OciConfigBlob,
) -> OciImageConfig {
    let cfg = blob.config.unwrap_or_default();
    let mut env = BTreeMap::new();
    for item in cfg.env.unwrap_or_default() {
        if let Some((k, v)) = item.split_once('=')
            && !k.is_empty()
            && !k.contains('\0')
            && !v.contains('\0')
        {
            env.insert(k.to_string(), v.to_string());
        }
    }
    let working_dir = cfg
        .working_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.starts_with('/'));

    OciImageConfig {
        source_ref: source_ref.to_string(),
        oci_digest,
        architecture: blob.architecture,
        os: blob.os,
        env,
        working_dir,
        entrypoint: cfg.entrypoint.unwrap_or_default(),
        cmd: cfg.cmd.unwrap_or_default(),
    }
}

fn flatten_layer_list(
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

fn apply_layer_tar(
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

fn paths_refer_to_same_entry(a: &Path, b: &Path) -> bool {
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

fn effective_dir_mode(mode: u32) -> u32 {
    let clean = mode & 0o7777;
    // Unprivileged `mke2fs -d` must be able to traverse and list every directory.
    if is_unprivileged() {
        clean | 0o500
    } else {
        clean
    }
}

fn ensure_owner_rwx(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.is_dir() {
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o700) != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700))?;
        }
    }
    Ok(())
}

fn sanitize_tar_rel_path(raw: &Path) -> Result<PathBuf> {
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

fn open_maybe_compressed(path: &Path) -> Result<Box<dyn Read>> {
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

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use tar::{Builder, Header};

    use super::*;

    fn make_tar_bytes(entries: &[(&str, EntryType, &[u8], Option<&str>)], gzip: bool) -> Vec<u8> {
        let mut raw = Vec::new();
        {
            let mut builder = Builder::new(&mut raw);
            for (path, kind, body, link) in entries {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(*kind);
                hdr.set_size(if matches!(kind, EntryType::Regular) {
                    body.len() as u64
                } else {
                    0
                });
                hdr.set_mode(if matches!(kind, EntryType::Directory) {
                    0o755
                } else {
                    0o644
                });
                hdr.set_cksum();
                if let Some(target) = link {
                    builder.append_link(&mut hdr, path, target).unwrap();
                } else {
                    builder.append_data(&mut hdr, path, *body).unwrap();
                }
            }
            builder.finish().unwrap();
        }
        if gzip {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            io::Write::write_all(&mut gz, &raw).unwrap();
            gz.finish().unwrap()
        } else {
            raw
        }
    }

    #[test]
    fn flattens_oci_layout_with_whiteouts_and_usr_merge_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = tmp.path().join("oci-layout");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let layer1 = make_tar_bytes(
            &[
                ("usr/sbin", EntryType::Directory, b"", None),
                ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
                ("etc/keep.txt", EntryType::Regular, b"keep-v1", None),
                ("etc/delete-me.txt", EntryType::Regular, b"gone", None),
                ("opt/old/a.txt", EntryType::Regular, b"old-a", None),
                ("opt/old/b.txt", EntryType::Regular, b"old-b", None),
            ],
            true,
        );
        let layer2 = make_tar_bytes(
            &[
                ("sbin", EntryType::Directory, b"", None),
                (
                    "sbin/tool",
                    EntryType::Regular,
                    b"#!/bin/sh\necho ok\n",
                    None,
                ),
                ("etc/.wh.delete-me.txt", EntryType::Regular, b"", None),
                ("opt/old/.wh..wh..opq", EntryType::Regular, b"", None),
                ("opt/old/new.txt", EntryType::Regular, b"fresh", None),
                ("etc/keep-link", EntryType::Link, b"", Some("etc/keep.txt")),
            ],
            false,
        );

        let host_oci_arch = normalize_oci_arch(std::env::consts::ARCH);
        let config_json = serde_json::json!({
            "architecture": host_oci_arch,
            "os": "linux",
            "config": {
                "Env": ["PATH=/opt/venv/bin:/usr/bin:/bin", "APP_ENV=prod"],
                "WorkingDir": "/testbed",
                "Entrypoint": ["/bin/sh"],
                "Cmd": ["-c", "true"]
            }
        })
        .to_string()
        .into_bytes();

        let l1_sha = sha256_hex(&layer1);
        let l2_sha = sha256_hex(&layer2);
        let cfg_sha = sha256_hex(&config_json);
        fs::write(blobs.join(&l1_sha), &layer1).unwrap();
        fs::write(blobs.join(&l2_sha), &layer2).unwrap();
        fs::write(blobs.join(&cfg_sha), &config_json).unwrap();

        let manifest_json = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": format!("sha256:{cfg_sha}"),
                "size": config_json.len()
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": format!("sha256:{l1_sha}"),
                    "size": layer1.len()
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": format!("sha256:{l2_sha}"),
                    "size": layer2.len()
                }
            ]
        })
        .to_string()
        .into_bytes();
        let man_sha = sha256_hex(&manifest_json);
        fs::write(blobs.join(&man_sha), &manifest_json).unwrap();

        let index_json = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{man_sha}"),
                "size": manifest_json.len(),
                "platform": { "architecture": host_oci_arch, "os": "linux" }
            }]
        });
        fs::write(
            layout.join("oci-layout"),
            r#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(layout.join("index.json"), index_json.to_string()).unwrap();

        let rootfs = tmp.path().join("rootfs");
        let work = tmp.path().join("work");
        let out = flatten_oci_source(layout.to_str().unwrap(), &rootfs, &work).unwrap();

        assert_eq!(out.stats.layer_count, 2);
        assert_eq!(out.stats.whiteouts_applied, 2);
        assert_eq!(out.config.oci_digest, format!("sha256:{man_sha}"));
        assert_eq!(out.config.working_dir.as_deref(), Some("/testbed"));
        assert_eq!(
            out.config.env.get("APP_ENV").map(String::as_str),
            Some("prod")
        );

        assert!(
            fs::symlink_metadata(rootfs.join("sbin"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("usr/sbin/tool")).unwrap(),
            "#!/bin/sh\necho ok\n"
        );
        assert!(!rootfs.join("etc/delete-me.txt").exists());
        assert!(!rootfs.join("opt/old/a.txt").exists());
        assert!(!rootfs.join("opt/old/b.txt").exists());
        assert_eq!(
            fs::read_to_string(rootfs.join("opt/old/new.txt")).unwrap(),
            "fresh"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/keep-link")).unwrap(),
            "keep-v1"
        );
    }

    #[test]
    fn rejects_parent_dir_traversal_in_layer() {
        let tmp = tempfile::tempdir().unwrap();
        let bad_layer = tmp.path().join("bad.tar");
        let mut hdr = Header::new_gnu();
        let raw_name = b"../escape.txt";
        hdr.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
        hdr.set_entry_type(EntryType::Regular);
        hdr.set_size(4);
        hdr.set_mode(0o644);
        hdr.set_cksum();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(hdr.as_bytes());
        bytes.extend_from_slice(b"evil");
        bytes.resize(bytes.len() + (512 - 4), 0);
        bytes.resize(bytes.len() + 1024, 0);
        fs::write(&bad_layer, bytes).unwrap();

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let mut stats = FlattenStats::default();
        let mut dir_modes = BTreeMap::new();
        let err = apply_layer_tar(&bad_layer, &rootfs, &mut stats, &mut dir_modes).unwrap_err();
        assert!(err.to_string().contains("unsafe path"), "err={err}");
    }

    #[test]
    fn handles_self_hardlink_and_hardlink_to_dangling_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let layer1 = make_tar_bytes(
            &[
                ("usr/sbin", EntryType::Directory, b"", None),
                ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
                ("usr/sbin/busybox", EntryType::Regular, b"elf-busybox", None),
                (
                    "usr/bin/a",
                    EntryType::Symlink,
                    b"",
                    Some("/does/not/exist"),
                ),
            ],
            false,
        );
        let layer2 = make_tar_bytes(
            &[
                (
                    "sbin/busybox",
                    EntryType::Link,
                    b"",
                    Some("usr/sbin/busybox"),
                ),
                ("usr/bin/b", EntryType::Link, b"", Some("usr/bin/a")),
            ],
            false,
        );
        let l1 = tmp.path().join("l1.tar");
        let l2 = tmp.path().join("l2.tar");
        fs::write(&l1, layer1).unwrap();
        fs::write(&l2, layer2).unwrap();

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let mut stats = FlattenStats::default();
        let mut dir_modes = BTreeMap::new();
        apply_layer_tar(&l1, &rootfs, &mut stats, &mut dir_modes).unwrap();
        apply_layer_tar(&l2, &rootfs, &mut stats, &mut dir_modes).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("usr/sbin/busybox")).unwrap(),
            "elf-busybox"
        );
        assert!(
            fs::symlink_metadata(rootfs.join("usr/bin/b"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(rootfs.join("usr/bin/b")).unwrap(),
            PathBuf::from("/does/not/exist")
        );
    }

    #[test]
    fn handles_whiteout_and_dir_replacing_lower_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let layer1 = make_tar_bytes(
            &[
                ("etc/foo", EntryType::Regular, b"was-file", None),
                ("etc/bar", EntryType::Regular, b"also-file", None),
            ],
            false,
        );
        let layer2 = make_tar_bytes(
            &[
                ("etc/foo/.wh.stale", EntryType::Regular, b"", None),
                ("etc/foo/.wh..wh..opq", EntryType::Regular, b"", None),
                ("etc/foo", EntryType::Directory, b"", None),
                ("etc/foo/inside.txt", EntryType::Regular, b"now-dir", None),
                ("etc/bar/direct.txt", EntryType::Regular, b"replaced", None),
            ],
            false,
        );
        let l1 = tmp.path().join("l1.tar");
        let l2 = tmp.path().join("l2.tar");
        fs::write(&l1, layer1).unwrap();
        fs::write(&l2, layer2).unwrap();

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let mut stats = FlattenStats::default();
        let mut dir_modes = BTreeMap::new();
        apply_layer_tar(&l1, &rootfs, &mut stats, &mut dir_modes).unwrap();
        apply_layer_tar(&l2, &rootfs, &mut stats, &mut dir_modes).unwrap();

        assert_eq!(
            fs::read_to_string(rootfs.join("etc/foo/inside.txt")).unwrap(),
            "now-dir"
        );
        assert_eq!(
            fs::read_to_string(rootfs.join("etc/bar/direct.txt")).unwrap(),
            "replaced"
        );
    }

    #[test]
    fn nested_oci_index_skips_attestation_and_rejects_foreign_arch() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = tmp.path().join("layout");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let layer = make_tar_bytes(&[("hello.txt", EntryType::Regular, b"ok", None)], false);
        let l_sha = sha256_hex(&layer);
        fs::write(blobs.join(&l_sha), &layer).unwrap();

        let host_arch = host_oci_arch();
        let foreign_arch = if host_arch == "amd64" {
            "arm64"
        } else {
            "amd64"
        };

        let good_cfg = serde_json::json!({
            "architecture": host_arch,
            "os": "linux",
            "config": { "WorkingDir": "/work" }
        })
        .to_string()
        .into_bytes();
        let good_cfg_sha = sha256_hex(&good_cfg);
        fs::write(blobs.join(&good_cfg_sha), &good_cfg).unwrap();

        let good_man = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{good_cfg_sha}") },
            "layers": [{ "digest": format!("sha256:{l_sha}") }]
        })
        .to_string()
        .into_bytes();
        let good_man_sha = sha256_hex(&good_man);
        fs::write(blobs.join(&good_man_sha), &good_man).unwrap();

        let nested_idx = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{good_man_sha}"),
                    "platform": { "architecture": "unknown", "os": "unknown" },
                    "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "platform": { "architecture": foreign_arch, "os": "linux" }
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{good_man_sha}"),
                    "platform": { "architecture": host_arch, "os": "linux" }
                }
            ]
        })
        .to_string()
        .into_bytes();
        let nested_sha = sha256_hex(&nested_idx);
        fs::write(blobs.join(&nested_sha), &nested_idx).unwrap();

        let top_idx = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": format!("sha256:{nested_sha}")
            }]
        });
        fs::write(layout.join("index.json"), top_idx.to_string()).unwrap();

        let out = flatten_oci_source(
            layout.to_str().unwrap(),
            &tmp.path().join("rootfs-ok"),
            &tmp.path().join("work-ok"),
        )
        .unwrap();
        assert_eq!(out.config.oci_digest, format!("sha256:{good_man_sha}"));
        assert_eq!(out.config.working_dir.as_deref(), Some("/work"));

        let foreign_idx = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{good_man_sha}"),
                "platform": { "architecture": foreign_arch, "os": "linux" }
            }]
        });
        fs::write(layout.join("index.json"), foreign_idx.to_string()).unwrap();
        let err = flatten_oci_source(
            layout.to_str().unwrap(),
            &tmp.path().join("rootfs-bad"),
            &tmp.path().join("work-bad"),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains(host_arch),
            "expected arch mismatch error mentioning {host_arch}, got: {err}"
        );
    }

    #[test]
    fn flattens_zstd_layer_and_zero_mode_entries() {
        if !command_exists("zstd") {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let mut raw = Vec::new();
        {
            let mut builder = Builder::new(&mut raw);
            let mut dir_hdr = Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o000);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "var/empty", &b""[..])
                .unwrap();

            let mut file_hdr = Header::new_gnu();
            file_hdr.set_entry_type(EntryType::Regular);
            file_hdr.set_size(6);
            file_hdr.set_mode(0o000);
            file_hdr.set_cksum();
            builder
                .append_data(&mut file_hdr, "etc/shadow", &b"root::"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let tar_path = tmp.path().join("layer.tar");
        let zst_path = tmp.path().join("layer.tar.zst");
        fs::write(&tar_path, &raw).unwrap();
        let status = Command::new("zstd")
            .args(["-q", "-f", "-o"])
            .arg(&zst_path)
            .arg(&tar_path)
            .status()
            .unwrap();
        assert!(status.success());

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(&rootfs).unwrap();
        let mut stats = FlattenStats::default();
        let mut dir_modes = BTreeMap::new();
        apply_layer_tar(&zst_path, &rootfs, &mut stats, &mut dir_modes).unwrap();
        apply_deferred_dir_modes(&rootfs, &dir_modes);

        assert_eq!(
            fs::read_to_string(rootfs.join("etc/shadow")).unwrap(),
            "root::"
        );
        let _ = fs::read_dir(rootfs.join("var/empty")).unwrap();
        make_tree_owner_writable(&rootfs);
    }
}

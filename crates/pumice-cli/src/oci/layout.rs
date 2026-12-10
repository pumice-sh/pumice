//! OCI Image Layout and Docker `docker save` manifest parsing, platform selection, and config
//! normalization.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;

use super::layer::{flatten_layer_list, sanitize_tar_rel_path, sha256_hex};
use super::{FlattenOutcome, OciImageConfig};

const MAX_INDEX_DEPTH: usize = 4;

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

pub(super) fn flatten_oci_layout_dir(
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

pub(super) fn normalize_oci_arch(arch: &str) -> &str {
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

pub(super) fn flatten_docker_save_dir(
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

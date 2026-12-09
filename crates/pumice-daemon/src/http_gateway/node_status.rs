use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use axum::extract::State;
use pumice_disk::{CloneMethod, OverwritePolicy, clone_image};
use pumice_proto::v1::sandbox_service_server::SandboxService;
use pumice_proto::v1::{ListSandboxesRequest, SandboxState};
use serde::{Deserialize, Serialize};
use tonic::Request as TonicRequest;
use uuid::Uuid;

use crate::baseline::LABEL_WARM_SPEC_HASH;
use crate::config::{DaemonConfig, ensure_private_dir};

use super::GatewayState;
use super::types::{HttpGatewayError, JsonResponse};

const NODE_ID_FILE: &str = "node_id";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarmCheckpointSummaryJson {
    pub checkpoint_id: String,
    pub warm_spec_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStatusResponseJson {
    pub node_id: String,
    pub daemon_version: String,
    pub arch: String,
    pub labels: BTreeMap<String, String>,
    pub kvm_available: bool,
    pub assets_valid: bool,
    pub rootfs_fs_mode: String,
    pub ficlone_supported: bool,
    pub mem_total_mib: u64,
    pub mem_available_mib: u64,
    pub mem_reserve_mib: u64,
    pub active_sandboxes: u64,
    pub max_sandboxes: u32,
    pub spare_pool_warm: u64,
    pub warm_checkpoints: Vec<WarmCheckpointSummaryJson>,
    pub cache_keys: Vec<String>,
    #[serde(default)]
    pub artifact_store_configured: bool,
}

pub(super) fn resolve_or_persist_node_id(config: &DaemonConfig) -> Result<String> {
    if let Some(ref explicit) = config.node_id {
        return Ok(explicit.clone());
    }

    ensure_private_dir(&config.state_dir)?;
    let path = config.state_dir.join(NODE_ID_FILE);
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }

    let generated = Uuid::new_v4().to_string();
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            writeln!(file, "{generated}")
                .with_context(|| format!("failed to write {}", path.display()))?;
            file.sync_all()
                .with_context(|| format!("failed to sync {}", path.display()))?;
            Ok(generated)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let existing = fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let trimmed = existing.trim();
            if trimmed.is_empty() {
                fs::write(&path, format!("{generated}\n"))
                    .with_context(|| format!("failed to rewrite empty {}", path.display()))?;
                Ok(generated)
            } else {
                Ok(trimmed.to_owned())
            }
        }
        Err(err) => Err(err).with_context(|| format!("failed to create {}", path.display())),
    }
}

pub(super) fn probe_ficlone_supported(disks_root: &Path) -> bool {
    let probe_id = Uuid::new_v4().simple();
    let src_path = disks_root.join(format!(".ficlone-probe-src-{probe_id}"));
    let dst_path = disks_root.join(format!(".ficlone-probe-dst-{probe_id}"));

    let Ok(mut src) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&src_path)
    else {
        return false;
    };

    let supported = if src.write_all(&[0_u8; 4096]).is_ok() && src.sync_all().is_ok() {
        drop(src);
        matches!(
            clone_image(&src_path, &dst_path, OverwritePolicy::Replace, None),
            Ok(report) if report.method == CloneMethod::Reflink
        )
    } else {
        drop(src);
        false
    };

    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&dst_path);
    supported
}

#[must_use]
pub(super) fn parse_proc_meminfo(contents: &str) -> Option<(u64, u64)> {
    let mut total_kib = None;
    let mut available_kib = None;

    for line in contents.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_meminfo_kib(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kib = parse_meminfo_kib(rest);
        }
        if total_kib.is_some() && available_kib.is_some() {
            break;
        }
    }

    Some((total_kib? / 1024, available_kib? / 1024))
}

fn parse_meminfo_kib(rest: &str) -> Option<u64> {
    rest.split_whitespace().next()?.parse::<u64>().ok()
}

fn read_host_mem_mib() -> (u64, u64) {
    fs::read_to_string("/proc/meminfo")
        .ok()
        .as_deref()
        .and_then(parse_proc_meminfo)
        .unwrap_or((0, 0))
}

pub(super) async fn handle_node_status(
    State(state): State<GatewayState>,
) -> Result<JsonResponse<NodeStatusResponseJson>, HttpGatewayError> {
    let host = state.manager.host_status();
    let cfg = state.manager.config();

    let active_states = [
        SandboxState::Starting as i32,
        SandboxState::Ready as i32,
        SandboxState::Running as i32,
        SandboxState::Checkpointing as i32,
        SandboxState::RollingBack as i32,
    ];
    let active_sandboxes = state
        .service
        .list_sandboxes(TonicRequest::new(ListSandboxesRequest {
            states: active_states.to_vec(),
            label_selector: HashMap::new(),
            parent_checkpoint_id: String::new(),
        }))
        .await
        .map_err(HttpGatewayError::from)?
        .into_inner()
        .sandboxes
        .len();

    let mut warm_checkpoints: Vec<WarmCheckpointSummaryJson> = state
        .manager
        .checkpoints()
        .list(&HashMap::new())
        .into_iter()
        .filter_map(|rec| {
            let hash = rec
                .warm_spec_hash
                .or_else(|| rec.labels.get(LABEL_WARM_SPEC_HASH).cloned())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())?;
            Some(WarmCheckpointSummaryJson {
                checkpoint_id: rec.id,
                warm_spec_hash: hash,
            })
        })
        .collect();
    warm_checkpoints.sort_by(|a, b| {
        a.warm_spec_hash
            .cmp(&b.warm_spec_hash)
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id))
    });

    let mut cache_keys: Vec<String> = state
        .manager
        .disks()
        .store()
        .list_cache_bases()
        .map_err(|err| {
            HttpGatewayError::new(
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                format!("failed to list disk cache bases: {err}"),
            )
        })?
        .into_iter()
        .map(|base| base.key.as_str().to_owned())
        .collect();
    cache_keys.sort();
    cache_keys.dedup();

    let spare_pool_warm = state.manager.spare_pool().warm_count().await;
    let (mem_total_mib, mem_available_mib) = read_host_mem_mib();

    Ok(JsonResponse(NodeStatusResponseJson {
        node_id: state.node_id.clone(),
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        labels: cfg.node_labels.clone(),
        kvm_available: host.kvm_available,
        assets_valid: host.assets_ready,
        rootfs_fs_mode: cfg.rootfs_fs.as_str().to_owned(),
        ficlone_supported: state.ficlone_supported,
        mem_total_mib,
        mem_available_mib,
        mem_reserve_mib: cfg.mem_reserve_mib,
        active_sandboxes: u64::try_from(active_sandboxes).unwrap_or(u64::MAX),
        max_sandboxes: cfg.max_sandboxes,
        spare_pool_warm: u64::try_from(spare_pool_warm).unwrap_or(u64::MAX),
        warm_checkpoints,
        cache_keys,
        artifact_store_configured: state.manager.artifact_hydrator().is_some(),
    }))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use crate::config::CliArgs;

    use super::*;

    #[test]
    fn parse_proc_meminfo_extracts_total_and_available_mib() {
        let sample = "\
MemTotal:       32768000 kB
MemFree:         1024000 kB
MemAvailable:   16384000 kB
Buffers:          512000 kB
";
        assert_eq!(parse_proc_meminfo(sample), Some((32000, 16000)));
        assert_eq!(parse_proc_meminfo("MemTotal: 1024 kB\n"), None);
    }

    #[test]
    fn resolve_or_persist_node_id_is_stable_across_reopens() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let args = CliArgs::parse_from(["pumiced", "--state-dir", state.to_str().unwrap()]);
        let cfg = DaemonConfig::from_cli(args);

        let first = resolve_or_persist_node_id(&cfg).unwrap();
        assert!(!first.is_empty());
        let second = resolve_or_persist_node_id(&cfg).unwrap();
        assert_eq!(first, second);

        let explicit_args = CliArgs::parse_from([
            "pumiced",
            "--state-dir",
            state.to_str().unwrap(),
            "--node-id",
            "explicit-node",
        ]);
        let explicit_cfg = DaemonConfig::from_cli(explicit_args);
        assert_eq!(
            resolve_or_persist_node_id(&explicit_cfg).unwrap(),
            "explicit-node"
        );
    }
}

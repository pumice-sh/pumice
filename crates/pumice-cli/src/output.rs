//! Human-readable and `--json` / NDJSON output formatting for Pumice CLI.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write};

use anyhow::Result;
use pumice_proto::v1::{
    CapabilityFlags, CheckpointInfo, CloneDiskResponse, CommandExit, CommandExitStatus, CopyFormat,
    CopyToSandboxResponse, CreateCheckpointResponse, CreateDiskResponse, CreateSandboxResponse,
    DiskCloneMethod, DiskInfo, ForkSandboxResponse, GetCapabilitiesResponse, ProxyUpstreamTlsMode,
    PtySessionInfo, PtySessionState, RollbackDiskResponse, RollbackSandboxResponse,
    SandboxDiskInfo, SandboxInfo, SandboxNetworkInfo, SandboxState, SandboxWorkspaceInfo,
    SnapshotDiskResponse, WorkspaceBranchInfo, WorkspaceCommitInfo, WorkspaceDiffEntry,
    WorkspaceDiffKind, WorkspaceDiffStats, WorkspaceDriftEntry,
};
use serde::Serialize;

use crate::archive::CopyFromResult;

/// Print a value as pretty JSON to `stdout` followed by a newline.
pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Print a single compact NDJSON line to `stdout` and flush immediately.
pub fn print_ndjson<T: Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

/// Human-readable string representation of `SandboxState`.
#[must_use]
pub fn sandbox_state_name(state: i32) -> &'static str {
    match SandboxState::try_from(state).unwrap_or(SandboxState::Unspecified) {
        SandboxState::Unspecified => "UNSPECIFIED",
        SandboxState::Starting => "STARTING",
        SandboxState::Ready => "READY",
        SandboxState::Running => "RUNNING",
        SandboxState::Checkpointing => "CHECKPOINTING",
        SandboxState::RollingBack => "ROLLING_BACK",
        SandboxState::Stopping => "STOPPING",
        SandboxState::Stopped => "STOPPED",
        SandboxState::Failed => "FAILED",
    }
}

/// Human-readable string representation of `CommandExitStatus`.
#[must_use]
pub fn exit_status_name(status: i32) -> &'static str {
    match CommandExitStatus::try_from(status).unwrap_or(CommandExitStatus::Unspecified) {
        CommandExitStatus::Unspecified => "UNSPECIFIED",
        CommandExitStatus::Exited => "EXITED",
        CommandExitStatus::Signaled => "SIGNALED",
        CommandExitStatus::Cancelled => "CANCELLED",
        CommandExitStatus::TimedOut => "TIMED_OUT",
        CommandExitStatus::SpawnError => "SPAWN_ERROR",
    }
}

/// Human-readable string representation of `CopyFormat`.
#[must_use]
pub fn copy_format_name(format: CopyFormat) -> &'static str {
    match format {
        CopyFormat::Unspecified => "UNSPECIFIED",
        CopyFormat::SingleFile => "SINGLE_FILE",
        CopyFormat::Tar => "TAR",
        CopyFormat::TarGz => "TAR_GZ",
    }
}

/// Human-readable string representation of `ProxyUpstreamTlsMode`.
#[must_use]
pub fn upstream_tls_mode_name(mode: i32) -> &'static str {
    match ProxyUpstreamTlsMode::try_from(mode).unwrap_or(ProxyUpstreamTlsMode::Unspecified) {
        ProxyUpstreamTlsMode::Unspecified => "UNSPECIFIED",
        ProxyUpstreamTlsMode::AllAllowlisted => "ALL_ALLOWLISTED",
        ProxyUpstreamTlsMode::MatchedHosts => "MATCHED_HOSTS",
    }
}

/// Human-readable string representation of `DiskCloneMethod`.
#[must_use]
pub fn disk_clone_method_name(method: i32) -> &'static str {
    match DiskCloneMethod::try_from(method).unwrap_or(DiskCloneMethod::Unspecified) {
        DiskCloneMethod::Unspecified => "UNSPECIFIED",
        DiskCloneMethod::Reflink => "REFLINK",
        DiskCloneMethod::SparseCopy => "SPARSE_COPY",
    }
}

/// Format a byte count into a compact human-readable unit (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_byte_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;

    if bytes == 0 {
        return "0 B".to_string();
    }
    for (unit, name) in [(GIB, "GiB"), (MIB, "MiB"), (KIB, "KiB")] {
        if bytes >= unit {
            if bytes.is_multiple_of(unit) {
                return format!("{} {name}", bytes / unit);
            }
            let tenths = (bytes.saturating_mul(10) + unit / 2) / unit;
            return format!("{}.{} {name}", tenths / 10, tenths % 10);
        }
    }
    format!("{bytes} B")
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxNetworkView {
    pub enabled: bool,
    pub proxy_url: String,
    pub allowed_hosts: Vec<String>,
    pub secret_names: Vec<String>,
    pub secret_placeholders: BTreeMap<String, String>,
    pub deny_connect: bool,
    pub upstream_tls_mode: &'static str,
    pub mitm_enabled: bool,
    pub mitm_hosts: Vec<String>,
    pub mitm_ca_guest_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mitm_ca_cert_pem: String,
}

impl From<&SandboxNetworkInfo> for SandboxNetworkView {
    fn from(n: &SandboxNetworkInfo) -> Self {
        Self {
            enabled: n.enabled,
            proxy_url: n.proxy_url.clone(),
            allowed_hosts: n.allowed_hosts.clone(),
            secret_names: n.secret_names.clone(),
            secret_placeholders: n
                .secret_placeholders
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            deny_connect: n.deny_connect,
            upstream_tls_mode: upstream_tls_mode_name(n.upstream_tls_mode),
            mitm_enabled: n.mitm_enabled,
            mitm_hosts: n.mitm_hosts.clone(),
            mitm_ca_guest_path: n.mitm_ca_guest_path.clone(),
            mitm_ca_cert_pem: n.mitm_ca_cert_pem.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxDiskView {
    pub disk_id: String,
    pub mount_path: String,
    pub read_only: bool,
    pub device_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cache_key: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ephemeral: bool,
}

impl From<&SandboxDiskInfo> for SandboxDiskView {
    fn from(d: &SandboxDiskInfo) -> Self {
        Self {
            disk_id: d.disk_id.clone(),
            mount_path: d.mount_path.clone(),
            read_only: d.read_only,
            device_path: d.device_path.clone(),
            cache_key: d.cache_key.clone(),
            ephemeral: d.ephemeral,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxWorkspaceView {
    pub branch: String,
    pub mount_path: String,
    pub base_commit: String,
    pub head_commit: String,
    pub tree_id: String,
    pub host_repo_path: String,
}

impl From<&SandboxWorkspaceInfo> for SandboxWorkspaceView {
    fn from(w: &SandboxWorkspaceInfo) -> Self {
        Self {
            branch: w.branch.clone(),
            mount_path: w.mount_path.clone(),
            base_commit: w.base_commit.clone(),
            head_commit: w.head_commit.clone(),
            tree_id: w.tree_id.clone(),
            host_repo_path: w.host_repo_path.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxView {
    pub id: String,
    pub name: String,
    pub state: &'static str,
    pub parent_checkpoint_id: String,
    pub epoch_id: u64,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub created_at_unix_ms: u64,
    pub labels: BTreeMap<String, String>,
    pub vmm_pid: u32,
    pub exit_reason: String,
    pub serial_log_tail: String,
    pub rollback_count: u64,
    pub last_rollback_us: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<SandboxNetworkView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<SandboxWorkspaceView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<SandboxDiskView>,
}

impl From<&SandboxInfo> for SandboxView {
    fn from(info: &SandboxInfo) -> Self {
        Self {
            id: info.id.clone(),
            name: info.name.clone(),
            state: sandbox_state_name(info.state),
            parent_checkpoint_id: info.parent_checkpoint_id.clone(),
            epoch_id: info.epoch_id,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            created_at_unix_ms: info.created_at_unix_ms,
            labels: info
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            vmm_pid: info.vmm_pid,
            exit_reason: info.exit_reason.clone(),
            serial_log_tail: info.serial_log_tail.clone(),
            rollback_count: info.rollback_count,
            last_rollback_us: info.last_rollback_us,
            network: info.network.as_ref().map(SandboxNetworkView::from),
            workspace: info.workspace.as_ref().map(SandboxWorkspaceView::from),
            disk: info.disk.as_ref().map(SandboxDiskView::from),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckpointView {
    pub id: String,
    pub name: String,
    pub source_sandbox_id: String,
    pub parent_checkpoint_id: String,
    pub depth: u32,
    pub child_count: u32,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub memory_file_bytes: u64,
    pub created_at_unix_ms: u64,
    pub ref_count: u32,
    pub descendant_ref_count: u32,
    pub labels: BTreeMap<String, String>,
    pub asset_version: String,
}

impl From<&CheckpointInfo> for CheckpointView {
    fn from(info: &CheckpointInfo) -> Self {
        Self {
            id: info.id.clone(),
            name: info.name.clone(),
            source_sandbox_id: info.source_sandbox_id.clone(),
            parent_checkpoint_id: info.parent_checkpoint_id.clone(),
            depth: info.depth,
            child_count: info.child_count,
            vcpu_count: info.vcpu_count,
            mem_size_mib: info.mem_size_mib,
            memory_file_bytes: info.memory_file_bytes,
            created_at_unix_ms: info.created_at_unix_ms,
            ref_count: info.ref_count,
            descendant_ref_count: info.descendant_ref_count,
            labels: info
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            asset_version: info.asset_version.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesFlagsView {
    pub warm_base_fork: bool,
    pub in_place_rollback: bool,
    pub virtio_console_shm: bool,
    pub pure_ram_overlay: bool,
    pub file_copy: bool,
    pub mcp_server: bool,
    pub user_space_network: bool,
    pub interactive_pty: bool,
    pub workspace_cow: bool,
}

impl From<&CapabilityFlags> for CapabilitiesFlagsView {
    fn from(f: &CapabilityFlags) -> Self {
        Self {
            warm_base_fork: f.warm_base_fork,
            in_place_rollback: f.in_place_rollback,
            virtio_console_shm: f.virtio_console_shm,
            pure_ram_overlay: f.pure_ram_overlay,
            file_copy: f.file_copy,
            mcp_server: f.mcp_server,
            user_space_network: f.user_space_network,
            interactive_pty: f.interactive_pty,
            workspace_cow: f.workspace_cow,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesView {
    pub daemon_version: String,
    pub wire_protocol_version: u32,
    pub api_version: String,
    pub host_arch: String,
    pub kvm_available: bool,
    pub asset_version: String,
    pub assets_ready: bool,
    pub default_vcpu_count: u32,
    pub default_mem_size_mib: u32,
    pub default_command_timeout_ms: u64,
    pub capabilities: Option<CapabilitiesFlagsView>,
}

impl From<&GetCapabilitiesResponse> for CapabilitiesView {
    fn from(r: &GetCapabilitiesResponse) -> Self {
        Self {
            daemon_version: r.daemon_version.clone(),
            wire_protocol_version: r.wire_protocol_version,
            api_version: r.api_version.clone(),
            host_arch: r.host_arch.clone(),
            kvm_available: r.kvm_available,
            asset_version: r.asset_version.clone(),
            assets_ready: r.assets_ready,
            default_vcpu_count: r.default_vcpu_count,
            default_mem_size_mib: r.default_mem_size_mib,
            default_command_timeout_ms: r.default_command_timeout_ms,
            capabilities: r.capabilities.as_ref().map(CapabilitiesFlagsView::from),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CreateSandboxView {
    pub sandbox: Option<SandboxView>,
    pub boot_us: u64,
}

impl From<&CreateSandboxResponse> for CreateSandboxView {
    fn from(r: &CreateSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            boot_us: r.boot_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ForkSandboxView {
    pub sandbox: Option<SandboxView>,
    pub fork_us: u64,
}

impl From<&ForkSandboxResponse> for ForkSandboxView {
    fn from(r: &ForkSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            fork_us: r.fork_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RollbackSandboxView {
    pub sandbox: Option<SandboxView>,
    pub epoch_id: u64,
    pub dirty_pages_discarded: u64,
    pub rollback_us: u64,
}

impl From<&RollbackSandboxResponse> for RollbackSandboxView {
    fn from(r: &RollbackSandboxResponse) -> Self {
        Self {
            sandbox: r.sandbox.as_ref().map(SandboxView::from),
            epoch_id: r.epoch_id,
            dirty_pages_discarded: r.dirty_pages_discarded,
            rollback_us: r.rollback_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CreateCheckpointView {
    pub checkpoint: Option<CheckpointView>,
    pub checkpoint_us: u64,
}

impl From<&CreateCheckpointResponse> for CreateCheckpointView {
    fn from(r: &CreateCheckpointResponse) -> Self {
        Self {
            checkpoint: r.checkpoint.as_ref().map(CheckpointView::from),
            checkpoint_us: r.checkpoint_us,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CopyView {
    pub direction: &'static str,
    pub sandbox_id: String,
    pub guest_path: String,
    pub host_path: String,
    pub format: &'static str,
    pub bytes_transferred: u64,
    pub files_transferred: u64,
}

impl CopyView {
    #[must_use]
    pub fn from_upload(
        sandbox_id: &str,
        guest_path: &str,
        host_path: &str,
        resp: &CopyToSandboxResponse,
    ) -> Self {
        Self {
            direction: "to_sandbox",
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
            host_path: host_path.to_string(),
            format: "AUTO",
            bytes_transferred: resp.bytes_transferred,
            files_transferred: resp.files_transferred,
        }
    }

    #[must_use]
    pub fn from_download(sandbox_id: &str, guest_path: &str, res: &CopyFromResult) -> Self {
        Self {
            direction: "from_sandbox",
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
            host_path: res.host_path.display().to_string(),
            format: copy_format_name(res.format),
            bytes_transferred: res.bytes_transferred,
            files_transferred: res.files_transferred,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RunStreamEventView {
    pub event: &'static str,
    pub seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl RunStreamEventView {
    #[must_use]
    pub fn stdout(seq: u64, bytes: &[u8]) -> Self {
        Self {
            event: "stdout",
            seq,
            data: Some(String::from_utf8_lossy(bytes).into_owned()),
            exit_code: None,
            signal: None,
            status: None,
            duration_ms: None,
            error_message: None,
        }
    }

    #[must_use]
    pub fn stderr(seq: u64, bytes: &[u8]) -> Self {
        Self {
            event: "stderr",
            seq,
            data: Some(String::from_utf8_lossy(bytes).into_owned()),
            exit_code: None,
            signal: None,
            status: None,
            duration_ms: None,
            error_message: None,
        }
    }

    #[must_use]
    pub fn exit(seq: u64, exit: &CommandExit) -> Self {
        Self {
            event: "exit",
            seq,
            data: None,
            exit_code: Some(exit.exit_code),
            signal: Some(exit.signal),
            status: Some(exit_status_name(exit.status)),
            duration_ms: Some(exit.duration_ms),
            error_message: Some(exit.error_message.clone()),
        }
    }

    #[must_use]
    pub fn cancelled(seq: u64) -> Self {
        Self {
            event: "exit",
            seq,
            data: None,
            exit_code: Some(130),
            signal: Some(libc::SIGINT),
            status: Some("CANCELLED"),
            duration_ms: Some(0),
            error_message: Some("cancelled by SIGINT".to_string()),
        }
    }
}

/// Format a human-readable table of sandboxes.
pub fn print_sandbox_table(sandboxes: &[SandboxInfo]) {
    if sandboxes.is_empty() {
        println!("No sandboxes.");
        return;
    }
    println!(
        "{:<18} {:<16} {:<13} {:<18} {:<6} {:<8} {:<6} {:<16} {:<18}",
        "ID", "NAME", "STATE", "PARENT_CKPT", "EPOCH", "MEM_MIB", "VCPUS", "DISK", "NETWORK"
    );
    for sb in sandboxes {
        let name = if sb.name.is_empty() { "-" } else { &sb.name };
        let parent = if sb.parent_checkpoint_id.is_empty() {
            "-"
        } else {
            &sb.parent_checkpoint_id
        };
        let disk = match sb.disk.as_ref() {
            Some(d) => {
                let suffix = if d.read_only { ":ro" } else { "" };
                if d.mount_path.is_empty() {
                    format!("{}{suffix}", d.disk_id)
                } else {
                    format!("{}:{}{suffix}", d.disk_id, d.mount_path)
                }
            }
            None => "-".to_string(),
        };
        let network = match sb.network.as_ref() {
            Some(n) if n.enabled => {
                let mut parts = vec!["on"];
                match ProxyUpstreamTlsMode::try_from(n.upstream_tls_mode)
                    .unwrap_or(ProxyUpstreamTlsMode::Unspecified)
                {
                    ProxyUpstreamTlsMode::AllAllowlisted => parts.push("tls=all"),
                    ProxyUpstreamTlsMode::MatchedHosts => parts.push("tls=matched"),
                    ProxyUpstreamTlsMode::Unspecified => {}
                }
                if n.mitm_enabled {
                    parts.push("mitm");
                }
                parts.join(",")
            }
            _ => "-".to_string(),
        };
        println!(
            "{:<18} {:<16} {:<13} {:<18} {:<6} {:<8} {:<6} {:<16} {:<18}",
            sb.id,
            name,
            sandbox_state_name(sb.state),
            parent,
            sb.epoch_id,
            sb.mem_size_mib,
            sb.vcpu_count,
            disk,
            network
        );
    }
}

/// Print concise attachment lines (network/TLS/MITM, workspace, disk) for `create` and `fork`.
pub fn print_sandbox_attachments(sb: &SandboxInfo) {
    if let Some(ref net) = sb.network
        && net.enabled
    {
        println!(
            "Network:       {} (upstream_tls={}, mitm={})",
            net.proxy_url,
            upstream_tls_mode_name(net.upstream_tls_mode),
            if net.mitm_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        if !net.mitm_hosts.is_empty() {
            println!("MITM Hosts:    {}", net.mitm_hosts.join(", "));
        }
        if !net.mitm_ca_guest_path.is_empty() {
            println!("MITM CA Path:  {}", net.mitm_ca_guest_path);
        }
    }
    if let Some(ref ws) = sb.workspace {
        println!("Workspace:     {} -> {}", ws.branch, ws.mount_path);
    }
    if let Some(ref disk) = sb.disk {
        let mode = if disk.read_only { "ro" } else { "rw" };
        let mount = if disk.mount_path.is_empty() {
            "-"
        } else {
            &disk.mount_path
        };
        if !disk.cache_key.is_empty() {
            println!(
                "Cache:         {} -> {} ({mode}, ephemeral: {})",
                disk.cache_key, mount, disk.disk_id
            );
        } else {
            println!("Disk:          {} -> {} ({mode})", disk.disk_id, mount);
        }
    }
}

/// Format a human-readable detail view for one sandbox.
#[must_use]
pub fn format_sandbox_detail(sb: &SandboxInfo) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "ID:            {}", sb.id);
    if !sb.name.is_empty() {
        let _ = writeln!(out, "Name:          {}", sb.name);
    }
    let _ = writeln!(out, "State:         {}", sandbox_state_name(sb.state));
    if !sb.parent_checkpoint_id.is_empty() {
        let _ = writeln!(out, "Parent Ckpt:   {}", sb.parent_checkpoint_id);
    }
    let _ = writeln!(out, "Epoch:         {}", sb.epoch_id);
    let _ = writeln!(
        out,
        "Resources:     {} vCPU, {} MiB",
        sb.vcpu_count, sb.mem_size_mib
    );
    if sb.vmm_pid != 0 {
        let _ = writeln!(out, "VMM PID:       {}", sb.vmm_pid);
    }
    if sb.rollback_count > 0 {
        let _ = writeln!(
            out,
            "Rollbacks:     {} (last {} us)",
            sb.rollback_count, sb.last_rollback_us
        );
    }
    if let Some(ref net) = sb.network
        && net.enabled
    {
        let _ = writeln!(out, "Proxy URL:     {}", net.proxy_url);
        let _ = writeln!(
            out,
            "Allowlist:     {}",
            if net.allowed_hosts.is_empty() {
                "(default-deny)".to_string()
            } else {
                net.allowed_hosts.join(", ")
            }
        );
        if !net.secret_names.is_empty() {
            let _ = writeln!(out, "Secrets:       {}", net.secret_names.join(", "));
        }
        if net.deny_connect {
            let _ = writeln!(out, "Deny CONNECT:  enabled");
        }
        let _ = writeln!(
            out,
            "Upstream TLS:  {}",
            upstream_tls_mode_name(net.upstream_tls_mode)
        );
        let _ = writeln!(
            out,
            "MITM:          {}",
            if net.mitm_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        if !net.mitm_hosts.is_empty() {
            let _ = writeln!(out, "MITM Hosts:    {}", net.mitm_hosts.join(", "));
        }
        if !net.mitm_ca_guest_path.is_empty() {
            let _ = writeln!(out, "MITM CA Path:  {}", net.mitm_ca_guest_path);
        }
    }
    if let Some(ref ws) = sb.workspace {
        let _ = writeln!(out, "Workspace:     {} -> {}", ws.branch, ws.mount_path);
    }
    if let Some(ref disk) = sb.disk {
        let mode = if disk.read_only { "ro" } else { "rw" };
        let mount = if disk.mount_path.is_empty() {
            "-"
        } else {
            &disk.mount_path
        };
        if !disk.cache_key.is_empty() {
            let _ = writeln!(
                out,
                "Cache:         {} -> {} ({mode}, ephemeral: {})",
                disk.cache_key, mount, disk.disk_id
            );
        } else if disk.device_path.is_empty() {
            let _ = writeln!(out, "Disk:          {} -> {} ({mode})", disk.disk_id, mount);
        } else {
            let _ = writeln!(
                out,
                "Disk:          {} -> {} ({mode}, {})",
                disk.disk_id, mount, disk.device_path
            );
        }
    }
    if !sb.exit_reason.is_empty() {
        let _ = writeln!(out, "Exit Reason:   {}", sb.exit_reason);
    }
    if !sb.serial_log_tail.is_empty() {
        let _ = writeln!(out, "Serial Tail:\n{}", sb.serial_log_tail);
    }
    out
}

/// Print a human-readable detail view for one sandbox.
pub fn print_sandbox_detail(sb: &SandboxInfo) {
    print!("{}", format_sandbox_detail(sb));
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskView {
    pub id: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub created_at_unix_ms: u64,
    pub label: String,
    pub attached_sandbox_id: String,
    pub snapshots: Vec<String>,
}

impl From<&DiskInfo> for DiskView {
    fn from(d: &DiskInfo) -> Self {
        Self {
            id: d.id.clone(),
            logical_bytes: d.logical_bytes,
            allocated_bytes: d.allocated_bytes,
            created_at_unix_ms: d.created_at_unix_ms,
            label: d.label.clone(),
            attached_sandbox_id: d.attached_sandbox_id.clone(),
            snapshots: d.snapshots.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateDiskView {
    pub disk: Option<DiskView>,
}

impl From<&CreateDiskResponse> for CreateDiskView {
    fn from(r: &CreateDiskResponse) -> Self {
        Self {
            disk: r.disk.as_ref().map(DiskView::from),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDiskView {
    pub disk_id: String,
    pub snapshot_id: String,
    pub clone_method: &'static str,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

impl From<&SnapshotDiskResponse> for SnapshotDiskView {
    fn from(r: &SnapshotDiskResponse) -> Self {
        Self {
            disk_id: r.disk_id.clone(),
            snapshot_id: r.snapshot_id.clone(),
            clone_method: disk_clone_method_name(r.clone_method),
            logical_bytes: r.logical_bytes,
            allocated_bytes: r.allocated_bytes,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CloneDiskView {
    pub disk: Option<DiskView>,
    pub clone_method: &'static str,
}

impl From<&CloneDiskResponse> for CloneDiskView {
    fn from(r: &CloneDiskResponse) -> Self {
        Self {
            disk: r.disk.as_ref().map(DiskView::from),
            clone_method: disk_clone_method_name(r.clone_method),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RollbackDiskView {
    pub disk: Option<DiskView>,
    pub clone_method: &'static str,
}

impl From<&RollbackDiskResponse> for RollbackDiskView {
    fn from(r: &RollbackDiskResponse) -> Self {
        Self {
            disk: r.disk.as_ref().map(DiskView::from),
            clone_method: disk_clone_method_name(r.clone_method),
        }
    }
}

/// Format a human-readable table of persistent CoW disks.
pub fn print_disk_table(disks: &[DiskInfo]) {
    if disks.is_empty() {
        println!("No disks.");
        return;
    }
    println!(
        "{:<20} {:<12} {:<12} {:<18} {:<10} {:<16}",
        "ID", "SIZE", "ALLOCATED", "ATTACHED_SANDBOX", "SNAPSHOTS", "LABEL"
    );
    for d in disks {
        let attached = if d.attached_sandbox_id.is_empty() {
            "-"
        } else {
            &d.attached_sandbox_id
        };
        let label = if d.label.is_empty() { "-" } else { &d.label };
        println!(
            "{:<20} {:<12} {:<12} {:<18} {:<10} {:<16}",
            d.id,
            format_byte_size(d.logical_bytes),
            format_byte_size(d.allocated_bytes),
            attached,
            d.snapshots.len(),
            label
        );
    }
}

/// Format a human-readable detail view for one persistent disk.
pub fn print_disk_detail(d: &DiskInfo) {
    println!("ID:            {}", d.id);
    println!(
        "Logical Size:  {} ({} bytes)",
        format_byte_size(d.logical_bytes),
        d.logical_bytes
    );
    println!(
        "Allocated:     {} ({} bytes)",
        format_byte_size(d.allocated_bytes),
        d.allocated_bytes
    );
    if !d.label.is_empty() {
        println!("Label:         {}", d.label);
    }
    println!(
        "Attached To:   {}",
        if d.attached_sandbox_id.is_empty() {
            "-"
        } else {
            &d.attached_sandbox_id
        }
    );
    println!(
        "Snapshots:     {}",
        if d.snapshots.is_empty() {
            "(none)".to_string()
        } else {
            d.snapshots.join(", ")
        }
    );
}

/// Format a human-readable table of checkpoints including tree lineage columns.
pub fn print_checkpoint_table(checkpoints: &[CheckpointInfo]) {
    if checkpoints.is_empty() {
        println!("No checkpoints.");
        return;
    }
    println!(
        "{:<18} {:<16} {:<18} {:<18} {:<8} {:<8} {:<10} {:<12}",
        "ID", "NAME", "PARENT", "SOURCE_SANDBOX", "MEM_MIB", "CHILDREN", "REFS", "ASSET_VER"
    );
    for cp in checkpoints {
        let name = if cp.name.is_empty() { "-" } else { &cp.name };
        let parent = if cp.parent_checkpoint_id.is_empty() {
            "-"
        } else {
            &cp.parent_checkpoint_id
        };
        let src = if cp.source_sandbox_id.is_empty() {
            "-"
        } else {
            &cp.source_sandbox_id
        };
        let ver = if cp.asset_version.is_empty() {
            "-"
        } else {
            &cp.asset_version
        };
        let refs = if cp.descendant_ref_count > 0 {
            format!("{} (+{})", cp.ref_count, cp.descendant_ref_count)
        } else {
            cp.ref_count.to_string()
        };
        println!(
            "{:<18} {:<16} {:<18} {:<18} {:<8} {:<8} {:<10} {:<12}",
            cp.id, name, parent, src, cp.mem_size_mib, cp.child_count, refs, ver
        );
    }
}

/// Format checkpoints as an indented Unicode tree (`C0 -> C1 -> C2`).
#[must_use]
pub fn format_checkpoint_tree(checkpoints: &[CheckpointInfo]) -> String {
    if checkpoints.is_empty() {
        return "No checkpoints.\n".to_string();
    }

    let by_id: HashMap<&str, &CheckpointInfo> =
        checkpoints.iter().map(|c| (c.id.as_str(), c)).collect();
    let mut children: HashMap<&str, Vec<&CheckpointInfo>> = HashMap::new();
    let mut roots: Vec<&CheckpointInfo> = Vec::new();

    for cp in checkpoints {
        if !cp.parent_checkpoint_id.is_empty()
            && cp.parent_checkpoint_id != cp.id
            && by_id.contains_key(cp.parent_checkpoint_id.as_str())
        {
            children
                .entry(cp.parent_checkpoint_id.as_str())
                .or_default()
                .push(cp);
        } else {
            roots.push(cp);
        }
    }

    let sort_nodes = |nodes: &mut Vec<&CheckpointInfo>| {
        nodes.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
    };
    sort_nodes(&mut roots);
    for kids in children.values_mut() {
        sort_nodes(kids);
    }

    fn format_node_summary(cp: &CheckpointInfo, show_parent: bool) -> String {
        let mut meta = Vec::new();
        if show_parent && !cp.parent_checkpoint_id.is_empty() {
            meta.push(format!("parent={}", cp.parent_checkpoint_id));
        }
        meta.push(format!("depth={}", cp.depth));
        meta.push(format!("refs={}", cp.ref_count));
        if cp.descendant_ref_count > 0 {
            meta.push(format!("desc_refs={}", cp.descendant_ref_count));
        }
        if cp.child_count > 0 {
            meta.push(format!("children={}", cp.child_count));
        }
        meta.push(format!("{} MiB", cp.mem_size_mib));
        if cp.name.is_empty() || cp.name == cp.id {
            format!("{} [{}]", cp.id, meta.join(", "))
        } else {
            format!("{} ({}) [{}]", cp.id, cp.name, meta.join(", "))
        }
    }

    fn render_children<'a>(
        parent_id: &'a str,
        prefix: &str,
        children: &HashMap<&'a str, Vec<&'a CheckpointInfo>>,
        visited: &mut HashSet<&'a str>,
        out: &mut String,
    ) {
        let Some(kids) = children.get(parent_id) else {
            return;
        };
        for (idx, kid) in kids.iter().enumerate() {
            if !visited.insert(kid.id.as_str()) {
                continue;
            }
            let is_last = idx + 1 == kids.len();
            let branch = if is_last { "└── " } else { "├── " };
            let _ = writeln!(out, "{prefix}{branch}{}", format_node_summary(kid, false));
            let next_prefix = if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            render_children(kid.id.as_str(), &next_prefix, children, visited, out);
        }
    }

    let mut out = String::new();
    let mut visited: HashSet<&str> = HashSet::new();
    for root in roots {
        if !visited.insert(root.id.as_str()) {
            continue;
        }
        let _ = writeln!(out, "{}", format_node_summary(root, true));
        render_children(root.id.as_str(), "", &children, &mut visited, &mut out);
    }

    let mut remaining: Vec<&CheckpointInfo> = checkpoints
        .iter()
        .filter(|cp| !visited.contains(cp.id.as_str()))
        .collect();
    sort_nodes(&mut remaining);
    for node in remaining {
        if !visited.insert(node.id.as_str()) {
            continue;
        }
        let _ = writeln!(out, "{}", format_node_summary(node, true));
        render_children(node.id.as_str(), "", &children, &mut visited, &mut out);
    }
    out
}

/// Print checkpoints as an indented Unicode tree (`C0 -> C1 -> C2`).
pub fn print_checkpoint_tree(checkpoints: &[CheckpointInfo]) {
    print!("{}", format_checkpoint_tree(checkpoints));
}

/// Human-readable string representation of `PtySessionState`.
#[must_use]
pub fn pty_session_state_name(state: i32) -> &'static str {
    match PtySessionState::try_from(state).unwrap_or(PtySessionState::Unspecified) {
        PtySessionState::Unspecified => "UNSPECIFIED",
        PtySessionState::Attached => "ATTACHED",
        PtySessionState::Detached => "DETACHED",
        PtySessionState::Exited => "EXITED",
    }
}

#[derive(Debug, Serialize)]
pub struct PtyExitView {
    pub exit_code: i32,
    pub signal: i32,
    pub status: &'static str,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error_message: String,
}

impl From<&CommandExit> for PtyExitView {
    fn from(exit: &CommandExit) -> Self {
        Self {
            exit_code: exit.exit_code,
            signal: exit.signal,
            status: exit_status_name(exit.status),
            duration_ms: exit.duration_ms,
            error_message: exit.error_message.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct PtySessionView {
    pub session_id: String,
    pub sandbox_id: String,
    pub state: &'static str,
    pub argv: Vec<String>,
    pub cols: u32,
    pub rows: u32,
    pub term: String,
    pub created_at_unix_ms: u64,
    pub last_attached_unix_ms: u64,
    pub buffered_bytes: u64,
    pub detach_on_disconnect: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<PtyExitView>,
}

impl From<&PtySessionInfo> for PtySessionView {
    fn from(s: &PtySessionInfo) -> Self {
        Self {
            session_id: s.session_id.clone(),
            sandbox_id: s.sandbox_id.clone(),
            state: pty_session_state_name(s.state),
            argv: s.argv.clone(),
            cols: s.cols,
            rows: s.rows,
            term: s.term.clone(),
            created_at_unix_ms: s.created_at_unix_ms,
            last_attached_unix_ms: s.last_attached_unix_ms,
            buffered_bytes: s.buffered_bytes,
            detach_on_disconnect: s.detach_on_disconnect,
            exit: s.exit.as_ref().map(PtyExitView::from),
        }
    }
}

/// Print named persistent PTY sessions as a human-readable table.
pub fn print_pty_sessions_table(sessions: &[PtySessionInfo]) {
    if sessions.is_empty() {
        println!("No named PTY sessions.");
        return;
    }
    println!(
        "{:<18} {:<10} {:<10} {:<10} {:<16} ARGV",
        "SESSION_ID", "STATE", "SIZE", "BUFFERED", "TERM"
    );
    for s in sessions {
        let size = format!("{}x{}", s.cols, s.rows);
        let term = if s.term.is_empty() { "-" } else { &s.term };
        let argv = if s.argv.is_empty() {
            "-".to_string()
        } else {
            s.argv.join(" ")
        };
        println!(
            "{:<18} {:<10} {:<10} {:<10} {:<16} {}",
            s.session_id,
            pty_session_state_name(s.state),
            size,
            s.buffered_bytes,
            term,
            argv
        );
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceCommitView {
    pub commit_id: String,
    pub tree_id: String,
    pub parents: Vec<String>,
    pub message: String,
    pub author: String,
    pub created_at_unix_ms: u64,
    pub metadata: BTreeMap<String, String>,
}

impl From<&WorkspaceCommitInfo> for WorkspaceCommitView {
    fn from(c: &WorkspaceCommitInfo) -> Self {
        Self {
            commit_id: c.commit_id.clone(),
            tree_id: c.tree_id.clone(),
            parents: c.parents.clone(),
            message: c.message.clone(),
            author: c.author.clone(),
            created_at_unix_ms: c.created_at_unix_ms,
            metadata: c
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceBranchView {
    pub name: String,
    pub head_commit_id: String,
    pub tree_id: String,
    pub message: String,
    pub created_at_unix_ms: u64,
    pub metadata: BTreeMap<String, String>,
}

impl From<&WorkspaceBranchInfo> for WorkspaceBranchView {
    fn from(b: &WorkspaceBranchInfo) -> Self {
        Self {
            name: b.name.clone(),
            head_commit_id: b.head_commit_id.clone(),
            tree_id: b.tree_id.clone(),
            message: b.message.clone(),
            created_at_unix_ms: b.created_at_unix_ms,
            metadata: b
                .metadata
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceDiffStatsView {
    pub added: u64,
    pub deleted: u64,
    pub modified: u64,
    pub bytes_added: u64,
    pub bytes_deleted: u64,
}

impl From<&WorkspaceDiffStats> for WorkspaceDiffStatsView {
    fn from(s: &WorkspaceDiffStats) -> Self {
        Self {
            added: s.added,
            deleted: s.deleted,
            modified: s.modified,
            bytes_added: s.bytes_added,
            bytes_deleted: s.bytes_deleted,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceDiffEntryView {
    pub path: String,
    pub kind: &'static str,
    pub old_kind: String,
    pub new_kind: String,
    pub old_size: u64,
    pub new_size: u64,
}

impl From<&WorkspaceDiffEntry> for WorkspaceDiffEntryView {
    fn from(e: &WorkspaceDiffEntry) -> Self {
        let kind =
            match WorkspaceDiffKind::try_from(e.kind).unwrap_or(WorkspaceDiffKind::Unspecified) {
                WorkspaceDiffKind::Added => "ADDED",
                WorkspaceDiffKind::Deleted => "DELETED",
                WorkspaceDiffKind::Modified => "MODIFIED",
                WorkspaceDiffKind::Unspecified => "UNSPECIFIED",
            };
        Self {
            path: e.path.clone(),
            kind,
            old_kind: e.old_kind.clone(),
            new_kind: e.new_kind.clone(),
            old_size: e.old_size,
            new_size: e.new_size,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct WorkspaceDriftEntryView {
    pub path: String,
    pub reason: String,
}

impl From<&WorkspaceDriftEntry> for WorkspaceDriftEntryView {
    fn from(d: &WorkspaceDriftEntry) -> Self {
        Self {
            path: d.path.clone(),
            reason: d.reason.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cp(
        id: &str,
        parent: &str,
        depth: u32,
        child_count: u32,
        refs: (u32, u32),
        ts: u64,
    ) -> CheckpointInfo {
        let name = id.strip_prefix("cp-").unwrap_or(id);
        CheckpointInfo {
            id: id.to_string(),
            name: name.to_string(),
            source_sandbox_id: "sb-1".to_string(),
            vcpu_count: 2,
            mem_size_mib: 256,
            memory_file_bytes: 256 * 1024 * 1024,
            created_at_unix_ms: ts,
            ref_count: refs.0,
            labels: HashMap::new(),
            asset_version: "v1".to_string(),
            parent_checkpoint_id: parent.to_string(),
            depth,
            child_count,
            descendant_ref_count: refs.1,
        }
    }

    #[test]
    fn format_checkpoint_tree_renders_multilevel_hierarchy() {
        let cps = vec![
            make_cp("cp-c0", "", 0, 2, (0, 1), 100),
            make_cp("cp-c1", "cp-c0", 1, 1, (0, 1), 200),
            make_cp("cp-c1b", "cp-c0", 1, 0, (0, 0), 250),
            make_cp("cp-c2", "cp-c1", 2, 0, (1, 0), 300),
        ];
        let rendered = format_checkpoint_tree(&cps);
        let expected = "\
cp-c0 (c0) [depth=0, refs=0, desc_refs=1, children=2, 256 MiB]
├── cp-c1 (c1) [depth=1, refs=0, desc_refs=1, children=1, 256 MiB]
│   └── cp-c2 (c2) [depth=2, refs=1, 256 MiB]
└── cp-c1b (c1b) [depth=1, refs=0, 256 MiB]
";
        assert_eq!(rendered, expected);
    }

    #[test]
    fn format_checkpoint_tree_preserves_cyclic_and_self_parent_nodes() {
        let cps = vec![
            make_cp("cp-self", "cp-self", 0, 0, (0, 0), 100),
            make_cp("cp-a", "cp-b", 1, 1, (0, 0), 200),
            make_cp("cp-b", "cp-a", 1, 1, (0, 0), 210),
        ];
        let rendered = format_checkpoint_tree(&cps);
        assert!(rendered.contains("cp-self"), "rendered={rendered}");
        assert!(rendered.contains("cp-a"), "rendered={rendered}");
        assert!(rendered.contains("cp-b"), "rendered={rendered}");
    }

    fn make_sandbox_with_network(enabled: bool, deny_connect: bool) -> SandboxInfo {
        SandboxInfo {
            id: "sb-parity".to_string(),
            name: "parity".to_string(),
            state: SandboxState::Ready as i32,
            vcpu_count: 2,
            mem_size_mib: 256,
            network: Some(SandboxNetworkInfo {
                enabled,
                proxy_url: "http://127.0.0.1:3128".to_string(),
                allowed_hosts: vec!["api.openai.com:443".to_string()],
                secret_names: vec!["API_KEY".to_string()],
                deny_connect,
                upstream_tls_mode: ProxyUpstreamTlsMode::AllAllowlisted as i32,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn format_sandbox_detail_prints_deny_connect_when_enabled() {
        let sb = make_sandbox_with_network(true, true);
        let rendered = format_sandbox_detail(&sb);
        assert!(
            rendered.contains(
                "Secrets:       API_KEY\nDeny CONNECT:  enabled\nUpstream TLS:  ALL_ALLOWLISTED"
            ),
            "rendered={rendered}"
        );
    }

    #[test]
    fn format_sandbox_detail_omits_deny_connect_when_disabled() {
        let sb = make_sandbox_with_network(true, false);
        let rendered = format_sandbox_detail(&sb);
        assert!(
            !rendered.contains("Deny CONNECT:"),
            "unexpected Deny CONNECT line in rendered={rendered}"
        );
        assert!(
            rendered.contains("Upstream TLS:  ALL_ALLOWLISTED"),
            "rendered={rendered}"
        );
    }

    #[test]
    fn format_sandbox_detail_omits_network_section_when_disabled() {
        let sb = make_sandbox_with_network(false, true);
        let rendered = format_sandbox_detail(&sb);
        assert!(!rendered.contains("Proxy URL:"), "rendered={rendered}");
        assert!(!rendered.contains("Deny CONNECT:"), "rendered={rendered}");
    }
}

//! Host-side Linux cgroup v2 per-sandbox resource governance (`cpu.max`, `memory.max`,
//! optional `io.max`), with structured diagnostics and graceful degradation in restricted or
//! unprivileged container environments (such as LXC without writable `/sys/fs/cgroup` delegation).

mod fs;
mod limits;
#[cfg(test)]
mod tests;

use std::env;
use std::fs::{self as std_fs, OpenOptions};
use std::path::PathBuf;

use serde::Serialize;

pub use fs::{SandboxCgroupGuard, parse_cgroup_v2_self_path, resolve_block_device_major_minor};
pub use limits::{
    CgroupIoLimits, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_MEMORY_OVERHEAD_BYTES, SandboxCgroupLimits,
};

use fs::{
    create_unique_sandbox_cgroup_dir, detect_lxc_container, enable_missing_subtree_controllers,
    is_direct_child_of, lxc_suffix, read_controller_list, read_procs, remove_empty_cgroup_dir,
    write_cgroup_file, write_sandbox_limits,
};

/// Default Linux cgroup v2 unified hierarchy mount point.
pub const DEFAULT_CGROUP_MOUNT: &str = "/sys/fs/cgroup";
/// Default procfs file reporting the current process's cgroup v2 path (`0::<path>`).
pub const DEFAULT_PROC_CGROUP_PATH: &str = "/proc/self/cgroup";

const ENV_CGROUP_ROOT: &str = "PUMICE_CGROUP_ROOT";
const DAEMON_LEAF_CGROUP: &str = "pumice-daemon";

/// Delegation state reported by [`CgroupGovernor::probe_diagnostics`] and `doctor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CgroupDelegationState {
    /// Unified cgroup v2 delegation is writable and at least one core controller (`cpu` or
    /// `memory`) can be enforced on per-sandbox child cgroups.
    Writable,
    /// Cgroup v2 is mounted, but delegation or required controllers are restricted (for example
    /// inside an unprivileged LXC container or non-delegated systemd scope).
    DegradedReadOnlyOrRestricted,
    /// Unified cgroup v2 hierarchy is absent or `/proc/self/cgroup` does not expose a `0::` path.
    Unavailable,
}

/// Structured host cgroup v2 readiness diagnostics exposed by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupDiagnostics {
    pub state: CgroupDelegationState,
    pub cgroup_mount: PathBuf,
    pub self_cgroup_path: Option<String>,
    pub delegation_root: Option<PathBuf>,
    pub available_controllers: Vec<String>,
    pub delegated_controllers: Vec<String>,
    pub cpu_enforced: bool,
    pub memory_enforced: bool,
    pub io_enforced: bool,
    pub in_lxc_container: bool,
    pub reason: Option<String>,
}

/// Result of attempting to apply per-sandbox cgroup v2 limits to a VMM process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupApplyReport {
    pub sandbox_id: String,
    pub pid: u32,
    pub state: CgroupDelegationState,
    pub cgroup_dir: Option<PathBuf>,
    pub cpu_max_written: Option<String>,
    pub memory_max_written: Option<u64>,
    pub io_max_written: Option<String>,
    pub enrolled_pid: bool,
    pub warnings: Vec<String>,
    pub degraded_reason: Option<String>,
}

/// Host cgroup v2 governance coordinator.
#[derive(Debug, Clone)]
pub struct CgroupGovernor {
    cgroup_mount: PathBuf,
    proc_cgroup_path: PathBuf,
    root_override: Option<PathBuf>,
}

impl Default for CgroupGovernor {
    fn default() -> Self {
        Self::open_default()
    }
}

impl CgroupGovernor {
    /// Construct a governor targeting the host `/sys/fs/cgroup` and `/proc/self/cgroup`
    /// (honoring `PUMICE_CGROUP_ROOT` if set).
    #[must_use]
    pub fn open_default() -> Self {
        let root_override = env::var(ENV_CGROUP_ROOT)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            cgroup_mount: PathBuf::from(DEFAULT_CGROUP_MOUNT),
            proc_cgroup_path: PathBuf::from(DEFAULT_PROC_CGROUP_PATH),
            root_override,
        }
    }

    /// Construct a governor with explicit filesystem paths (primarily for unit/integration tests).
    #[must_use]
    pub fn with_paths(
        cgroup_mount: impl Into<PathBuf>,
        proc_cgroup_path: impl Into<PathBuf>,
        root_override: Option<PathBuf>,
    ) -> Self {
        Self {
            cgroup_mount: cgroup_mount.into(),
            proc_cgroup_path: proc_cgroup_path.into(),
            root_override,
        }
    }

    /// Probe host cgroup v2 readiness without mutating process membership or leaving probe dirs.
    #[must_use]
    pub fn probe_diagnostics(&self) -> CgroupDiagnostics {
        let in_lxc_container = detect_lxc_container(&self.cgroup_mount);
        let root_controllers_path = self.cgroup_mount.join("cgroup.controllers");
        if !root_controllers_path.exists() {
            return CgroupDiagnostics {
                state: CgroupDelegationState::Unavailable,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path: None,
                delegation_root: None,
                available_controllers: Vec::new(),
                delegated_controllers: Vec::new(),
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup v2 unified hierarchy not detected at {} (missing cgroup.controllers)",
                    self.cgroup_mount.display()
                )),
            };
        }

        let self_cgroup_path = match self.resolve_self_cgroup_path() {
            Ok(p) => p,
            Err(reason) => {
                return CgroupDiagnostics {
                    state: CgroupDelegationState::Unavailable,
                    cgroup_mount: self.cgroup_mount.clone(),
                    self_cgroup_path: None,
                    delegation_root: None,
                    available_controllers: Vec::new(),
                    delegated_controllers: Vec::new(),
                    cpu_enforced: false,
                    memory_enforced: false,
                    io_enforced: false,
                    in_lxc_container,
                    reason: Some(reason),
                };
            }
        };

        let candidate_root = self.candidate_root(self_cgroup_path.as_deref());
        let available_controllers =
            read_controller_list(&candidate_root.join("cgroup.controllers")).unwrap_or_default();
        let delegated_controllers =
            read_controller_list(&candidate_root.join("cgroup.subtree_control"))
                .unwrap_or_default();

        if available_controllers.is_empty() && !candidate_root.join("cgroup.controllers").exists() {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root.clone()),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup delegation directory {} is inaccessible or missing cgroup.controllers{}",
                    candidate_root.display(),
                    lxc_suffix(in_lxc_container)
                )),
            };
        }

        let probe_dir = candidate_root.join(format!(".pumice-probe-{}", std::process::id()));
        if let Err(err) = std_fs::create_dir(&probe_dir) {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root.clone()),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "cgroup delegation directory {} is not writable ({err}){}",
                    candidate_root.display(),
                    lxc_suffix(in_lxc_container)
                )),
            };
        }
        let _ = std_fs::remove_dir(&probe_dir);

        let has_cpu_avail = available_controllers.iter().any(|c| c == "cpu");
        let has_mem_avail = available_controllers.iter().any(|c| c == "memory");
        if !has_cpu_avail && !has_mem_avail {
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!(
                    "neither `cpu` nor `memory` controller is available in cgroup.controllers{}",
                    lxc_suffix(in_lxc_container)
                )),
            };
        }

        let has_cpu_sub = delegated_controllers.iter().any(|c| c == "cpu");
        let has_mem_sub = delegated_controllers.iter().any(|c| c == "memory");
        let has_io_sub = delegated_controllers.iter().any(|c| c == "io");
        let has_io_avail = available_controllers.iter().any(|c| c == "io");

        let subtree_path = candidate_root.join("cgroup.subtree_control");
        let subtree_writable = OpenOptions::new().write(true).open(&subtree_path).is_ok();
        let procs = read_procs(&candidate_root.join("cgroup.procs")).unwrap_or_default();
        let self_pid = std::process::id();
        let can_enable_subtree = subtree_writable
            && (candidate_root == self.cgroup_mount
                || procs.is_empty()
                || procs
                    .iter()
                    .all(|&p| p == self_pid || is_direct_child_of(p, self_pid)));

        let cpu_enforced = has_cpu_sub || (has_cpu_avail && can_enable_subtree);
        let memory_enforced = has_mem_sub || (has_mem_avail && can_enable_subtree);
        let io_enforced = has_io_sub || (has_io_avail && can_enable_subtree);

        if !cpu_enforced && !memory_enforced {
            let detail = if !subtree_writable {
                format!(
                    "cgroup.subtree_control at {} is not writable",
                    subtree_path.display()
                )
            } else {
                format!(
                    "cgroup.subtree_control at {} cannot enable controllers while other processes occupy cgroup.procs (EBUSY)",
                    subtree_path.display()
                )
            };
            return CgroupDiagnostics {
                state: CgroupDelegationState::DegradedReadOnlyOrRestricted,
                cgroup_mount: self.cgroup_mount.clone(),
                self_cgroup_path,
                delegation_root: Some(candidate_root),
                available_controllers,
                delegated_controllers,
                cpu_enforced: false,
                memory_enforced: false,
                io_enforced: false,
                in_lxc_container,
                reason: Some(format!("{detail}{}", lxc_suffix(in_lxc_container))),
            };
        }

        CgroupDiagnostics {
            state: CgroupDelegationState::Writable,
            cgroup_mount: self.cgroup_mount.clone(),
            self_cgroup_path,
            delegation_root: Some(candidate_root),
            available_controllers,
            delegated_controllers,
            cpu_enforced,
            memory_enforced,
            io_enforced,
            in_lxc_container,
            reason: None,
        }
    }

    /// Create a per-sandbox cgroup directory, write `cpu.max`, `memory.max`, and optional `io.max`,
    /// and enroll `pid` in `cgroup.procs`. Degrades gracefully on restricted hosts without erroring.
    #[must_use]
    pub fn apply_for_pid(
        &self,
        pid: u32,
        sandbox_id: &str,
        limits: &SandboxCgroupLimits,
    ) -> (Option<SandboxCgroupGuard>, CgroupApplyReport) {
        let in_lxc = detect_lxc_container(&self.cgroup_mount);
        let mut report = CgroupApplyReport {
            sandbox_id: sandbox_id.to_string(),
            pid,
            state: CgroupDelegationState::Unavailable,
            cgroup_dir: None,
            cpu_max_written: None,
            memory_max_written: None,
            io_max_written: None,
            enrolled_pid: false,
            warnings: Vec::new(),
            degraded_reason: None,
        };

        if !self.cgroup_mount.join("cgroup.controllers").exists() {
            report.degraded_reason = Some(format!(
                "cgroup v2 unified hierarchy not detected at {}",
                self.cgroup_mount.display()
            ));
            return (None, report);
        }

        let self_cgroup_path = match self.resolve_self_cgroup_path() {
            Ok(p) => p,
            Err(reason) => {
                report.degraded_reason = Some(reason);
                return (None, report);
            }
        };

        let delegation_root = self.candidate_root(self_cgroup_path.as_deref());
        let Ok(available) = read_controller_list(&delegation_root.join("cgroup.controllers"))
        else {
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "cgroup delegation directory {} is inaccessible{}",
                delegation_root.display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        };

        let mut want_controllers: Vec<&str> = Vec::new();
        if available.iter().any(|c| c == "cpu") {
            want_controllers.push("cpu");
        }
        if available.iter().any(|c| c == "memory") {
            want_controllers.push("memory");
        }
        if limits.io.as_ref().is_some_and(|io| !io.is_empty())
            && available.iter().any(|c| c == "io")
        {
            want_controllers.push("io");
        }

        let subtree = enable_missing_subtree_controllers(
            &delegation_root,
            &self.cgroup_mount,
            &want_controllers,
            pid,
            &mut report.warnings,
        );

        let cpu_enabled = subtree.iter().any(|c| c == "cpu");
        let memory_enabled = subtree.iter().any(|c| c == "memory");
        let io_enabled = subtree.iter().any(|c| c == "io");

        if !cpu_enabled && !memory_enabled {
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "neither `cpu` nor `memory` controller is delegated at {}{}",
                delegation_root.display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        }

        let sandbox_dir = match create_unique_sandbox_cgroup_dir(&delegation_root, sandbox_id, pid)
        {
            Ok(dir) => dir,
            Err(err) => {
                report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
                report.degraded_reason = Some(format!(
                    "failed to create per-sandbox cgroup under {}: {err}{}",
                    delegation_root.display(),
                    lxc_suffix(in_lxc)
                ));
                return (None, report);
            }
        };

        write_sandbox_limits(
            &sandbox_dir,
            limits,
            cpu_enabled,
            memory_enabled,
            io_enabled,
            &mut report,
        );

        if let Err(err) = write_cgroup_file(&sandbox_dir.join("cgroup.procs"), &format!("{pid}\n"))
        {
            let _ = remove_empty_cgroup_dir(&sandbox_dir);
            report.state = CgroupDelegationState::DegradedReadOnlyOrRestricted;
            report.degraded_reason = Some(format!(
                "failed to enroll VMM PID {pid} into {}: {err}{}",
                sandbox_dir.join("cgroup.procs").display(),
                lxc_suffix(in_lxc)
            ));
            return (None, report);
        }

        report.state = CgroupDelegationState::Writable;
        report.cgroup_dir = Some(sandbox_dir.clone());
        report.enrolled_pid = true;
        (Some(SandboxCgroupGuard::new(sandbox_dir)), report)
    }

    fn resolve_self_cgroup_path(&self) -> Result<Option<String>, String> {
        if self.root_override.is_some() {
            return Ok(None);
        }
        let raw = std_fs::read_to_string(&self.proc_cgroup_path)
            .map_err(|err| format!("failed to read {}: {err}", self.proc_cgroup_path.display()))?;
        parse_cgroup_v2_self_path(&raw).map(Some).ok_or_else(|| {
            format!(
                "no unified cgroup v2 (`0::`) entry found in {}",
                self.proc_cgroup_path.display()
            )
        })
    }

    fn candidate_root(&self, self_cgroup_path: Option<&str>) -> PathBuf {
        if let Some(ref explicit) = self.root_override {
            return explicit.clone();
        }
        let resolved = match self_cgroup_path {
            Some(rel) => {
                let trimmed = rel.trim_start_matches('/');
                if trimmed.is_empty() {
                    self.cgroup_mount.clone()
                } else {
                    self.cgroup_mount.join(trimmed)
                }
            }
            None => self.cgroup_mount.clone(),
        };
        if resolved != self.cgroup_mount
            && resolved.file_name().and_then(|n| n.to_str()) == Some(DAEMON_LEAF_CGROUP)
            && let Some(parent) = resolved.parent()
            && parent.join("cgroup.controllers").exists()
        {
            return parent.to_path_buf();
        }
        resolved
    }
}

/// Convenience helper for `doctor`: probe default host cgroup v2 governance readiness.
#[must_use]
pub fn probe_cgroup_diagnostics() -> CgroupDiagnostics {
    CgroupGovernor::open_default().probe_diagnostics()
}

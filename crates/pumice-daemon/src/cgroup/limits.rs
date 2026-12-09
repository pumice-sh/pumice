use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};

/// Default CFS quota period (`100 ms`) used for `cpu.max`.
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
/// Base host memory overhead headroom (128 MiB) added on top of guest RAM for `memory.max` so
/// Firecracker VMM allocations, VirtioConsole buffers, and mmapped rootfs pages do not trigger
/// spurious cgroup OOM kills.
pub const DEFAULT_VMM_MEMORY_OVERHEAD_BYTES: u64 = 128 * 1024 * 1024;

const ENV_CGROUP_IO_RBPS: &str = "PUMICE_CGROUP_IO_RBPS";
const ENV_CGROUP_IO_WBPS: &str = "PUMICE_CGROUP_IO_WBPS";
const ENV_CGROUP_IO_RIOPS: &str = "PUMICE_CGROUP_IO_RIOPS";
const ENV_CGROUP_IO_WIOPS: &str = "PUMICE_CGROUP_IO_WIOPS";
const ENV_CGROUP_MEM_OVERHEAD_MIB: &str = "PUMICE_CGROUP_MEMORY_OVERHEAD_MIB";

pub(super) const LABEL_IO_RBPS: &str = "pumice.cgroup.io.rbps";
const LABEL_IO_WBPS: &str = "pumice.cgroup.io.wbps";
const LABEL_IO_RIOPS: &str = "pumice.cgroup.io.riops";
pub(super) const LABEL_IO_WIOPS: &str = "pumice.cgroup.io.wiops";
const LABEL_MEM_OVERHEAD_MIB: &str = "pumice.cgroup.memory_overhead_mib";

/// Optional per-sandbox block I/O limits written to `io.max` when the `io` controller is
/// delegated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CgroupIoLimits {
    /// Explicit `(major, minor)` block device ID; resolved from `device_path` if `None`.
    pub device: Option<(u32, u32)>,
    /// Host path whose backing device `(major, minor)` is inspected via `stat.st_dev`.
    pub device_path: Option<PathBuf>,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

impl CgroupIoLimits {
    /// Returns `true` when no read/write bandwidth or IOPS cap is configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rbps.is_none() && self.wbps.is_none() && self.riops.is_none() && self.wiops.is_none()
    }

    /// Format a single cgroup v2 `io.max` line for `(major, minor)`.
    #[must_use]
    pub fn format_io_max(&self, major: u32, minor: u32) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let mut line = format!("{major}:{minor}");
        if let Some(v) = self.rbps {
            line.push_str(&format!(" rbps={v}"));
        }
        if let Some(v) = self.wbps {
            line.push_str(&format!(" wbps={v}"));
        }
        if let Some(v) = self.riops {
            line.push_str(&format!(" riops={v}"));
        }
        if let Some(v) = self.wiops {
            line.push_str(&format!(" wiops={v}"));
        }
        line.push('\n');
        Some(line)
    }
}

/// Resource governance limits derived from a sandbox's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCgroupLimits {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub cpu_period_us: u64,
    pub memory_overhead_bytes: Option<u64>,
    pub io: Option<CgroupIoLimits>,
}

impl SandboxCgroupLimits {
    /// Derive cgroup v2 limits from sandbox vCPU/RAM settings, optional sandbox labels, and
    /// optional backing storage paths.
    #[must_use]
    pub fn from_sandbox_config(
        vcpu_count: u32,
        mem_size_mib: u32,
        labels: &HashMap<String, String>,
        disk_path: Option<&Path>,
        fallback_io_path: Option<&Path>,
    ) -> Self {
        let memory_overhead_bytes =
            parse_u64_label_or_env(labels, LABEL_MEM_OVERHEAD_MIB, ENV_CGROUP_MEM_OVERHEAD_MIB)
                .map(|mib| mib.saturating_mul(1024 * 1024));

        let io_limits = CgroupIoLimits {
            device: None,
            device_path: disk_path
                .map(Path::to_path_buf)
                .or_else(|| fallback_io_path.map(Path::to_path_buf)),
            rbps: parse_u64_label_or_env(labels, LABEL_IO_RBPS, ENV_CGROUP_IO_RBPS),
            wbps: parse_u64_label_or_env(labels, LABEL_IO_WBPS, ENV_CGROUP_IO_WBPS),
            riops: parse_u64_label_or_env(labels, LABEL_IO_RIOPS, ENV_CGROUP_IO_RIOPS),
            wiops: parse_u64_label_or_env(labels, LABEL_IO_WIOPS, ENV_CGROUP_IO_WIOPS),
        };

        Self {
            vcpu_count,
            mem_size_mib,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_overhead_bytes,
            io: (!io_limits.is_empty()).then_some(io_limits),
        }
    }

    /// Format the `cpu.max` string (`"<quota_us> <period_us>\n"`), or `None` if `vcpu_count == 0`.
    #[must_use]
    pub fn cpu_max_value(&self) -> Option<String> {
        if self.vcpu_count == 0 {
            return None;
        }
        let period = self.cpu_period_us.max(1_000);
        let quota = u64::from(self.vcpu_count).saturating_mul(period);
        Some(format!("{quota} {period}\n"))
    }

    /// Compute `memory.max` in bytes (`guest_ram + VMM overhead`), or `None` if `mem_size_mib == 0`.
    #[must_use]
    pub fn memory_max_bytes(&self) -> Option<u64> {
        if self.mem_size_mib == 0 {
            return None;
        }
        let guest_bytes = u64::from(self.mem_size_mib).saturating_mul(1024 * 1024);
        let overhead = self
            .memory_overhead_bytes
            .unwrap_or_else(|| DEFAULT_VMM_MEMORY_OVERHEAD_BYTES.saturating_add(guest_bytes / 8));
        Some(guest_bytes.saturating_add(overhead))
    }
}

fn parse_u64_label_or_env(
    labels: &HashMap<String, String>,
    label_key: &str,
    env_key: &str,
) -> Option<u64> {
    if let Some(raw) = labels.get(label_key)
        && let Ok(val) = raw.trim().parse::<u64>()
        && val > 0
    {
        return Some(val);
    }
    env::var(env_key)
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&val| val > 0)
}

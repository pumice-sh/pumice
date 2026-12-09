use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use super::{CgroupApplyReport, DAEMON_LEAF_CGROUP, SandboxCgroupLimits};

const SYS_DEV_BLOCK_DIR: &str = "/sys/dev/block";

static CGROUP_SUBTREE_LOCK: Mutex<()> = Mutex::new(());

/// RAII handle owning a per-sandbox cgroup v2 directory (`rmdir` cleanup on destroy/drop).
#[derive(Debug)]
pub struct SandboxCgroupGuard {
    dir: Option<PathBuf>,
}

impl SandboxCgroupGuard {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self { dir: Some(dir) }
    }

    /// Path to the active per-sandbox cgroup directory, if still owned.
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Remove the per-sandbox cgroup directory synchronously (single best-effort attempt).
    pub fn cleanup_now(&mut self) -> io::Result<()> {
        let Some(dir) = self.dir.take() else {
            return Ok(());
        };
        remove_empty_cgroup_dir(&dir)
    }

    /// Remove the per-sandbox cgroup directory after child reaping, retrying briefly on `EBUSY`
    /// while the kernel drains `cgroup.procs`.
    pub async fn cleanup_async(&mut self) -> io::Result<()> {
        let Some(dir) = self.dir.take() else {
            return Ok(());
        };
        for attempt in 0..6 {
            match remove_empty_cgroup_dir(&dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 5 => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

impl Drop for SandboxCgroupGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let _ = remove_empty_cgroup_dir(&dir);
        }
    }
}

/// Parse the unified cgroup v2 (`0::<path>`) line from `/proc/self/cgroup` contents.
#[must_use]
pub fn parse_cgroup_v2_self_path(proc_cgroup: &str) -> Option<String> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Resolve the backing `(major, minor)` whole-block-device numbers for `path` via `stat.st_dev`
/// and `/sys/dev/block` (mapping partition devices to their parent block device for `io.max`).
///
/// # Errors
/// Returns an `io::Error` if `path` cannot be `stat`ed.
pub fn resolve_block_device_major_minor(path: &Path) -> io::Result<(u32, u32)> {
    let meta = fs::metadata(path)?;
    let dev = libc::dev_t::from(meta.dev());
    let (major, minor) = (libc::major(dev), libc::minor(dev));
    Ok(resolve_whole_block_device_with_sysfs(
        major,
        minor,
        Path::new(SYS_DEV_BLOCK_DIR),
    ))
}

pub(super) fn resolve_whole_block_device_with_sysfs(
    major: u32,
    minor: u32,
    sys_dev_block: &Path,
) -> (u32, u32) {
    if major == 0 {
        return (major, minor);
    }
    let dev_dir = sys_dev_block.join(format!("{major}:{minor}"));
    if !dev_dir.join("partition").exists() {
        return (major, minor);
    }
    let parent_dev = dev_dir.join("../dev");
    let Ok(raw) = fs::read_to_string(parent_dev) else {
        return (major, minor);
    };
    let Some((maj_s, min_s)) = raw.trim().split_once(':') else {
        return (major, minor);
    };
    match (maj_s.parse::<u32>(), min_s.parse::<u32>()) {
        (Ok(pmaj), Ok(pmin)) => (pmaj, pmin),
        _ => (major, minor),
    }
}

pub(super) fn enable_missing_subtree_controllers(
    delegation_root: &Path,
    cgroup_mount: &Path,
    want_controllers: &[&str],
    pid: u32,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let _subtree_guard = CGROUP_SUBTREE_LOCK.lock().ok();
    let mut subtree =
        read_controller_list(&delegation_root.join("cgroup.subtree_control")).unwrap_or_default();
    let missing: Vec<&str> = want_controllers
        .iter()
        .copied()
        .filter(|c| !subtree.iter().any(|s| s == c))
        .collect();

    if !missing.is_empty() {
        let subtree_path = delegation_root.join("cgroup.subtree_control");
        let self_pid = std::process::id();

        // In cgroup v2, non-root cgroups cannot mix internal processes and enabled domain
        // controllers (`EBUSY`), and enabling a threaded controller like `+cpu` alone before
        // moving processes converts the cgroup to `domain threaded` (making child cgroups
        // `domain invalid`). Migrate our processes to `pumice-daemon` FIRST while the parent
        // is still a clean `domain` cgroup.
        let mut ready_for_subtree = delegation_root == cgroup_mount;
        if !ready_for_subtree {
            let procs = read_procs(&delegation_root.join("cgroup.procs")).unwrap_or_default();
            if procs.is_empty() {
                ready_for_subtree = true;
            } else if procs
                .iter()
                .all(|&p| p == self_pid || p == pid || is_direct_child_of(p, self_pid))
            {
                let daemon_dir = delegation_root.join(DAEMON_LEAF_CGROUP);
                if fs::create_dir(&daemon_dir).is_ok() || daemon_dir.is_dir() {
                    let daemon_procs = daemon_dir.join("cgroup.procs");
                    let mut moved_all = true;
                    for proc_pid in procs {
                        match write_cgroup_file(&daemon_procs, &format!("{proc_pid}\n")) {
                            Ok(()) => {}
                            Err(err)
                                if err.raw_os_error() == Some(libc::ESRCH)
                                    || err.kind() == io::ErrorKind::NotFound => {}
                            Err(_) => {
                                moved_all = false;
                                break;
                            }
                        }
                    }
                    if moved_all {
                        ready_for_subtree = true;
                    } else {
                        let _ = remove_empty_cgroup_dir(&daemon_dir);
                    }
                }
            }
        }

        if ready_for_subtree {
            let batch_enable = missing
                .iter()
                .map(|c| format!("+{c}"))
                .collect::<Vec<_>>()
                .join(" ")
                + "\n";
            if write_cgroup_file(&subtree_path, &batch_enable).is_err() {
                for ctrl in &missing {
                    if let Err(err) = write_cgroup_file(&subtree_path, &format!("+{ctrl}\n")) {
                        warnings.push(format!(
                            "failed to enable `+{ctrl}` in {}: {err}",
                            subtree_path.display()
                        ));
                    }
                }
            }
        }

        subtree = read_controller_list(&delegation_root.join("cgroup.subtree_control"))
            .unwrap_or_default();
    }
    subtree
}

pub(super) fn write_sandbox_limits(
    sandbox_dir: &Path,
    limits: &SandboxCgroupLimits,
    cpu_enabled: bool,
    memory_enabled: bool,
    io_enabled: bool,
    report: &mut CgroupApplyReport,
) {
    if cpu_enabled && let Some(cpu_max) = limits.cpu_max_value() {
        match write_cgroup_file(&sandbox_dir.join("cpu.max"), &cpu_max) {
            Ok(()) => report.cpu_max_written = Some(cpu_max.trim_end().to_string()),
            Err(err) => report
                .warnings
                .push(format!("failed to write cpu.max: {err}")),
        }
    } else if !cpu_enabled {
        report
            .warnings
            .push("cpu controller not delegated; skipping cpu.max".to_string());
    }

    if memory_enabled && let Some(mem_max) = limits.memory_max_bytes() {
        match write_cgroup_file(&sandbox_dir.join("memory.max"), &format!("{mem_max}\n")) {
            Ok(()) => report.memory_max_written = Some(mem_max),
            Err(err) => report
                .warnings
                .push(format!("failed to write memory.max: {err}")),
        }
    } else if !memory_enabled {
        report
            .warnings
            .push("memory controller not delegated; skipping memory.max".to_string());
    }

    if let Some(ref io) = limits.io
        && !io.is_empty()
    {
        if !io_enabled {
            report
                .warnings
                .push("io controller not delegated; skipping io.max".to_string());
        } else {
            let dev = io.device.or_else(|| {
                io.device_path
                    .as_deref()
                    .and_then(|p| resolve_block_device_major_minor(p).ok())
            });
            match dev {
                Some((0, minor)) => {
                    report.warnings.push(format!(
                        "backing filesystem device 0:{minor} is virtual; skipping io.max"
                    ));
                }
                Some((major, minor)) => {
                    if let Some(line) = io.format_io_max(major, minor) {
                        match write_cgroup_file(&sandbox_dir.join("io.max"), &line) {
                            Ok(()) => {
                                report.io_max_written = Some(line.trim_end().to_string());
                            }
                            Err(err) => report.warnings.push(format!(
                                "failed to write io.max for {major}:{minor}: {err}"
                            )),
                        }
                    }
                }
                None => report.warnings.push(
                    "io limits configured but backing block device major:minor could not be resolved"
                        .to_string(),
                ),
            }
        }
    }
}

pub(super) fn is_direct_child_of(pid: u32, parent_pid: u32) -> bool {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    parse_proc_stat_ppid(&raw) == Some(parent_pid)
}

pub(super) fn parse_proc_stat_ppid(stat_line: &str) -> Option<u32> {
    let rparen = stat_line.rfind(')')?;
    let after = stat_line.get(rparen + 1..)?.trim_start();
    let mut parts = after.split_whitespace();
    let _state = parts.next()?;
    parts.next()?.parse::<u32>().ok()
}

pub(super) fn detect_lxc_container(cgroup_mount: &Path) -> bool {
    if cgroup_mount.join(".lxc").exists() {
        return true;
    }
    fs::read_to_string("/run/systemd/container")
        .is_ok_and(|s| s.lines().any(|l| l.trim().eq_ignore_ascii_case("lxc")))
}

pub(super) fn lxc_suffix(in_lxc: bool) -> &'static str {
    if in_lxc {
        " (unprivileged LXC container with restricted /sys/fs/cgroup delegation)"
    } else {
        ""
    }
}

pub(super) fn read_controller_list(path: &Path) -> io::Result<Vec<String>> {
    let raw = fs::read_to_string(path)?;
    let mut set = BTreeSet::new();
    for tok in raw.split_whitespace() {
        if !tok.is_empty() {
            set.insert(tok.to_string());
        }
    }
    Ok(set.into_iter().collect())
}

pub(super) fn read_procs(path: &Path) -> io::Result<Vec<u32>> {
    let raw = fs::read_to_string(path)?;
    Ok(raw
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect())
}

pub(super) fn write_cgroup_file(path: &Path, content: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(content.as_bytes())
}

pub(super) fn sanitize_cgroup_dir_name(sandbox_id: &str) -> String {
    let sanitized: String = sandbox_id
        .replace("..", "__")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('.');
    if trimmed.is_empty() {
        "pumice-sandbox".to_string()
    } else if trimmed.starts_with("pumice-") {
        trimmed.to_string()
    } else {
        format!("pumice-{trimmed}")
    }
}

pub(super) fn create_unique_sandbox_cgroup_dir(
    delegation_root: &Path,
    sandbox_id: &str,
    pid: u32,
) -> io::Result<PathBuf> {
    let base = sanitize_cgroup_dir_name(sandbox_id);
    let primary = delegation_root.join(&base);
    match fs::create_dir(&primary) {
        Ok(()) => Ok(primary),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if read_procs(&primary.join("cgroup.procs"))
                .map(|p| p.is_empty())
                .unwrap_or(false)
            {
                return Ok(primary);
            }
            let alt = delegation_root.join(format!("{base}-{pid}"));
            match fs::create_dir(&alt) {
                Ok(()) => Ok(alt),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(alt),
                Err(e) => Err(e),
            }
        }
        Err(err) => Err(err),
    }
}

pub(super) fn remove_empty_cgroup_dir(dir: &Path) -> io::Result<()> {
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

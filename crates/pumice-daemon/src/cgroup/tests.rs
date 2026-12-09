use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::fs::{
    parse_proc_stat_ppid, resolve_whole_block_device_with_sysfs, sanitize_cgroup_dir_name,
};
use super::limits::{LABEL_IO_RBPS, LABEL_IO_WIOPS};
use super::*;

fn setup_fake_cgroup_tree(
    tmp: &TempDir,
    rel_path: &str,
    controllers: &str,
    subtree_control: &str,
    procs: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let mount = tmp.path().join("sys_fs_cgroup");
    fs::create_dir_all(&mount).unwrap();
    fs::write(mount.join("cgroup.controllers"), controllers).unwrap();

    let proc_cgroup = tmp.path().join("proc_self_cgroup");
    fs::write(&proc_cgroup, format!("0::{rel_path}\n")).unwrap();

    let target = if rel_path.trim_start_matches('/').is_empty() {
        mount.clone()
    } else {
        mount.join(rel_path.trim_start_matches('/'))
    };
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("cgroup.controllers"), controllers).unwrap();
    fs::write(target.join("cgroup.subtree_control"), subtree_control).unwrap();
    fs::write(target.join("cgroup.procs"), procs).unwrap();
    (mount, proc_cgroup, target)
}

#[test]
fn parses_proc_self_cgroup_v2_and_computes_limits_with_vmm_overhead() {
    let parsed = parse_cgroup_v2_self_path(
        "12:pids:/user.slice\n0::/user.slice/user-1000.slice/pumiced.service\n",
    );
    assert_eq!(
        parsed.as_deref(),
        Some("/user.slice/user-1000.slice/pumiced.service")
    );
    assert_eq!(parse_cgroup_v2_self_path("1:cpu:/legacy\n"), None);

    let mut labels = HashMap::new();
    labels.insert(LABEL_IO_RBPS.to_string(), "10485760".to_string());
    labels.insert(LABEL_IO_WIOPS.to_string(), "2500".to_string());
    let limits =
        SandboxCgroupLimits::from_sandbox_config(4, 512, &labels, None, Some(Path::new("/tmp")));
    assert_eq!(limits.cpu_max_value().as_deref(), Some("400000 100000\n"));
    assert_eq!(limits.memory_max_bytes(), Some(704 * 1024 * 1024));
    let io = limits.io.as_ref().unwrap();
    assert_eq!(
        io.format_io_max(8, 0).as_deref(),
        Some("8:0 rbps=10485760 wiops=2500\n")
    );

    let zero_limits = SandboxCgroupLimits::from_sandbox_config(0, 0, &HashMap::new(), None, None);
    assert_eq!(zero_limits.cpu_max_value(), None);
    assert_eq!(zero_limits.memory_max_bytes(), None);
}

#[test]
fn applies_cpu_memory_io_limits_enrolls_pid_and_cleans_up_on_drop_and_async() {
    let tmp = TempDir::new().unwrap();
    let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
        &tmp,
        "/pumice.slice/pumiced.service",
        "cpu io memory pids\n",
        "cpu io memory\n",
        "",
    );

    let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
    let diag = gov.probe_diagnostics();
    assert_eq!(diag.state, CgroupDelegationState::Writable);
    assert!(diag.cpu_enforced);
    assert!(diag.memory_enforced);
    assert!(diag.io_enforced);

    let sb_dir = target.join("pumice-sb-test");
    fs::create_dir(&sb_dir).unwrap();
    for f in ["cpu.max", "memory.max", "io.max", "cgroup.procs"] {
        fs::write(sb_dir.join(f), "").unwrap();
    }

    let limits = SandboxCgroupLimits {
        vcpu_count: 2,
        mem_size_mib: 256,
        cpu_period_us: DEFAULT_CPU_PERIOD_US,
        memory_overhead_bytes: Some(64 * 1024 * 1024),
        io: Some(CgroupIoLimits {
            device: Some((259, 0)),
            device_path: None,
            rbps: Some(50_000_000),
            wbps: Some(25_000_000),
            riops: None,
            wiops: None,
        }),
    };

    let (guard_opt, report) = gov.apply_for_pid(4242, "sb-test", &limits);
    let mut guard = guard_opt.expect("delegated cgroup should return guard");
    assert_eq!(report.state, CgroupDelegationState::Writable);
    assert!(report.enrolled_pid);
    assert_eq!(report.cpu_max_written.as_deref(), Some("200000 100000"));
    assert_eq!(report.memory_max_written, Some(320 * 1024 * 1024));
    assert_eq!(
        report.io_max_written.as_deref(),
        Some("259:0 rbps=50000000 wbps=25000000")
    );
    assert_eq!(
        fs::read_to_string(sb_dir.join("cpu.max")).unwrap(),
        "200000 100000\n"
    );
    assert_eq!(
        fs::read_to_string(sb_dir.join("memory.max")).unwrap(),
        format!("{}\n", 320 * 1024 * 1024)
    );
    assert_eq!(
        fs::read_to_string(sb_dir.join("io.max")).unwrap(),
        "259:0 rbps=50000000 wbps=25000000\n"
    );
    assert_eq!(
        fs::read_to_string(sb_dir.join("cgroup.procs")).unwrap(),
        "4242\n"
    );

    for f in ["cpu.max", "memory.max", "io.max", "cgroup.procs"] {
        fs::remove_file(sb_dir.join(f)).unwrap();
    }
    guard.cleanup_now().unwrap();
    assert!(!sb_dir.exists());
}

#[test]
fn degrades_gracefully_in_lxc_or_readonly_delegation_without_failing() {
    let tmp = TempDir::new().unwrap();
    let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
        &tmp,
        "/user.slice/user-1000.slice/session-c5.scope",
        "cpu memory pids\n",
        "",
        "99999\n",
    );
    fs::create_dir(mount.join(".lxc")).unwrap();

    let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);

    let diag_busy = gov.probe_diagnostics();
    assert_eq!(
        diag_busy.state,
        CgroupDelegationState::DegradedReadOnlyOrRestricted
    );
    assert!(diag_busy.in_lxc_container);
    assert!(!diag_busy.cpu_enforced);
    assert!(!diag_busy.memory_enforced);
    assert!(
        diag_busy
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("LXC"))
    );

    let limits = SandboxCgroupLimits::from_sandbox_config(2, 512, &HashMap::new(), None, None);
    let (guard, report) = gov.apply_for_pid(1234, "sb-lxc", &limits);
    assert!(guard.is_none());
    assert_eq!(
        report.state,
        CgroupDelegationState::DegradedReadOnlyOrRestricted
    );
    assert!(!report.enrolled_pid);
    assert!(report.degraded_reason.is_some());

    // SAFETY: `geteuid` is always safe and has no preconditions.
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root {
        fs::set_permissions(&target, fs::Permissions::from_mode(0o555)).unwrap();
        let diag_ro = gov.probe_diagnostics();
        assert_eq!(
            diag_ro.state,
            CgroupDelegationState::DegradedReadOnlyOrRestricted
        );
        assert!(diag_ro.in_lxc_container);
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let host_diag = probe_cgroup_diagnostics();
    assert!(matches!(
        host_diag.state,
        CgroupDelegationState::Writable
            | CgroupDelegationState::DegradedReadOnlyOrRestricted
            | CgroupDelegationState::Unavailable
    ));
}

#[test]
fn sanitize_cgroup_dir_name_prevents_traversal() {
    assert_eq!(sanitize_cgroup_dir_name("sb-123"), "pumice-sb-123");
    assert_eq!(
        sanitize_cgroup_dir_name("../../etc/passwd"),
        "pumice-______etc_passwd"
    );
    assert_eq!(sanitize_cgroup_dir_name("..."), "pumice-__");
    assert_eq!(sanitize_cgroup_dir_name("."), "pumice-sandbox");
    assert_eq!(sanitize_cgroup_dir_name("pumice-abc"), "pumice-abc");
}

#[test]
fn reports_unavailable_without_cgroup_v2_and_writable_when_only_self_in_procs() {
    let tmp = TempDir::new().unwrap();
    let missing_mount = tmp.path().join("missing_cgroup");
    let missing_proc = tmp.path().join("missing_proc");
    let gov_unavail = CgroupGovernor::with_paths(&missing_mount, &missing_proc, None);
    assert_eq!(
        gov_unavail.probe_diagnostics().state,
        CgroupDelegationState::Unavailable
    );

    let self_pid = format!("{}\n", std::process::id());
    let (mount, proc_cgroup, _target) = setup_fake_cgroup_tree(
        &tmp,
        "/user.slice/pumiced.service",
        "cpu memory\n",
        "",
        &self_pid,
    );
    let gov_self = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
    let diag = gov_self.probe_diagnostics();
    assert_eq!(diag.state, CgroupDelegationState::Writable);
    assert!(diag.cpu_enforced);
    assert!(diag.memory_enforced);
}

#[test]
fn resolves_parent_delegation_root_from_daemon_leaf_and_root_cgroup_and_sysfs_partition() {
    let tmp = TempDir::new().unwrap();
    let (mount, proc_cgroup, target) = setup_fake_cgroup_tree(
        &tmp,
        "/user.slice/pumiced.service/pumice-daemon",
        "cpu memory\n",
        "",
        "12345\n",
    );
    let parent = target.parent().unwrap();
    fs::write(parent.join("cgroup.controllers"), "cpu memory\n").unwrap();
    fs::write(parent.join("cgroup.subtree_control"), "cpu memory\n").unwrap();
    fs::write(parent.join("cgroup.procs"), "").unwrap();

    let gov = CgroupGovernor::with_paths(&mount, &proc_cgroup, None);
    let diag = gov.probe_diagnostics();
    assert_eq!(diag.state, CgroupDelegationState::Writable);
    assert_eq!(diag.delegation_root.as_deref(), Some(parent));

    let root_tmp = TempDir::new().unwrap();
    let (root_mount, root_proc, _) =
        setup_fake_cgroup_tree(&root_tmp, "/", "cpu memory\n", "", "1\n99999\n");
    let root_gov = CgroupGovernor::with_paths(&root_mount, &root_proc, None);
    let root_diag = root_gov.probe_diagnostics();
    assert_eq!(root_diag.state, CgroupDelegationState::Writable);

    let sys_block = tmp.path().join("sys_dev_block");
    let parent_dir = sys_block.join("259:0");
    let part_dir = parent_dir.join("nvme0n1p1");
    fs::create_dir_all(&part_dir).unwrap();
    fs::write(parent_dir.join("dev"), "259:0\n").unwrap();
    fs::write(part_dir.join("partition"), "1\n").unwrap();
    std::os::unix::fs::symlink(&part_dir, sys_block.join("259:1")).unwrap();
    assert_eq!(
        resolve_whole_block_device_with_sysfs(259, 1, &sys_block),
        (259, 0)
    );
    assert_eq!(
        resolve_whole_block_device_with_sysfs(0, 42, &sys_block),
        (0, 42)
    );

    // Proc stat PPid parsing handles spaces and parentheses inside `(comm)`.
    assert_eq!(
        parse_proc_stat_ppid("42 (firecracker ) vmm) S 17 42 42 0 -1"),
        Some(17)
    );
}

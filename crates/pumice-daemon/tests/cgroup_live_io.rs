#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::env;
    use std::fs;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};

    use pumice_daemon::cgroup::{
        CgroupDelegationState, CgroupGovernor, SandboxCgroupLimits,
        resolve_block_device_major_minor,
    };

    const ENV_REQUIRE_LIVE_CGROUP: &str = "PUMICE_REQUIRE_LIVE_CGROUP";
    const ENV_IO_TEST_PATH: &str = "PUMICE_CGROUP_IO_TEST_PATH";

    struct ChildGuard(Option<Child>);

    impl ChildGuard {
        fn id(&self) -> u32 {
            self.0.as_ref().expect("active child").id()
        }

        fn kill_and_wait(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.kill_and_wait();
        }
    }

    #[tokio::test]
    async fn live_delegated_cgroup_v2_enforces_cpu_memory_and_optional_io() {
        if env::var(ENV_REQUIRE_LIVE_CGROUP).ok().as_deref() != Some("1") {
            eprintln!("skipping cgroup_live_io test: {ENV_REQUIRE_LIVE_CGROUP}!=1");
            return;
        }

        let io_probe_path = env::var(ENV_IO_TEST_PATH)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);

        let gov = CgroupGovernor::open_default();
        let diag = gov.probe_diagnostics();
        eprintln!("live cgroup diagnostics: {diag:#?}");

        assert_eq!(
            diag.state,
            CgroupDelegationState::Writable,
            "expected Writable delegated cgroup v2 tree, got: {diag:#?}"
        );
        assert!(diag.cpu_enforced, "expected cpu controller enforcement");
        assert!(
            diag.memory_enforced,
            "expected memory controller enforcement"
        );

        let child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep child for cgroup enrollment");
        let mut child_guard = ChildGuard(Some(child));
        let pid = child_guard.id();

        let mut labels = HashMap::new();
        labels.insert("pumice.cgroup.io.rbps".to_string(), "10485760".to_string());
        labels.insert("pumice.cgroup.io.wiops".to_string(), "2500".to_string());

        let limits = SandboxCgroupLimits::from_sandbox_config(
            2,
            256,
            &labels,
            None,
            Some(io_probe_path.as_path()),
        );

        let (maybe_guard, report) = gov.apply_for_pid(pid, "ci-live-cg", &limits);
        eprintln!("live cgroup apply report: {report:#?}");

        let mut cg_guard = maybe_guard.expect("expected active SandboxCgroupGuard");
        let cg_dir = cg_guard.dir().expect("cgroup dir path").to_path_buf();

        assert_eq!(report.state, CgroupDelegationState::Writable);
        assert!(report.enrolled_pid, "child pid must be enrolled");
        assert_eq!(report.cpu_max_written.as_deref(), Some("200000 100000"));
        assert_eq!(
            fs::read_to_string(cg_dir.join("cpu.max"))
                .expect("read cpu.max")
                .trim(),
            "200000 100000"
        );
        assert!(report.memory_max_written.is_some());

        let mem_max = fs::read_to_string(cg_dir.join("memory.max")).expect("read memory.max");
        assert_eq!(
            mem_max.trim().parse::<u64>().ok(),
            report.memory_max_written,
            "kernel memory.max mismatch: {mem_max}"
        );

        let procs = fs::read_to_string(cg_dir.join("cgroup.procs")).expect("read cgroup.procs");
        assert!(
            procs.lines().any(|line| line.trim() == pid.to_string()),
            "pid {pid} not found in cgroup.procs: {procs}"
        );

        if diag.io_enforced
            && let Ok((maj, min)) = resolve_block_device_major_minor(&io_probe_path)
        {
            assert!(
                report.io_max_written.is_some(),
                "io controller delegated and block dev ({maj}:{min}) resolved, but io.max not written: {report:#?}"
            );
            let io_max = fs::read_to_string(cg_dir.join("io.max")).expect("read io.max");
            assert!(
                io_max.contains(&format!("{maj}:{min}")),
                "expected {maj}:{min} in io.max, got: {io_max}"
            );
            eprintln!("verified live io.max ({maj}:{min}): {}", io_max.trim());
        } else {
            eprintln!(
                "io controller or block device probe unavailable on host (io_enforced={}, probe={}): available={:?} delegated={:?}",
                diag.io_enforced,
                io_probe_path.display(),
                diag.available_controllers,
                diag.delegated_controllers
            );
        }

        child_guard.kill_and_wait();
        cg_guard
            .cleanup_async()
            .await
            .expect("cleanup live sandbox cgroup directory");
        assert!(
            !cg_dir.exists(),
            "sandbox cgroup directory {} should be removed",
            cg_dir.display()
        );
    }
}

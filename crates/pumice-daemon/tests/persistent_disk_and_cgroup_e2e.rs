#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use clap::Parser;
    use hyper_util::rt::TokioIo;
    use pumice_daemon::cgroup::CgroupDelegationState;
    use pumice_daemon::config::{CliArgs, DaemonConfig, resolve_assets_dir, resolve_vmm_bin};
    use pumice_daemon::disk_manager::{DiskCheckpointMode, LABEL_DISK_CHECKPOINT_MODE};
    use pumice_daemon::doctor::{check_cgroup_v2_support, check_kvm_available, verify_assets};
    use pumice_daemon::sandbox::SandboxManager;
    use pumice_daemon::server::DaemonServer;
    use pumice_proto::v1::sandbox_service_client::SandboxServiceClient;
    use pumice_proto::v1::{
        CreateCheckpointRequest, CreateDiskRequest, CreateSandboxRequest, ForkSandboxRequest,
        GetDiskRequest, GetSandboxRequest, PersistentDiskConfig, RemoveSandboxRequest,
        RunCommandRequest, SandboxState, run_command_event,
    };
    use tempfile::TempDir;
    use tokio::net::UnixStream;
    use tokio_stream::StreamExt;
    use tonic::Code;
    use tonic::transport::{Channel, Endpoint, Uri};
    use tower::service_fn;

    async fn connect_channel(sock: &Path) -> Channel {
        let sock_path = sock.to_path_buf();
        Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let p = sock_path.clone();
                async move { Ok::<_, std::io::Error>(TokioIo::new(UnixStream::connect(p).await?)) }
            }))
            .await
            .unwrap()
    }

    fn binary_supports_pumice_apis(bin: &Path) -> bool {
        let Ok(bytes) = fs::read(bin) else {
            return false;
        };
        bytes.windows(8).any(|w| w == b"rollback") && bytes.windows(7).any(|w| w == b"console")
    }

    fn require_kvm_prereqs(test_name: &str) -> Option<(PathBuf, PathBuf)> {
        if let Err(err) = check_kvm_available(Path::new("/dev/kvm")) {
            eprintln!("skipping {test_name}: /dev/kvm unavailable ({err})");
            return None;
        }
        let assets_dir = resolve_assets_dir(None);
        if let Err(err) = verify_assets(&assets_dir) {
            eprintln!("skipping {test_name}: assets unavailable ({err})");
            return None;
        }
        let Some(fc_bin) = resolve_vmm_bin(None) else {
            eprintln!("skipping {test_name}: firecracker binary unavailable");
            return None;
        };
        if !binary_supports_pumice_apis(&fc_bin) {
            eprintln!("skipping {test_name}: firecracker binary lacks pumice APIs");
            return None;
        }
        Some((assets_dir, fc_bin))
    }

    fn make_live_manager(tmp: &TempDir, assets_dir: &Path, fc_bin: &Path) -> Arc<SandboxManager> {
        let sock = tmp.path().join("run").join("pumiced.sock");
        let state_dir = tmp.path().join("state");
        let cli = CliArgs::parse_from([
            "pumiced",
            "--socket",
            sock.to_str().unwrap(),
            "--assets-dir",
            assets_dir.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--vmm-bin",
            fc_bin.to_str().unwrap(),
            "--spare-pool-size",
            "1",
            "--disable-prewarm",
        ]);
        SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap()
    }

    async fn run_command_collect(
        client: &mut SandboxServiceClient<Channel>,
        req: RunCommandRequest,
    ) -> (String, String, i32) {
        let mut stream = client.run_command(req).await.unwrap().into_inner();
        let mut stdout = String::new();
        let mut stderr = String::new();
        let mut exit_code = None;
        while let Some(ev) = stream.next().await {
            match ev.unwrap().event {
                Some(run_command_event::Event::Stdout(b)) => {
                    stdout.push_str(&String::from_utf8_lossy(&b));
                }
                Some(run_command_event::Event::Stderr(b)) => {
                    stderr.push_str(&String::from_utf8_lossy(&b));
                }
                Some(run_command_event::Event::Exit(ex)) => {
                    exit_code = Some(ex.exit_code);
                }
                None => {}
            }
        }
        (stdout, stderr, exit_code.expect("missing CommandExit"))
    }

    #[tokio::test]
    async fn live_kvm_e2e_persistent_disk_quota_exhaustion_enospc() {
        let Some((assets_dir, fc_bin)) =
            require_kvm_prereqs("live_kvm_e2e_persistent_disk_quota_exhaustion_enospc")
        else {
            return;
        };

        let tmp = TempDir::new().unwrap();
        let mgr = make_live_manager(&tmp, &assets_dir, &fc_bin);
        let sock = mgr.config().socket_path.clone();
        let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

        let disk_size = 8 * 1024 * 1024_u64;
        client
            .create_disk(CreateDiskRequest {
                id: "enospc-disk".into(),
                size_bytes: disk_size,
                label: "quota-test".into(),
            })
            .await
            .unwrap();

        let sb1 = client
            .create_sandbox(CreateSandboxRequest {
                name: "enospc-sb1".into(),
                disk: Some(PersistentDiskConfig {
                    disk_id: "enospc-disk".into(),
                    mount_path: "/data".into(),
                    read_only: false,
                    cache_key: String::new(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();

        let (out, err, code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo 'before-enospc-v1' > /data/anchor.txt && sync && cat /data/anchor.txt"
                        .into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(code, 0, "out={out} err={err}");
        assert_eq!(out.trim(), "before-enospc-v1");

        let (fill_out, fill_err, fill_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "dd if=/dev/zero of=/data/fill.bin bs=262144 2>&1; \
                     dd if=/dev/zero of=/data/fill_tail.bin bs=4096 2>&1; rc=$?; sync; exit $rc"
                        .into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_ne!(
            fill_code, 0,
            "filling 8 MiB ext4 disk must fail with ENOSPC"
        );
        let combined_fill = format!("{fill_out}\n{fill_err}");
        assert!(
            combined_fill.contains("No space left on device") || combined_fill.contains("space"),
            "expected ENOSPC diagnostic, got: {combined_fill}"
        );

        let (extra_out, extra_err, extra_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "dd if=/dev/zero of=/data/overflow.bin bs=4096 count=4".into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_ne!(extra_code, 0, "write while full must fail cleanly");
        assert!(
            extra_err.contains("No space left on device")
                || extra_out.contains("No space left on device"),
            "expected ENOSPC on overflow write: out={extra_out} err={extra_err}"
        );

        let sb1_status = client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: sb1.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        assert_eq!(sb1_status.state, SandboxState::Ready as i32);

        let (rec_out, rec_err, rec_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "rm -f /data/fill.bin /data/fill_tail.bin /data/overflow.bin && \
                     echo 'after-enospc-recovery' > /data/after.txt && \
                     sync && cat /data/anchor.txt && cat /data/after.txt"
                        .into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(rec_code, 0, "out={rec_out} err={rec_err}");
        assert_eq!(
            rec_out.lines().collect::<Vec<_>>(),
            vec!["before-enospc-v1", "after-enospc-recovery"]
        );

        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb1.id,
                force: false,
            })
            .await
            .unwrap();

        let disk_info = client
            .get_disk(GetDiskRequest {
                disk_id: "enospc-disk".into(),
            })
            .await
            .unwrap()
            .into_inner()
            .disk
            .unwrap();
        assert_eq!(disk_info.logical_bytes, disk_size);
        assert!(disk_info.allocated_bytes <= disk_size);
        assert!(disk_info.attached_sandbox_id.is_empty());

        let sb2 = client
            .create_sandbox(CreateSandboxRequest {
                name: "enospc-verify-ro".into(),
                disk: Some(PersistentDiskConfig {
                    disk_id: "enospc-disk".into(),
                    mount_path: "/data".into(),
                    read_only: true,
                    cache_key: String::new(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();

        let (ro_out, ro_err, ro_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb2.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "cat /data/anchor.txt && cat /data/after.txt".into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(ro_code, 0, "out={ro_out} err={ro_err}");
        assert_eq!(
            ro_out.lines().collect::<Vec<_>>(),
            vec!["before-enospc-v1", "after-enospc-recovery"]
        );

        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb2.id,
                force: false,
            })
            .await
            .unwrap();
        let _ = spawned.shutdown_tx.send(());
        let _ = spawned.task.await;
    }

    #[tokio::test]
    async fn live_kvm_e2e_disk_checkpoint_strict_open_fd_and_best_effort() {
        let Some((assets_dir, fc_bin)) =
            require_kvm_prereqs("live_kvm_e2e_disk_checkpoint_strict_open_fd_and_best_effort")
        else {
            return;
        };

        let tmp = TempDir::new().unwrap();
        let mgr = make_live_manager(&tmp, &assets_dir, &fc_bin);
        assert_eq!(mgr.disks().checkpoint_mode(), DiskCheckpointMode::Strict);
        let sock = mgr.config().socket_path.clone();
        let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

        client
            .create_disk(CreateDiskRequest {
                id: "cp-hardening-disk".into(),
                size_bytes: 16 * 1024 * 1024,
                label: "cp-hardening".into(),
            })
            .await
            .unwrap();

        let sb1 = client
            .create_sandbox(CreateSandboxRequest {
                name: "cp-disk-sb1".into(),
                disk: Some(PersistentDiskConfig {
                    disk_id: "cp-hardening-disk".into(),
                    mount_path: "/data".into(),
                    read_only: false,
                    cache_key: String::new(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();

        let (prep_out, prep_err, prep_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo 'baseline-v1' > /data/baseline.txt && sync && \
                     (exec 3>/data/held.lock; echo locked >&3; sleep 60) </dev/null >/dev/null 2>&1 & \
                     echo $! > /tmp/holder.pid && sleep 0.1 && cat /tmp/holder.pid"
                        .into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(prep_code, 0, "out={prep_out} err={prep_err}");
        let holder_pid: u32 = prep_out.trim().parse().expect("valid holder pid");
        assert!(holder_pid > 0);

        let strict_err = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb1.id.clone(),
                name: "cp-strict-blocked".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(strict_err.code(), Code::FailedPrecondition);
        assert!(
            strict_err.message().contains("clean unmount failed")
                || strict_err.message().contains("open file descriptors")
                || strict_err.message().contains("busy"),
            "unexpected strict checkpoint error message: {}",
            strict_err.message()
        );

        let sb1_after_strict = client
            .get_sandbox(GetSandboxRequest {
                sandbox_id: sb1.id.clone(),
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        assert_eq!(sb1_after_strict.state, SandboxState::Ready as i32);

        let mut best_effort_labels = HashMap::new();
        best_effort_labels.insert(
            LABEL_DISK_CHECKPOINT_MODE.to_string(),
            "best_effort".to_string(),
        );
        let cp_best = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb1.id.clone(),
                name: "cp-best-effort".into(),
                labels: best_effort_labels,
            })
            .await
            .unwrap()
            .into_inner()
            .checkpoint
            .unwrap();
        assert_eq!(cp_best.name, "cp-best-effort");

        mgr.disks()
            .set_checkpoint_mode(DiskCheckpointMode::BestEffort);
        let cp_best_global = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb1.id.clone(),
                name: "cp-best-effort-global".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .checkpoint
            .unwrap();
        assert_eq!(cp_best_global.name, "cp-best-effort-global");

        mgr.disks().set_checkpoint_mode(DiskCheckpointMode::Strict);
        let (_k_out, k_err, k_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "kill \"$(cat /tmp/holder.pid)\" 2>/dev/null || true; sleep 0.1".into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(k_code, 0, "err={k_err}");

        let cp_clean = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb1.id.clone(),
                name: "cp-strict-clean".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .checkpoint
            .unwrap();
        assert_eq!(cp_clean.name, "cp-strict-clean");

        let (verify_out, verify_err, verify_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "grep -q ' /data ext4 ' /proc/mounts && cat /data/baseline.txt".into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(verify_code, 0, "out={verify_out} err={verify_err}");
        assert_eq!(verify_out.trim(), "baseline-v1");

        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb1.id,
                force: false,
            })
            .await
            .unwrap();

        let sb_fork = client
            .fork_sandbox(ForkSandboxRequest {
                checkpoint_id: cp_clean.id,
                name: "cp-disk-fork".into(),
                disk: Some(PersistentDiskConfig {
                    disk_id: "cp-hardening-disk".into(),
                    mount_path: "/data dir".into(),
                    read_only: false,
                    cache_key: String::new(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();
        let (fk_out, fk_err, fk_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "(cd \"/data dir\" && sleep 60) </dev/null >/dev/null 2>&1 & \
                     echo $! > /tmp/cwd_holder.pid && sleep 0.1 && cat \"/data dir/baseline.txt\""
                        .into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(fk_code, 0, "out={fk_out} err={fk_err}");
        assert_eq!(fk_out.trim(), "baseline-v1");

        let cwd_strict_err = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb_fork.id.clone(),
                name: "cp-cwd-blocked".into(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(cwd_strict_err.code(), Code::FailedPrecondition);
        assert!(
            cwd_strict_err.message().contains("cwd=/data dir")
                || cwd_strict_err.message().contains("busy"),
            "unexpected strict cwd checkpoint error: {}",
            cwd_strict_err.message()
        );

        let (_kc_out, kc_err, kc_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "kill \"$(cat /tmp/cwd_holder.pid)\" 2>/dev/null || true; sleep 0.1".into(),
                ],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(kc_code, 0, "err={kc_err}");

        let cp_space_clean = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: sb_fork.id.clone(),
                name: "cp-space-clean".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .checkpoint
            .unwrap();
        assert_eq!(cp_space_clean.name, "cp-space-clean");

        let (remount_out, remount_err, remount_code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb_fork.id.clone(),
                argv: vec!["/bin/cat".into(), "/data dir/baseline.txt".into()],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(remount_code, 0, "out={remount_out} err={remount_err}");
        assert_eq!(remount_out.trim(), "baseline-v1");

        client
            .remove_sandbox(RemoveSandboxRequest {
                sandbox_id: sb_fork.id,
                force: false,
            })
            .await
            .unwrap();
        let _ = spawned.shutdown_tx.send(());
        let _ = spawned.task.await;
    }

    #[tokio::test]
    async fn live_kvm_e2e_cgroup_v2_graceful_degradation_and_diagnostics() {
        let Some((assets_dir, fc_bin)) =
            require_kvm_prereqs("live_kvm_e2e_cgroup_v2_graceful_degradation_and_diagnostics")
        else {
            return;
        };

        let tmp = TempDir::new().unwrap();
        let mgr = make_live_manager(&tmp, &assets_dir, &fc_bin);
        let host = mgr.host_status();
        assert_eq!(host.cgroup, check_cgroup_v2_support());
        assert!(matches!(
            host.cgroup.state,
            CgroupDelegationState::Writable
                | CgroupDelegationState::DegradedReadOnlyOrRestricted
                | CgroupDelegationState::Unavailable
        ));

        let sock = mgr.config().socket_path.clone();
        let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

        let sb1 = client
            .create_sandbox(CreateSandboxRequest {
                name: "cgroup-check-1".into(),
                vcpu_count: 1,
                mem_size_mib: 256,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .sandbox
            .unwrap();

        let (out, err, code) = run_command_collect(
            &mut client,
            RunCommandRequest {
                sandbox_id: sb1.id.clone(),
                argv: vec!["/bin/echo".into(), "cgroup-ok".into()],
                ..Default::default()
            },
        )
        .await;
        assert_eq!(code, 0, "out={out} err={err}");
        assert_eq!(out.trim(), "cgroup-ok");

        if host.cgroup.state == CgroupDelegationState::Writable {
            let root = host
                .cgroup
                .delegation_root
                .as_ref()
                .expect("Writable cgroup must expose delegation_root");
            let cg_dir_1 = root.join(format!("pumice-{}", sb1.id));
            if !cg_dir_1.is_dir() {
                let entries: Vec<_> = fs::read_dir(root)
                    .map(|rd| rd.filter_map(Result::ok).map(|e| e.file_name()).collect())
                    .unwrap_or_default();
                let procs = fs::read_to_string(root.join("cgroup.procs")).unwrap_or_default();
                let subtree =
                    fs::read_to_string(root.join("cgroup.subtree_control")).unwrap_or_default();
                let self_cg = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
                let diag_now = check_cgroup_v2_support();
                panic!(
                    "expected per-sandbox cgroup directory {}; entries={entries:?}, procs={procs:?}, subtree={subtree:?}, self_cg={self_cg:?}, diag_now={diag_now:?}",
                    cg_dir_1.display()
                );
            }
            assert_eq!(
                fs::read_to_string(cg_dir_1.join("cpu.max")).unwrap(),
                "100000 100000\n"
            );
            assert_eq!(
                fs::read_to_string(cg_dir_1.join("memory.max")).unwrap(),
                format!("{}\n", 416_u64 * 1024 * 1024)
            );
            let procs_1 = fs::read_to_string(cg_dir_1.join("cgroup.procs")).unwrap();
            assert!(
                !procs_1.trim().is_empty(),
                "expected VMM PID enrolled in {}",
                cg_dir_1.display()
            );

            let sb2 = client
                .create_sandbox(CreateSandboxRequest {
                    name: "cgroup-check-2".into(),
                    vcpu_count: 2,
                    mem_size_mib: 256,
                    ..Default::default()
                })
                .await
                .unwrap()
                .into_inner()
                .sandbox
                .unwrap();
            let cg_dir_2 = root.join(format!("pumice-{}", sb2.id));
            assert!(
                cg_dir_2.is_dir(),
                "expected sibling cgroup directory {}",
                cg_dir_2.display()
            );
            assert_eq!(
                fs::read_to_string(cg_dir_2.join("cpu.max")).unwrap(),
                "200000 100000\n"
            );
            assert_eq!(
                mgr.host_status().cgroup.state,
                CgroupDelegationState::Writable
            );

            client
                .remove_sandbox(RemoveSandboxRequest {
                    sandbox_id: sb2.id,
                    force: false,
                })
                .await
                .unwrap();
            assert!(
                !cg_dir_2.exists(),
                "cgroup dir {} must be removed on RemoveSandbox",
                cg_dir_2.display()
            );
            client
                .remove_sandbox(RemoveSandboxRequest {
                    sandbox_id: sb1.id,
                    force: false,
                })
                .await
                .unwrap();
            assert!(
                !cg_dir_1.exists(),
                "cgroup dir {} must be removed on RemoveSandbox",
                cg_dir_1.display()
            );
        } else {
            assert!(
                host.cgroup.reason.is_some(),
                "degraded/unavailable cgroup state should report a structured reason"
            );
            client
                .remove_sandbox(RemoveSandboxRequest {
                    sandbox_id: sb1.id,
                    force: false,
                })
                .await
                .unwrap();
        }

        let _ = spawned.shutdown_tx.send(());
        let _ = spawned.task.await;
    }

    #[tokio::test]
    async fn grpc_create_checkpoint_rejects_invalid_disk_checkpoint_mode_label() {
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("run").join("pumiced.sock");
        let cli = CliArgs::parse_from([
            "pumiced",
            "--socket",
            sock.to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state").to_str().unwrap(),
            "--assets-dir",
            tmp.path().join("assets").to_str().unwrap(),
            "--spare-pool-size",
            "0",
            "--disable-prewarm",
        ]);
        let mgr = SandboxManager::new(DaemonConfig::from_cli(cli)).unwrap();
        let spawned = DaemonServer::spawn_with_manager(mgr.config(), Arc::clone(&mgr)).unwrap();
        let mut client = SandboxServiceClient::new(connect_channel(&sock).await);

        let mut labels = HashMap::new();
        labels.insert(
            LABEL_DISK_CHECKPOINT_MODE.to_string(),
            "invalid-mode".to_string(),
        );
        let err = client
            .create_checkpoint(CreateCheckpointRequest {
                sandbox_id: "sb-nonexistent".into(),
                name: "bad-mode".into(),
                labels,
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        let _ = spawned.shutdown_tx.send(());
        let _ = spawned.task.await;
    }
}

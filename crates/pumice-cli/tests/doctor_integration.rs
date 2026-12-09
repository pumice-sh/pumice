#![allow(
    clippy::tests_outside_test_module,
    reason = "integration test crate defines top-level #[test] functions"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pumice_cli::commands::doctor::{PMEM_ALIGNMENT_BYTES, compute_sha256_hex};
use serde_json::{Value, json};
use tokio::process::Command;

use common::MockServer;

fn pumice_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pumice")
}

fn create_fake_vmm(dir: &Path) -> PathBuf {
    let bin = dir.join("pumice-vmm");
    fs::write(&bin, "#!/bin/sh\necho 'pumice-vmm v0.4.0-test'\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

fn create_valid_assets_dir(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let vmlinux = dir.join("vmlinux");
    let rootfs = dir.join("rootfs.ext4");
    fs::write(&vmlinux, b"fake-elf-kernel-payload-for-doctor-test").unwrap();
    let rootfs_bytes = vec![0xABu8; usize::try_from(PMEM_ALIGNMENT_BYTES).unwrap()];
    fs::write(&rootfs, &rootfs_bytes).unwrap();

    let vmlinux_sha = compute_sha256_hex(&vmlinux).unwrap();
    let rootfs_sha = compute_sha256_hex(&rootfs).unwrap();

    let manifest = json!({
        "asset_version": "test-assets-v1",
        "agent_embedded": true,
        "assets": {
            "vmlinux": {
                "filename": "vmlinux",
                "size_bytes": fs::metadata(&vmlinux).unwrap().len(),
                "sha256": vmlinux_sha
            },
            "rootfs": {
                "filename": "rootfs.ext4",
                "size_bytes": PMEM_ALIGNMENT_BYTES,
                "sha256": rootfs_sha
            }
        }
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

fn find_check<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("check `{name}` missing from report: {report}"))
}

#[tokio::test]
async fn doctor_passes_on_valid_assets_firecracker_and_daemon() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let assets_dir = tmp.path().join("assets");
    create_valid_assets_dir(&assets_dir);
    let fc_bin = create_fake_vmm(tmp.path());

    let output = Command::new(pumice_bin())
        .arg("--socket")
        .arg(&server.socket_path)
        .arg("doctor")
        .arg("--assets-dir")
        .arg(&assets_dir)
        .arg("--vmm-bin")
        .arg(&fc_bin)
        .arg("--json")
        .output()
        .await
        .expect("run pumice doctor");

    let report: Value = serde_json::from_slice(&output.stdout).expect("valid doctor JSON");
    assert_eq!(find_check(&report, "pumice-vmm")["status"], "pass");
    assert_eq!(find_check(&report, "assets.manifest")["status"], "pass");
    assert_eq!(find_check(&report, "assets.vmlinux")["status"], "pass");
    assert_eq!(find_check(&report, "assets.rootfs")["status"], "pass");
    assert_eq!(find_check(&report, "daemon")["status"], "pass");
    assert_eq!(report["capabilities"]["daemon_version"], "0.1.0-mock");

    if find_check(&report, "kvm")["status"] == "pass" {
        assert_eq!(report["ok"], true);
        assert!(output.status.success());
    }
}

#[tokio::test]
async fn doctor_fails_on_missing_kvm_and_corrupted_asset_sha256() {
    let server = MockServer::start().await;
    let tmp = tempfile::tempdir().unwrap();
    let assets_dir = tmp.path().join("assets");
    create_valid_assets_dir(&assets_dir);
    let fc_bin = create_fake_vmm(tmp.path());

    let rootfs_path = assets_dir.join("rootfs.ext4");
    let mut bytes = fs::read(&rootfs_path).unwrap();
    bytes[4096] ^= 0xFF;
    fs::write(&rootfs_path, &bytes).unwrap();

    let missing_kvm = tmp.path().join("nonexistent-kvm");
    let output = Command::new(pumice_bin())
        .arg("--socket")
        .arg(&server.socket_path)
        .arg("doctor")
        .arg("--assets-dir")
        .arg(&assets_dir)
        .arg("--vmm-bin")
        .arg(&fc_bin)
        .arg("--kvm-path")
        .arg(&missing_kvm)
        .arg("--json")
        .output()
        .await
        .expect("run pumice doctor");

    assert!(
        !output.status.success(),
        "doctor must exit non-zero on failures"
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid doctor JSON");
    assert_eq!(report["ok"], false);

    let kvm = find_check(&report, "kvm");
    assert_eq!(kvm["status"], "fail");
    assert!(kvm["hint"].as_str().unwrap().contains("KVM"));
    assert!(kvm["fix"].as_str().unwrap().contains("modprobe kvm"));

    let vmlinux = find_check(&report, "assets.vmlinux");
    assert_eq!(vmlinux["status"], "pass");
    assert!(vmlinux.get("fix").is_none());

    let rootfs = find_check(&report, "assets.rootfs");
    assert_eq!(rootfs["status"], "fail");
    assert!(
        rootfs["message"]
            .as_str()
            .unwrap()
            .contains("SHA-256 mismatch"),
        "unexpected message: {}",
        rootfs["message"]
    );
    assert_eq!(rootfs["fix"].as_str(), Some("pumice setup --force"));
}

#[tokio::test]
async fn doctor_fails_on_unaligned_rootfs_and_missing_firecracker_human_output() {
    let tmp = tempfile::tempdir().unwrap();
    let assets_dir = tmp.path().join("assets");
    create_valid_assets_dir(&assets_dir);

    fs::write(assets_dir.join("rootfs.ext4"), vec![0x11u8; 4096]).unwrap();

    let missing_sock = tmp.path().join("no-daemon.sock");
    let missing_fc = tmp.path().join("no-firecracker");
    let output = Command::new(pumice_bin())
        .arg("--socket")
        .arg(&missing_sock)
        .arg("doctor")
        .arg("--assets-dir")
        .arg(&assets_dir)
        .arg("--vmm-bin")
        .arg(&missing_fc)
        .output()
        .await
        .expect("run pumice doctor");

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("[FAIL] pumice-vmm"), "stdout={stdout}");
    assert!(stdout.contains("not aligned to 2 MiB"), "stdout={stdout}");
    assert!(stdout.contains("[WARN] daemon"), "stdout={stdout}");
    assert!(
        stdout.contains("fix:  pumice setup --force"),
        "stdout={stdout}"
    );
    assert!(
        stdout.contains("fix:  pumice daemon start"),
        "stdout={stdout}"
    );
    assert!(stdout.contains("Overall: FAILED"), "stdout={stdout}");
}

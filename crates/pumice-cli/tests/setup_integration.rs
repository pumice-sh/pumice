mod common;

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use pumice_cli::commands::doctor::{PMEM_ALIGNMENT_BYTES, compute_sha256_hex};
    use serde_json::{Value, json};
    use tar::{Builder, EntryType, Header};
    use tokio::process::Command;

    use super::common::MockServer;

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
        fs::write(&vmlinux, b"fake-elf-kernel-payload-for-setup-test").unwrap();
        let rootfs_bytes = vec![0xABu8; usize::try_from(PMEM_ALIGNMENT_BYTES).unwrap()];
        fs::write(&rootfs, &rootfs_bytes).unwrap();

        let vmlinux_sha = compute_sha256_hex(&vmlinux).unwrap();
        let rootfs_sha = compute_sha256_hex(&rootfs).unwrap();

        let manifest = json!({
            "asset_version": "setup-test-v1",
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

    fn write_dir_tar_gz(tar_path: &Path, src_dir: &Path, prefix: &str) {
        let out = File::create(tar_path).unwrap();
        let enc = GzEncoder::new(out, Compression::fast());
        let mut builder = Builder::new(enc);
        for entry in fs::read_dir(src_dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_file() {
                let rel = if prefix.is_empty() {
                    PathBuf::from(entry.file_name())
                } else {
                    PathBuf::from(prefix).join(entry.file_name())
                };
                builder.append_path_with_name(&path, rel).unwrap();
            }
        }
        builder.into_inner().unwrap().finish().unwrap();
    }

    #[tokio::test]
    async fn setup_from_dir_installs_and_is_idempotent() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src-assets");
        let dst_dir = tmp.path().join("installed-assets");
        create_valid_assets_dir(&src_dir);
        let fc_bin = create_fake_vmm(tmp.path());

        let out1 = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("--json")
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-dir")
            .arg(&src_dir)
            .arg("--vmm-bin")
            .arg(&fc_bin)
            .output()
            .await
            .expect("run pumice setup");

        let report1: Value = serde_json::from_slice(&out1.stdout).expect("valid setup JSON");
        assert_eq!(report1["assets_action"], "installed");
        assert_eq!(
            report1["doctor"]["checks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|c| c["name"] == "assets.rootfs")
                .unwrap()["status"],
            "pass"
        );
        assert!(dst_dir.join("manifest.json").is_file());
        assert!(dst_dir.join("vmlinux").is_file());
        assert!(dst_dir.join("rootfs.ext4").is_file());

        let out2 = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("--json")
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--vmm-bin")
            .arg(&fc_bin)
            .output()
            .await
            .expect("run pumice setup again");

        let report2: Value = serde_json::from_slice(&out2.stdout).expect("valid setup JSON");
        assert_eq!(report2["assets_action"], "already_ready");
    }

    #[tokio::test]
    async fn setup_from_tarball_supports_nested_release_layout_and_sha256_check() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src-assets");
        let dst_dir = tmp.path().join("dst-assets");
        create_valid_assets_dir(&src_dir);
        let fc_bin = create_fake_vmm(tmp.path());

        let tarball = tmp.path().join("pumice-0.4.0-linux-x86_64.tar.gz");
        write_dir_tar_gz(&tarball, &src_dir, "pumice-0.4.0-linux-x86_64/assets");
        let sha = compute_sha256_hex(&tarball).unwrap();

        let bad_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-tarball")
            .arg(&tarball)
            .arg("--sha256")
            .arg("0".repeat(64))
            .arg("--vmm-bin")
            .arg(&fc_bin)
            .output()
            .await
            .expect("run pumice setup with bad sha256");
        assert!(!bad_out.status.success());
        assert!(!dst_dir.exists());

        let ok_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("--json")
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-tarball")
            .arg(&tarball)
            .arg("--sha256")
            .arg(&sha)
            .arg("--vmm-bin")
            .arg(&fc_bin)
            .output()
            .await
            .expect("run pumice setup from tarball");
        let report: Value = serde_json::from_slice(&ok_out.stdout).expect("valid setup JSON");
        assert_eq!(report["assets_action"], "installed");
        assert!(dst_dir.join("rootfs.ext4").is_file());
    }

    #[tokio::test]
    async fn setup_rejects_symlink_and_path_traversal_tarballs_without_clobbering_assets() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src-assets");
        let dst_dir = tmp.path().join("existing-assets");
        create_valid_assets_dir(&src_dir);
        create_valid_assets_dir(&dst_dir);
        let orig_sha = compute_sha256_hex(&dst_dir.join("rootfs.ext4")).unwrap();

        let symlink_tar = tmp.path().join("symlink.tar");
        {
            let file = File::create(&symlink_tar).unwrap();
            let mut builder = Builder::new(file);
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            hdr.set_cksum();
            builder
                .append_link(&mut hdr, "manifest.json", "/etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }

        let sym_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-tarball")
            .arg(&symlink_tar)
            .arg("--force")
            .output()
            .await
            .unwrap();
        assert!(!sym_out.status.success());

        let bad_dir = tmp.path().join("corrupt-assets");
        create_valid_assets_dir(&bad_dir);
        let mut bytes = fs::read(bad_dir.join("rootfs.ext4")).unwrap();
        bytes[4096] ^= 0x55;
        fs::write(bad_dir.join("rootfs.ext4"), &bytes).unwrap();

        let corrupt_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-dir")
            .arg(&bad_dir)
            .arg("--force")
            .output()
            .await
            .unwrap();
        assert!(!corrupt_out.status.success());
        assert_eq!(
            compute_sha256_hex(&dst_dir.join("rootfs.ext4")).unwrap(),
            orig_sha
        );
    }

    #[tokio::test]
    async fn setup_from_url_enforces_https_and_required_sha256() {
        let server = MockServer::start().await;
        let tmp = tempfile::tempdir().unwrap();
        let dst_dir = tmp.path().join("assets");

        let http_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-url")
            .arg("http://example.com/assets.tar.gz")
            .arg("--sha256")
            .arg("a".repeat(64))
            .output()
            .await
            .unwrap();
        assert!(!http_out.status.success());
        let http_err = String::from_utf8_lossy(&http_out.stderr);
        assert!(http_err.contains("https://"), "stderr={http_err}");

        let no_sha_out = Command::new(pumice_bin())
            .arg("--socket")
            .arg(&server.socket_path)
            .arg("setup")
            .arg("--assets-dir")
            .arg(&dst_dir)
            .arg("--from-url")
            .arg("https://example.com/assets.tar.gz")
            .output()
            .await
            .unwrap();
        assert!(!no_sha_out.status.success());
        let no_sha_err = String::from_utf8_lossy(&no_sha_out.stderr);
        assert!(no_sha_err.contains("--sha256"), "stderr={no_sha_err}");
    }
}

mod common;

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::Value;
use tar::{Builder, EntryType, Header};

fn make_tar(entries: &[(&str, EntryType, &[u8], Option<&str>)], gzip: bool) -> Vec<u8> {
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        for (path, kind, body, link) in entries {
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(*kind);
            hdr.set_size(if matches!(kind, EntryType::Regular) {
                body.len() as u64
            } else {
                0
            });
            hdr.set_mode(0o755);
            hdr.set_cksum();
            if let Some(target) = link {
                builder.append_link(&mut hdr, path, target).unwrap();
            } else {
                builder.append_data(&mut hdr, path, *body).unwrap();
            }
        }
        builder.finish().unwrap();
    }
    if gzip {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&raw).unwrap();
        gz.finish().unwrap()
    } else {
        raw
    }
}

fn build_docker_save_tgz(dest: &Path) {
    let layer1 = make_tar(
        &[
            ("usr/sbin", EntryType::Directory, b"", None),
            ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
            ("app", EntryType::Directory, b"", None),
            ("app/keep.txt", EntryType::Regular, b"hello-oci\n", None),
            ("app/stale.txt", EntryType::Regular, b"remove-me\n", None),
        ],
        false,
    );
    let layer2 = make_tar(
        &[
            ("app/.wh.stale.txt", EntryType::Regular, b"", None),
            ("app/added.txt", EntryType::Regular, b"layer2\n", None),
        ],
        true,
    );

    let config_json = serde_json::json!({
        "architecture": "amd64",
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin",
                "SWE_BENCH_REPO=pumice/demo"
            ],
            "WorkingDir": "/app",
            "Entrypoint": ["/bin/sh"],
            "Cmd": ["-c", "echo hi"]
        }
    })
    .to_string()
    .into_bytes();

    let manifest_json = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": ["demo/swe:v1"],
        "Layers": ["layers/l1.tar", "layers/l2.tar.gz"]
    }])
    .to_string()
    .into_bytes();

    let outer = make_tar(
        &[
            ("config.json", EntryType::Regular, &config_json, None),
            ("manifest.json", EntryType::Regular, &manifest_json, None),
            ("layers/l1.tar", EntryType::Regular, &layer1, None),
            ("layers/l2.tar.gz", EntryType::Regular, &layer2, None),
        ],
        true,
    );
    fs::write(dest, outer).unwrap();
}

fn build_layered_oci_tarball(
    dest: &Path,
    repo_tag: &str,
    shared_payload: &[u8],
    unique_filename: &str,
    unique_payload: &[u8],
) {
    let base_layer = make_tar(
        &[
            ("usr", EntryType::Directory, b"", None),
            ("usr/lib", EntryType::Directory, b"", None),
            (
                "usr/lib/shared-base.bin",
                EntryType::Regular,
                shared_payload,
                None,
            ),
        ],
        false,
    );
    let app_layer = make_tar(
        &[
            ("app", EntryType::Directory, b"", None),
            (unique_filename, EntryType::Regular, unique_payload, None),
        ],
        true,
    );

    let config_json = serde_json::json!({
        "architecture": pumice_cli::oci::host_oci_arch(),
        "os": "linux",
        "config": {
            "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
            "WorkingDir": "/app"
        }
    })
    .to_string()
    .into_bytes();

    let manifest_json = serde_json::json!([{
        "Config": "config.json",
        "RepoTags": [repo_tag],
        "Layers": ["layers/base.tar", "layers/app.tar.gz"]
    }])
    .to_string()
    .into_bytes();

    let outer = make_tar(
        &[
            ("config.json", EntryType::Regular, &config_json, None),
            ("manifest.json", EntryType::Regular, &manifest_json, None),
            ("layers/base.tar", EntryType::Regular, &base_layer, None),
            ("layers/app.tar.gz", EntryType::Regular, &app_layer, None),
        ],
        true,
    );
    fs::write(dest, outer).unwrap();
}

fn run_multi_image_cas_lifecycle(fs_flag: &str) {
    let tmp = tempfile::tempdir().unwrap();
    let images_dir = tmp.path().join("images");
    let cas_dir = tmp.path().join("image-cas");
    let fake_agent = tmp.path().join("pumice-agent");
    let fake_kernel = tmp.path().join("vmlinux");

    fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
    fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();

    let mut shared_payload = Vec::with_capacity(12 * 1024);
    for idx in 0..3u8 {
        shared_payload.extend(std::iter::repeat_n(0x40 + idx, 4096));
    }
    let unique_one = vec![0x91u8; 2500];
    let unique_two = vec![0x92u8; 3100];

    let tar_one = tmp.path().join("img-one.tar.gz");
    let tar_two = tmp.path().join("img-two.tar.gz");
    build_layered_oci_tarball(
        &tar_one,
        "demo/one:v1",
        &shared_payload,
        "app/one-only.bin",
        &unique_one,
    );
    build_layered_oci_tarball(
        &tar_two,
        "demo/two:v1",
        &shared_payload,
        "app/two-only.bin",
        &unique_two,
    );

    let pumice_bin = env!("CARGO_BIN_EXE_pumice");

    let imp1 = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "import",
            tar_one.to_str().unwrap(),
            "--name",
            "img-one",
            "--fs",
            fs_flag,
            "--images-dir",
            images_dir.to_str().unwrap(),
            "--agent-bin",
            fake_agent.to_str().unwrap(),
            "--kernel",
            fake_kernel.to_str().unwrap(),
        ])
        .output()
        .expect("import img-one");
    assert!(
        imp1.status.success(),
        "img-one import failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&imp1.stdout),
        String::from_utf8_lossy(&imp1.stderr)
    );
    let sum1: Value = serde_json::from_slice(&imp1.stdout).unwrap();
    assert_eq!(sum1["rootfs_fs"], fs_flag);
    assert!(
        cas_dir.is_dir(),
        "image-cas store should sit beside images dir"
    );
    assert!(sum1["cas"]["logical_bytes"].as_u64().unwrap() >= 12 * 1024 + 2500);
    assert!(sum1["cas"]["unique_blob_count"].as_u64().unwrap() >= 4);

    let imp2 = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "import",
            tar_two.to_str().unwrap(),
            "--name",
            "img-two",
            "--fs",
            fs_flag,
            "--images-dir",
            images_dir.to_str().unwrap(),
            "--agent-bin",
            fake_agent.to_str().unwrap(),
            "--kernel",
            fake_kernel.to_str().unwrap(),
        ])
        .output()
        .expect("import img-two");
    assert!(
        imp2.status.success(),
        "img-two import failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&imp2.stdout),
        String::from_utf8_lossy(&imp2.stderr)
    );
    let sum2: Value = serde_json::from_slice(&imp2.stdout).unwrap();
    assert_eq!(sum2["rootfs_fs"], fs_flag);
    assert!(
        sum2["cas"]["shared_blob_count"].as_u64().unwrap() >= 3,
        "expected >= 3 shared 4 KiB chunks from shared-base.bin, got {}",
        sum2["cas"]
    );
    assert!(
        sum2["cas"]["dedup_bytes_saved"].as_u64().unwrap() >= 12 * 1024,
        "expected >= 12 KiB dedup savings, got {}",
        sum2["cas"]
    );
    assert!(sum2["cas"]["unique_blob_count"].as_u64().unwrap() >= 1);

    let ls_json = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "ls",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ls_json.status.success());
    let list: Value = serde_json::from_slice(&ls_json.stdout).unwrap();
    let arr = list.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["name"], "img-one");
    assert_eq!(arr[1]["name"], "img-two");
    assert!(arr[1]["cas"]["dedup_bytes_saved"].as_u64().unwrap() >= 12 * 1024);

    let ls_human = Command::new(pumice_bin)
        .args(["image", "ls", "--images-dir", images_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ls_human.status.success());
    let ls_stdout = String::from_utf8_lossy(&ls_human.stdout);
    assert!(ls_stdout.contains("DEDUP SAVED"), "stdout={ls_stdout}");
    assert!(ls_stdout.contains("img-two"), "stdout={ls_stdout}");

    let insp_json = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "inspect",
            "img-two",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(insp_json.status.success());
    let inspected: Value = serde_json::from_slice(&insp_json.stdout).unwrap();
    assert_eq!(inspected["rootfs_fs"], fs_flag);
    assert!(inspected["cas"]["shared_blob_count"].as_u64().unwrap() >= 3);

    let insp_human = Command::new(pumice_bin)
        .args([
            "image",
            "inspect",
            "img-two",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(insp_human.status.success());
    let insp_stdout = String::from_utf8_lossy(&insp_human.stdout);
    assert!(insp_stdout.contains("CAS Shared:"), "stdout={insp_stdout}");

    let rm1 = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "rm",
            "img-one",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rm1.status.success());
    assert!(!images_dir.join("img-one").exists());

    let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
    let shared_chunk_0 = pumice_cas::Digest::from_bytes(&shared_payload[..4096]);
    let unique_one_digest = pumice_cas::Digest::from_bytes(&unique_one);
    assert!(store.has_blob(shared_chunk_0));
    assert_eq!(store.refcount(shared_chunk_0).unwrap(), 1);
    assert_eq!(store.refcount(unique_one_digest).unwrap(), 0);

    let gc1 = Command::new(pumice_bin)
        .args([
            "--json",
            "image",
            "gc",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(gc1.status.success());
    let gc1_val: Value = serde_json::from_slice(&gc1.stdout).unwrap();
    assert!(gc1_val["removed_blobs"].as_u64().unwrap() >= 1);
    assert!(gc1_val["reclaimed_bytes"].as_u64().unwrap() >= 2500);
    assert_eq!(gc1_val["remaining_images"], 1);
    assert!(gc1_val["remaining_blobs"].as_u64().unwrap() >= 4);
    assert!(store.has_blob(shared_chunk_0));
    assert!(!store.has_blob(unique_one_digest));

    let rm2 = Command::new(pumice_bin)
        .args([
            "image",
            "rm",
            "img-two",
            "--images-dir",
            images_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(rm2.status.success());

    let gc2_human = Command::new(pumice_bin)
        .args(["image", "gc", "--images-dir", images_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(gc2_human.status.success());
    let gc2_stdout = String::from_utf8_lossy(&gc2_human.stdout);
    assert!(gc2_stdout.contains("image gc"), "stdout={gc2_stdout}");
    assert!(
        gc2_stdout.contains("remaining 0 image(s) / 0 blob(s)"),
        "stdout={gc2_stdout}"
    );
    assert!(!store.has_blob(shared_chunk_0));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn image_import_ls_inspect_warm_and_rm_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");
        let docker_tgz = tmp.path().join("demo-swe.tar.gz");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();
        build_docker_save_tgz(&docker_tgz);

        let server = common::MockServer::start().await;
        let pumice_bin = env!("CARGO_BIN_EXE_pumice");

        let import_out = tokio::process::Command::new(pumice_bin)
            .args([
                "--socket",
                server.socket_path.to_str().unwrap(),
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
                "--warm",
                "--checkpoint-name",
                "demo-c0",
            ])
            .output()
            .await
            .expect("run pumice image import");
        assert!(
            import_out.status.success(),
            "import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&import_out.stdout),
            String::from_utf8_lossy(&import_out.stderr)
        );
        let summary: Value = serde_json::from_slice(&import_out.stdout).unwrap();
        assert_eq!(summary["name"], "demo-swe");
        assert_eq!(summary["working_dir"], "/app");
        assert_eq!(summary["env_count"], 2);
        assert_eq!(summary["layers"]["layer_count"], 2);
        assert_eq!(summary["layers"]["whiteouts_applied"], 1);
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024),
            "rootfs must be 2 MiB aligned"
        );
        let warm_cp = summary["warm_checkpoint_id"].as_str().unwrap();
        assert!(warm_cp.starts_with("ckpt-"), "warm_cp={warm_cp}");

        let rootfs_img = images_dir.join("demo-swe/rootfs.ext4");
        let dbg = Command::new("debugfs")
            .args([
                "-R",
                "cat /etc/pumice/workdir",
                rootfs_img.to_str().unwrap(),
            ])
            .output()
            .expect("run debugfs");
        assert!(dbg.status.success());
        assert_eq!(String::from_utf8_lossy(&dbg.stdout).trim(), "/app");

        let dbg_agent = Command::new("debugfs")
            .args([
                "-R",
                "cat /usr/sbin/pumice-agent",
                rootfs_img.to_str().unwrap(),
            ])
            .output()
            .expect("run debugfs agent check");
        assert!(dbg_agent.status.success());
        assert_eq!(dbg_agent.stdout, b"\x7fELF-fake-static-pumice-agent");

        let dbg_stale = Command::new("debugfs")
            .args(["-R", "ls /app", rootfs_img.to_str().unwrap()])
            .output()
            .expect("run debugfs ls /app");
        let app_ls = String::from_utf8_lossy(&dbg_stale.stdout);
        assert!(app_ls.contains("keep.txt"), "app_ls={app_ls}");
        assert!(app_ls.contains("added.txt"), "app_ls={app_ls}");
        assert!(!app_ls.contains("stale.txt"), "whiteout failed: {app_ls}");

        let ls_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "ls",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(ls_out.status.success());
        let list: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["name"], "demo-swe");

        let inspect_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "inspect",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(inspect_out.status.success());
        let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
        assert_eq!(
            inspected["image_config"]["env"]["SWE_BENCH_REPO"],
            "pumice/demo"
        );
        assert_eq!(inspected["image_config"]["working_dir"], "/app");

        let create_out = tokio::process::Command::new(pumice_bin)
            .args([
                "--socket",
                server.socket_path.to_str().unwrap(),
                "--json",
                "sandbox",
                "create",
                "--image",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .await
            .unwrap();
        assert!(
            create_out.status.success(),
            "sandbox create --image failed: {}",
            String::from_utf8_lossy(&create_out.stderr)
        );

        let rm_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "rm",
                "demo-swe",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(rm_out.status.success());
        assert!(!images_dir.join("demo-swe").exists());
    }

    #[test]
    fn imports_high_inode_density_and_zero_mode_oci_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = tmp.path().join("oci-dense");
        let blobs = layout.join("blobs/sha256");
        fs::create_dir_all(&blobs).unwrap();

        let mut raw_tar = Vec::new();
        {
            let mut builder = Builder::new(&mut raw_tar);
            let mut dir_hdr = Header::new_gnu();
            dir_hdr.set_entry_type(EntryType::Directory);
            dir_hdr.set_size(0);
            dir_hdr.set_mode(0o000);
            dir_hdr.set_cksum();
            builder
                .append_data(&mut dir_hdr, "var/empty", &b""[..])
                .unwrap();

            let mut shadow_hdr = Header::new_gnu();
            shadow_hdr.set_entry_type(EntryType::Regular);
            shadow_hdr.set_size(6);
            shadow_hdr.set_mode(0o000);
            shadow_hdr.set_cksum();
            builder
                .append_data(&mut shadow_hdr, "etc/shadow", &b"root::"[..])
                .unwrap();

            for i in 0..5500u32 {
                let mut hdr = Header::new_gnu();
                hdr.set_entry_type(EntryType::Regular);
                hdr.set_size(2);
                hdr.set_mode(0o644);
                hdr.set_cksum();
                let path = format!("opt/pkg/d{:02}/f{:04}.py", i / 100, i);
                builder.append_data(&mut hdr, path, &b"#\n"[..]).unwrap();
            }
            builder.finish().unwrap();
        }

        let sha = |b: &[u8]| -> String {
            use sha2::{Digest, Sha256};
            let d = Sha256::digest(b);
            d.iter().map(|x| format!("{x:02x}")).collect()
        };
        let layer_sha = sha(&raw_tar);
        fs::write(blobs.join(&layer_sha), &raw_tar).unwrap();

        let cfg_bytes = serde_json::json!({
            "architecture": pumice_cli::oci::host_oci_arch(),
            "os": "linux",
            "config": { "WorkingDir": "/opt/pkg" }
        })
        .to_string()
        .into_bytes();
        let cfg_sha = sha(&cfg_bytes);
        fs::write(blobs.join(&cfg_sha), &cfg_bytes).unwrap();

        let man_bytes = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": { "digest": format!("sha256:{cfg_sha}") },
            "layers": [{ "digest": format!("sha256:{layer_sha}") }]
        })
        .to_string()
        .into_bytes();
        let man_sha = sha(&man_bytes);
        fs::write(blobs.join(&man_sha), &man_bytes).unwrap();

        let idx_bytes = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{man_sha}"),
                "platform": { "architecture": pumice_cli::oci::host_oci_arch(), "os": "linux" }
            }]
        });
        fs::write(layout.join("index.json"), idx_bytes.to_string()).unwrap();

        let fake_agent = tmp.path().join("pumice-agent");
        fs::write(&fake_agent, b"\x7fELF-fake-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        let fake_kernel = tmp.path().join("vmlinux");
        fs::write(&fake_kernel, b"fake-vmlinux").unwrap();

        let images_dir = tmp.path().join("images");
        let pumice_bin = env!("CARGO_BIN_EXE_pumice");
        let out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                layout.to_str().unwrap(),
                "--name",
                "dense-py",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run dense image import");
        assert!(
            out.status.success(),
            "dense image import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["layers"]["files_extracted"], 5501);
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024)
        );
    }

    #[test]
    fn imports_oci_image_as_2mib_aligned_dax_erofs_when_tooling_available() {
        let has_host_mkfs = Command::new("mkfs.erofs")
            .arg("--help")
            .output()
            .is_ok_and(|o| o.status.success());
        let has_docker = Command::new("docker")
            .arg("info")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_host_mkfs && !has_docker {
            eprintln!(
                "skipping EROFS OCI import test: neither mkfs.erofs nor docker daemon available"
            );
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");
        let docker_tgz = tmp.path().join("demo-erofs.tar.gz");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();
        build_docker_save_tgz(&docker_tgz);

        let pumice_bin = env!("CARGO_BIN_EXE_pumice");
        let import_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-erofs",
                "--fs",
                "erofs",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run pumice image import --fs erofs");
        assert!(
            import_out.status.success(),
            "erofs import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&import_out.stdout),
            String::from_utf8_lossy(&import_out.stderr)
        );

        let summary: Value = serde_json::from_slice(&import_out.stdout).unwrap();
        assert_eq!(summary["name"], "demo-erofs");
        assert_eq!(summary["rootfs_fs"], "erofs");
        assert!(
            summary["rootfs_size_bytes"]
                .as_u64()
                .unwrap()
                .is_multiple_of(2 * 1024 * 1024)
        );

        let image_dir = images_dir.join("demo-erofs");
        let erofs_img = image_dir.join("rootfs.erofs");
        assert!(erofs_img.is_file());
        assert!(!image_dir.join("rootfs.ext4").exists());

        pumice_cli::image_build::validate_erofs_dax_superblock(&erofs_img)
            .expect("imported rootfs.erofs must pass DAX superblock validation");

        let verified = pumice_daemon::doctor::verify_assets_with_fs(
            &image_dir,
            pumice_daemon::doctor::RootfsFsMode::Auto,
        )
        .expect("daemon doctor verify_assets_with_fs must accept imported EROFS image");
        assert_eq!(verified.rootfs_path.file_name().unwrap(), "rootfs.erofs");
        assert!(verified.kernel_cmdline.contains("rootfstype=erofs"));

        let inspect_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "inspect",
                "demo-erofs",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(inspect_out.status.success());
        let inspected: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
        assert_eq!(inspected["rootfs_fs"], "erofs");
        assert!(
            inspected["kernel_cmdline"]
                .as_str()
                .unwrap()
                .contains("rootfstype=erofs")
        );

        let rel_import_out = Command::new(pumice_bin)
            .current_dir(tmp.path())
            .args([
                "--json",
                "image",
                "import",
                docker_tgz.to_str().unwrap(),
                "--name",
                "demo-erofs-rel",
                "--fs",
                "erofs",
                "--images-dir",
                "rel-images",
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .expect("run pumice image import --fs erofs with relative --images-dir");
        assert!(
            rel_import_out.status.success(),
            "relative --images-dir erofs import failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&rel_import_out.stdout),
            String::from_utf8_lossy(&rel_import_out.stderr)
        );
        let rel_erofs = tmp.path().join("rel-images/demo-erofs-rel/rootfs.erofs");
        pumice_cli::image_build::validate_erofs_dax_superblock(&rel_erofs)
            .expect("relative-dir imported rootfs.erofs must pass DAX superblock validation");
    }

    #[test]
    fn multi_image_ext4_cas_dedup_ls_inspect_rm_and_gc() {
        run_multi_image_cas_lifecycle("ext4");
    }

    #[test]
    fn multi_image_erofs_cas_dedup_ls_inspect_rm_and_gc() {
        let has_host_mkfs = Command::new("mkfs.erofs")
            .arg("--help")
            .output()
            .is_ok_and(|o| o.status.success());
        let has_docker = Command::new("docker")
            .arg("info")
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_host_mkfs && !has_docker {
            eprintln!(
                "skipping EROFS multi-image CAS test: neither mkfs.erofs nor docker daemon \
                 available"
            );
            return;
        }
        run_multi_image_cas_lifecycle("erofs");
    }

    #[test]
    fn import_force_preserves_ro_dir_modes_and_gc_reclaims_old_blobs() {
        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let cas_dir = tmp.path().join("image-cas");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();

        let shared_payload = vec![0x44u8; 4096];
        let v1_payload = vec![0x51u8; 2048];
        let v2_payload = vec![0x52u8; 3072];

        let build_tar_with_ro_dir = |dest: &Path, unique_name: &str, unique: &[u8]| {
            let mut raw_layer = Vec::new();
            {
                let mut builder = Builder::new(&mut raw_layer);
                let mut ro_hdr = Header::new_gnu();
                ro_hdr.set_entry_type(EntryType::Directory);
                ro_hdr.set_size(0);
                ro_hdr.set_mode(0o555);
                ro_hdr.set_cksum();
                builder
                    .append_data(&mut ro_hdr, "opt/ro", &b""[..])
                    .unwrap();

                let mut shared_hdr = Header::new_gnu();
                shared_hdr.set_entry_type(EntryType::Regular);
                shared_hdr.set_size(shared_payload.len() as u64);
                shared_hdr.set_mode(0o644);
                shared_hdr.set_cksum();
                builder
                    .append_data(&mut shared_hdr, "opt/ro/shared.bin", &shared_payload[..])
                    .unwrap();

                let mut uniq_hdr = Header::new_gnu();
                uniq_hdr.set_entry_type(EntryType::Regular);
                uniq_hdr.set_size(unique.len() as u64);
                uniq_hdr.set_mode(0o644);
                uniq_hdr.set_cksum();
                builder
                    .append_data(&mut uniq_hdr, unique_name, unique)
                    .unwrap();
                builder.finish().unwrap();
            }

            let config_json = serde_json::json!({
                "architecture": pumice_cli::oci::host_oci_arch(),
                "os": "linux",
                "config": { "WorkingDir": "/opt/ro" }
            })
            .to_string()
            .into_bytes();
            let manifest_json = serde_json::json!([{
                "Config": "config.json",
                "RepoTags": ["demo/force:latest"],
                "Layers": ["layer.tar"]
            }])
            .to_string()
            .into_bytes();
            let outer = make_tar(
                &[
                    ("config.json", EntryType::Regular, &config_json, None),
                    ("manifest.json", EntryType::Regular, &manifest_json, None),
                    ("layer.tar", EntryType::Regular, &raw_layer, None),
                ],
                true,
            );
            fs::write(dest, outer).unwrap();
        };

        let tar_v1 = tmp.path().join("app-v1.tar.gz");
        let tar_v2 = tmp.path().join("app-v2.tar.gz");
        build_tar_with_ro_dir(&tar_v1, "opt/ro/v1.bin", &v1_payload);
        build_tar_with_ro_dir(&tar_v2, "opt/ro/v2.bin", &v2_payload);

        let pumice_bin = env!("CARGO_BIN_EXE_pumice");
        let imp1 = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                tar_v1.to_str().unwrap(),
                "--name",
                "app",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(imp1.status.success());

        let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
        let man_v1 = store.get_image("app").unwrap();
        let ro_entry = man_v1
            .entries
            .iter()
            .find(|e| e.path.as_str() == "opt/ro")
            .expect("opt/ro entry present in CAS manifest");
        match ro_entry.kind {
            pumice_cas::ImageEntryKind::Dir { mode } => {
                assert_eq!(
                    mode.bits(),
                    0o555,
                    "CAS manifest must preserve 0o555 dir mode"
                );
            }
            _ => panic!("expected Dir entry for opt/ro"),
        }

        let d_v1 = pumice_cas::Digest::from_bytes(&v1_payload);
        let d_v2 = pumice_cas::Digest::from_bytes(&v2_payload);
        let d_shared = pumice_cas::Digest::from_bytes(&shared_payload);
        assert_eq!(store.refcount(d_v1).unwrap(), 1);

        let imp2 = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "import",
                tar_v2.to_str().unwrap(),
                "--name",
                "app",
                "--force",
                "--images-dir",
                images_dir.to_str().unwrap(),
                "--agent-bin",
                fake_agent.to_str().unwrap(),
                "--kernel",
                fake_kernel.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            imp2.status.success(),
            "import --force failed: {}",
            String::from_utf8_lossy(&imp2.stderr)
        );
        assert_eq!(store.refcount(d_v1).unwrap(), 0);
        assert_eq!(store.refcount(d_v2).unwrap(), 1);
        assert_eq!(store.refcount(d_shared).unwrap(), 1);

        let gc_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "gc",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(gc_out.status.success());
        let gc_val: Value = serde_json::from_slice(&gc_out.stdout).unwrap();
        assert!(gc_val["removed_blobs"].as_u64().unwrap() >= 1);
        assert!(!store.has_blob(d_v1));
        assert!(store.has_blob(d_v2));
        assert!(store.has_blob(d_shared));
    }

    #[test]
    fn gc_prunes_orphaned_cas_manifest_and_concurrent_cli_imports_keep_exact_refcounts() {
        let tmp = tempfile::tempdir().unwrap();
        let images_dir = tmp.path().join("images");
        let cas_dir = tmp.path().join("image-cas");
        let fake_agent = tmp.path().join("pumice-agent");
        let fake_kernel = tmp.path().join("vmlinux");

        fs::write(&fake_agent, b"\x7fELF-fake-static-pumice-agent").unwrap();
        fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&fake_kernel, b"fake-vmlinux-kernel-image").unwrap();

        let shared_payload = vec![0x6Au8; 4096];
        let pumice_bin = env!("CARGO_BIN_EXE_pumice");

        let mut children = Vec::new();
        for idx in 0..4u8 {
            let tar_path = tmp.path().join(format!("proc-{idx}.tar.gz"));
            let unique_name = format!("app/proc-{idx}.bin");
            let unique_data = vec![0x80 + idx; 1024 + usize::from(idx)];
            build_layered_oci_tarball(
                &tar_path,
                &format!("demo/proc-{idx}:v1"),
                &shared_payload,
                &unique_name,
                &unique_data,
            );
            let child = Command::new(pumice_bin)
                .args([
                    "--json",
                    "image",
                    "import",
                    tar_path.to_str().unwrap(),
                    "--name",
                    &format!("proc-{idx}"),
                    "--images-dir",
                    images_dir.to_str().unwrap(),
                    "--agent-bin",
                    fake_agent.to_str().unwrap(),
                    "--kernel",
                    fake_kernel.to_str().unwrap(),
                ])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            children.push(child);
        }

        for child in children {
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "concurrent import failed:\nstdout={}\nstderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }

        let store = pumice_cas::ImageCasStore::open(&cas_dir).unwrap();
        let d_shared = pumice_cas::Digest::from_bytes(&shared_payload);
        assert_eq!(store.refcount(d_shared).unwrap(), 4);
        assert_eq!(store.list_images().unwrap().len(), 4);

        fs::remove_dir_all(images_dir.join("proc-0")).unwrap();
        let d_proc0 = pumice_cas::Digest::from_bytes(&vec![0x80u8; 1024]);
        let gc_out = Command::new(pumice_bin)
            .args([
                "--json",
                "image",
                "gc",
                "--images-dir",
                images_dir.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(gc_out.status.success());
        let gc_val: Value = serde_json::from_slice(&gc_out.stdout).unwrap();
        assert_eq!(gc_val["remaining_images"], 3);
        assert!(!store.has_blob(d_proc0));
        assert!(store.has_blob(d_shared));
        assert_eq!(store.refcount(d_shared).unwrap(), 3);
    }
}

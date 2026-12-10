use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, EntryType, Header};

use super::archive::command_exists;
use super::layer::{apply_layer_tar, sha256_hex};
use super::layout::normalize_oci_arch;
use super::*;

fn make_tar_bytes(entries: &[(&str, EntryType, &[u8], Option<&str>)], gzip: bool) -> Vec<u8> {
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
            hdr.set_mode(if matches!(kind, EntryType::Directory) {
                0o755
            } else {
                0o644
            });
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
        io::Write::write_all(&mut gz, &raw).unwrap();
        gz.finish().unwrap()
    } else {
        raw
    }
}

#[test]
fn flattens_oci_layout_with_whiteouts_and_usr_merge_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("oci-layout");
    let blobs = layout.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();

    let layer1 = make_tar_bytes(
        &[
            ("usr/sbin", EntryType::Directory, b"", None),
            ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
            ("etc/keep.txt", EntryType::Regular, b"keep-v1", None),
            ("etc/delete-me.txt", EntryType::Regular, b"gone", None),
            ("opt/old/a.txt", EntryType::Regular, b"old-a", None),
            ("opt/old/b.txt", EntryType::Regular, b"old-b", None),
        ],
        true,
    );
    let layer2 = make_tar_bytes(
        &[
            ("sbin", EntryType::Directory, b"", None),
            (
                "sbin/tool",
                EntryType::Regular,
                b"#!/bin/sh\necho ok\n",
                None,
            ),
            ("etc/.wh.delete-me.txt", EntryType::Regular, b"", None),
            ("opt/old/.wh..wh..opq", EntryType::Regular, b"", None),
            ("opt/old/new.txt", EntryType::Regular, b"fresh", None),
            ("etc/keep-link", EntryType::Link, b"", Some("etc/keep.txt")),
        ],
        false,
    );

    let host_oci_arch = normalize_oci_arch(std::env::consts::ARCH);
    let config_json = serde_json::json!({
        "architecture": host_oci_arch,
        "os": "linux",
        "config": {
            "Env": ["PATH=/opt/venv/bin:/usr/bin:/bin", "APP_ENV=prod"],
            "WorkingDir": "/testbed",
            "Entrypoint": ["/bin/sh"],
            "Cmd": ["-c", "true"]
        }
    })
    .to_string()
    .into_bytes();

    let l1_sha = sha256_hex(&layer1);
    let l2_sha = sha256_hex(&layer2);
    let cfg_sha = sha256_hex(&config_json);
    fs::write(blobs.join(&l1_sha), &layer1).unwrap();
    fs::write(blobs.join(&l2_sha), &layer2).unwrap();
    fs::write(blobs.join(&cfg_sha), &config_json).unwrap();

    let manifest_json = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": format!("sha256:{cfg_sha}"),
            "size": config_json.len()
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": format!("sha256:{l1_sha}"),
                "size": layer1.len()
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": format!("sha256:{l2_sha}"),
                "size": layer2.len()
            }
        ]
    })
    .to_string()
    .into_bytes();
    let man_sha = sha256_hex(&manifest_json);
    fs::write(blobs.join(&man_sha), &manifest_json).unwrap();

    let index_json = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{man_sha}"),
            "size": manifest_json.len(),
            "platform": { "architecture": host_oci_arch, "os": "linux" }
        }]
    });
    fs::write(
        layout.join("oci-layout"),
        r#"{"imageLayoutVersion":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(layout.join("index.json"), index_json.to_string()).unwrap();

    let rootfs = tmp.path().join("rootfs");
    let work = tmp.path().join("work");
    let out = flatten_oci_source(layout.to_str().unwrap(), &rootfs, &work).unwrap();

    assert_eq!(out.stats.layer_count, 2);
    assert_eq!(out.stats.whiteouts_applied, 2);
    assert_eq!(out.config.oci_digest, format!("sha256:{man_sha}"));
    assert_eq!(out.config.working_dir.as_deref(), Some("/testbed"));
    assert_eq!(
        out.config.env.get("APP_ENV").map(String::as_str),
        Some("prod")
    );

    assert!(
        fs::symlink_metadata(rootfs.join("sbin"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("usr/sbin/tool")).unwrap(),
        "#!/bin/sh\necho ok\n"
    );
    assert!(!rootfs.join("etc/delete-me.txt").exists());
    assert!(!rootfs.join("opt/old/a.txt").exists());
    assert!(!rootfs.join("opt/old/b.txt").exists());
    assert_eq!(
        fs::read_to_string(rootfs.join("opt/old/new.txt")).unwrap(),
        "fresh"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/keep-link")).unwrap(),
        "keep-v1"
    );
}

#[test]
fn rejects_parent_dir_traversal_in_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let bad_layer = tmp.path().join("bad.tar");
    let mut hdr = Header::new_gnu();
    let raw_name = b"../escape.txt";
    hdr.as_gnu_mut().unwrap().name[..raw_name.len()].copy_from_slice(raw_name);
    hdr.set_entry_type(EntryType::Regular);
    hdr.set_size(4);
    hdr.set_mode(0o644);
    hdr.set_cksum();

    let mut bytes = Vec::new();
    bytes.extend_from_slice(hdr.as_bytes());
    bytes.extend_from_slice(b"evil");
    bytes.resize(bytes.len() + (512 - 4), 0);
    bytes.resize(bytes.len() + 1024, 0);
    fs::write(&bad_layer, bytes).unwrap();

    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let mut stats = FlattenStats::default();
    let mut dir_modes = BTreeMap::new();
    let err = apply_layer_tar(&bad_layer, &rootfs, &mut stats, &mut dir_modes).unwrap_err();
    assert!(err.to_string().contains("unsafe path"), "err={err}");
}

#[test]
fn handles_self_hardlink_and_hardlink_to_dangling_symlink() {
    let tmp = tempfile::tempdir().unwrap();
    let layer1 = make_tar_bytes(
        &[
            ("usr/sbin", EntryType::Directory, b"", None),
            ("sbin", EntryType::Symlink, b"", Some("/usr/sbin")),
            ("usr/sbin/busybox", EntryType::Regular, b"elf-busybox", None),
            (
                "usr/bin/a",
                EntryType::Symlink,
                b"",
                Some("/does/not/exist"),
            ),
        ],
        false,
    );
    let layer2 = make_tar_bytes(
        &[
            (
                "sbin/busybox",
                EntryType::Link,
                b"",
                Some("usr/sbin/busybox"),
            ),
            ("usr/bin/b", EntryType::Link, b"", Some("usr/bin/a")),
        ],
        false,
    );
    let l1 = tmp.path().join("l1.tar");
    let l2 = tmp.path().join("l2.tar");
    fs::write(&l1, layer1).unwrap();
    fs::write(&l2, layer2).unwrap();

    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let mut stats = FlattenStats::default();
    let mut dir_modes = BTreeMap::new();
    apply_layer_tar(&l1, &rootfs, &mut stats, &mut dir_modes).unwrap();
    apply_layer_tar(&l2, &rootfs, &mut stats, &mut dir_modes).unwrap();

    assert_eq!(
        fs::read_to_string(rootfs.join("usr/sbin/busybox")).unwrap(),
        "elf-busybox"
    );
    assert!(
        fs::symlink_metadata(rootfs.join("usr/bin/b"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_link(rootfs.join("usr/bin/b")).unwrap(),
        PathBuf::from("/does/not/exist")
    );
}

#[test]
fn handles_whiteout_and_dir_replacing_lower_regular_file() {
    let tmp = tempfile::tempdir().unwrap();
    let layer1 = make_tar_bytes(
        &[
            ("etc/foo", EntryType::Regular, b"was-file", None),
            ("etc/bar", EntryType::Regular, b"also-file", None),
        ],
        false,
    );
    let layer2 = make_tar_bytes(
        &[
            ("etc/foo/.wh.stale", EntryType::Regular, b"", None),
            ("etc/foo/.wh..wh..opq", EntryType::Regular, b"", None),
            ("etc/foo", EntryType::Directory, b"", None),
            ("etc/foo/inside.txt", EntryType::Regular, b"now-dir", None),
            ("etc/bar/direct.txt", EntryType::Regular, b"replaced", None),
        ],
        false,
    );
    let l1 = tmp.path().join("l1.tar");
    let l2 = tmp.path().join("l2.tar");
    fs::write(&l1, layer1).unwrap();
    fs::write(&l2, layer2).unwrap();

    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let mut stats = FlattenStats::default();
    let mut dir_modes = BTreeMap::new();
    apply_layer_tar(&l1, &rootfs, &mut stats, &mut dir_modes).unwrap();
    apply_layer_tar(&l2, &rootfs, &mut stats, &mut dir_modes).unwrap();

    assert_eq!(
        fs::read_to_string(rootfs.join("etc/foo/inside.txt")).unwrap(),
        "now-dir"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/bar/direct.txt")).unwrap(),
        "replaced"
    );
}

#[test]
fn nested_oci_index_skips_attestation_and_rejects_foreign_arch() {
    let tmp = tempfile::tempdir().unwrap();
    let layout = tmp.path().join("layout");
    let blobs = layout.join("blobs/sha256");
    fs::create_dir_all(&blobs).unwrap();

    let layer = make_tar_bytes(&[("hello.txt", EntryType::Regular, b"ok", None)], false);
    let l_sha = sha256_hex(&layer);
    fs::write(blobs.join(&l_sha), &layer).unwrap();

    let host_arch = host_oci_arch();
    let foreign_arch = if host_arch == "amd64" {
        "arm64"
    } else {
        "amd64"
    };

    let good_cfg = serde_json::json!({
        "architecture": host_arch,
        "os": "linux",
        "config": { "WorkingDir": "/work" }
    })
    .to_string()
    .into_bytes();
    let good_cfg_sha = sha256_hex(&good_cfg);
    fs::write(blobs.join(&good_cfg_sha), &good_cfg).unwrap();

    let good_man = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "digest": format!("sha256:{good_cfg_sha}") },
        "layers": [{ "digest": format!("sha256:{l_sha}") }]
    })
    .to_string()
    .into_bytes();
    let good_man_sha = sha256_hex(&good_man);
    fs::write(blobs.join(&good_man_sha), &good_man).unwrap();

    let nested_idx = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{good_man_sha}"),
                "platform": { "architecture": "unknown", "os": "unknown" },
                "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "platform": { "architecture": foreign_arch, "os": "linux" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": format!("sha256:{good_man_sha}"),
                "platform": { "architecture": host_arch, "os": "linux" }
            }
        ]
    })
    .to_string()
    .into_bytes();
    let nested_sha = sha256_hex(&nested_idx);
    fs::write(blobs.join(&nested_sha), &nested_idx).unwrap();

    let top_idx = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": format!("sha256:{nested_sha}")
        }]
    });
    fs::write(layout.join("index.json"), top_idx.to_string()).unwrap();

    let out = flatten_oci_source(
        layout.to_str().unwrap(),
        &tmp.path().join("rootfs-ok"),
        &tmp.path().join("work-ok"),
    )
    .unwrap();
    assert_eq!(out.config.oci_digest, format!("sha256:{good_man_sha}"));
    assert_eq!(out.config.working_dir.as_deref(), Some("/work"));

    let foreign_idx = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": format!("sha256:{good_man_sha}"),
            "platform": { "architecture": foreign_arch, "os": "linux" }
        }]
    });
    fs::write(layout.join("index.json"), foreign_idx.to_string()).unwrap();
    let err = flatten_oci_source(
        layout.to_str().unwrap(),
        &tmp.path().join("rootfs-bad"),
        &tmp.path().join("work-bad"),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains(host_arch),
        "expected arch mismatch error mentioning {host_arch}, got: {err}"
    );
}

#[test]
fn flattens_zstd_layer_and_zero_mode_entries() {
    if !command_exists("zstd") {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let mut raw = Vec::new();
    {
        let mut builder = Builder::new(&mut raw);
        let mut dir_hdr = Header::new_gnu();
        dir_hdr.set_entry_type(EntryType::Directory);
        dir_hdr.set_size(0);
        dir_hdr.set_mode(0o000);
        dir_hdr.set_cksum();
        builder
            .append_data(&mut dir_hdr, "var/empty", &b""[..])
            .unwrap();

        let mut file_hdr = Header::new_gnu();
        file_hdr.set_entry_type(EntryType::Regular);
        file_hdr.set_size(6);
        file_hdr.set_mode(0o000);
        file_hdr.set_cksum();
        builder
            .append_data(&mut file_hdr, "etc/shadow", &b"root::"[..])
            .unwrap();
        builder.finish().unwrap();
    }
    let tar_path = tmp.path().join("layer.tar");
    let zst_path = tmp.path().join("layer.tar.zst");
    fs::write(&tar_path, &raw).unwrap();
    let status = Command::new("zstd")
        .args(["-q", "-f", "-o"])
        .arg(&zst_path)
        .arg(&tar_path)
        .status()
        .unwrap();
    assert!(status.success());

    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(&rootfs).unwrap();
    let mut stats = FlattenStats::default();
    let mut dir_modes = BTreeMap::new();
    apply_layer_tar(&zst_path, &rootfs, &mut stats, &mut dir_modes).unwrap();
    apply_deferred_dir_modes(&rootfs, &dir_modes);

    assert_eq!(
        fs::read_to_string(rootfs.join("etc/shadow")).unwrap(),
        "root::"
    );
    let _ = fs::read_dir(rootfs.join("var/empty")).unwrap();
    make_tree_owner_writable(&rootfs);
}

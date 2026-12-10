use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use super::fs_build::{ErofsTooling, align_up, build_aligned_erofs};
use super::runtime::{inject_pumice_runtime, is_static_elf};
use super::*;
use crate::oci::OciImageConfig;

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC_LE: [u8; 4] = [0xe2, 0xe1, 0xf5, 0xe0];
const EROFS_BLKSZBITS_OFFSET: usize = EROFS_SUPER_OFFSET + 12;
const EROFS_FEATURE_INCOMPAT_OFFSET: usize = EROFS_SUPER_OFFSET + 80;
const EROFS_FEATURE_INCOMPAT_CHUNKED_FILE: u32 = 0x04;

#[test]
fn validates_and_derives_image_names() {
    validate_image_name("python-3.12_slim").unwrap();
    validate_image_name("default").unwrap_err();
    validate_image_name("../evil").unwrap_err();
    validate_image_name(".hidden").unwrap_err();
    validate_image_name("-dash").unwrap_err();

    assert_eq!(derive_image_name("python:3.12-slim"), "python-3.12-slim");
    assert_eq!(
        derive_image_name("ghcr.io/org/swe-bench:v1.2"),
        "swe-bench-v1.2"
    );
    assert_eq!(derive_image_name("docker:alpine:3.21"), "alpine-3.21");
}

#[test]
fn aligns_up_to_2mib() {
    assert_eq!(align_up(1, PMEM_ALIGNMENT_BYTES), PMEM_ALIGNMENT_BYTES);
    assert_eq!(
        align_up(PMEM_ALIGNMENT_BYTES, PMEM_ALIGNMENT_BYTES),
        PMEM_ALIGNMENT_BYTES
    );
    assert_eq!(
        align_up(PMEM_ALIGNMENT_BYTES + 1, PMEM_ALIGNMENT_BYTES),
        2 * PMEM_ALIGNMENT_BYTES
    );
}

#[test]
fn inject_pumice_runtime_never_writes_through_dangling_symlinks_to_host() {
    let tmp = tempfile::tempdir().unwrap();
    let host_dir = tmp.path().join("host-secret");
    fs::create_dir_all(&host_dir).unwrap();
    let canary_hostname = host_dir.join("hostname");
    let canary_hosts = host_dir.join("hosts");
    let canary_env = host_dir.join("env");
    let canary_wd = host_dir.join("workdir");
    let canary_cfg = host_dir.join("cfg.json");

    let rootfs = tmp.path().join("rootfs");
    fs::create_dir_all(rootfs.join("etc/pumice")).unwrap();
    symlink(&canary_hostname, rootfs.join("etc/hostname")).unwrap();
    symlink(&canary_hosts, rootfs.join("etc/hosts")).unwrap();
    symlink(&canary_env, rootfs.join("etc/pumice/env")).unwrap();
    symlink(&canary_wd, rootfs.join("etc/pumice/workdir")).unwrap();
    symlink(&canary_cfg, rootfs.join("etc/pumice/image-config.json")).unwrap();

    let fake_agent = tmp.path().join("fake-agent");
    fs::write(&fake_agent, b"agent-bytes").unwrap();
    fs::set_permissions(&fake_agent, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env_map = BTreeMap::new();
    env_map.insert("FOO".to_string(), "bar".to_string());
    let cfg = OciImageConfig {
        source_ref: "evil:latest".to_string(),
        oci_digest: "sha256:0000".to_string(),
        env: env_map,
        working_dir: Some("/app".to_string()),
        ..OciImageConfig::default()
    };

    inject_pumice_runtime(&rootfs, &fake_agent, &cfg, "evil").unwrap();

    for canary in [
        &canary_hostname,
        &canary_hosts,
        &canary_env,
        &canary_wd,
        &canary_cfg,
    ] {
        assert!(
            !canary.exists(),
            "host escape! symlink target was created: {}",
            canary.display()
        );
    }
    assert!(
        fs::symlink_metadata(rootfs.join("etc/pumice/env"))
            .unwrap()
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/pumice/workdir")).unwrap(),
        "/app\n"
    );
}

#[test]
fn is_static_elf_distinguishes_static_from_dynamic_interp() {
    let tmp = tempfile::tempdir().unwrap();
    let make_elf = |p_type: u32| -> Vec<u8> {
        let mut bytes = vec![0u8; 64 + 56];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&p_type.to_le_bytes());
        bytes
    };

    let static_bin = tmp.path().join("static-agent");
    fs::write(&static_bin, make_elf(1)).unwrap();
    assert!(is_static_elf(&static_bin));

    let dynamic_bin = tmp.path().join("dynamic-agent");
    fs::write(&dynamic_bin, make_elf(3)).unwrap();
    assert!(!is_static_elf(&dynamic_bin));

    let script = tmp.path().join("script");
    fs::write(&script, b"#!/bin/sh\n").unwrap();
    assert!(!is_static_elf(&script));
}

fn write_erofs_fixture(path: &Path, size_bytes: u64, blkszbits: u8, feature_incompat: u32) {
    let mut buf = vec![0u8; usize::try_from(size_bytes).expect("fixture size fits usize")];
    buf[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 4].copy_from_slice(&EROFS_SUPER_MAGIC_LE);
    buf[EROFS_BLKSZBITS_OFFSET] = blkszbits;
    buf[EROFS_FEATURE_INCOMPAT_OFFSET..EROFS_FEATURE_INCOMPAT_OFFSET + 4]
        .copy_from_slice(&feature_incompat.to_le_bytes());
    fs::write(path, buf).expect("write erofs fixture");
}

#[test]
fn validate_erofs_dax_superblock_enforces_alignment_block_size_and_chunked_uncompressed() {
    let tmp = tempfile::tempdir().unwrap();
    let valid = tmp.path().join("valid.erofs");
    write_erofs_fixture(
        &valid,
        PMEM_ALIGNMENT_BYTES,
        12,
        EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
    );
    assert_eq!(
        validate_erofs_dax_superblock(&valid).unwrap(),
        PMEM_ALIGNMENT_BYTES
    );

    let unaligned = tmp.path().join("unaligned.erofs");
    write_erofs_fixture(&unaligned, 4096, 12, EROFS_FEATURE_INCOMPAT_CHUNKED_FILE);
    validate_erofs_dax_superblock(&unaligned).unwrap_err();

    let bad_blk = tmp.path().join("bad-blk.erofs");
    write_erofs_fixture(
        &bad_blk,
        PMEM_ALIGNMENT_BYTES,
        11,
        EROFS_FEATURE_INCOMPAT_CHUNKED_FILE,
    );
    validate_erofs_dax_superblock(&bad_blk).unwrap_err();

    let not_chunked = tmp.path().join("not-chunked.erofs");
    write_erofs_fixture(&not_chunked, PMEM_ALIGNMENT_BYTES, 12, 0);
    validate_erofs_dax_superblock(&not_chunked).unwrap_err();

    let compressed = tmp.path().join("compressed.erofs");
    write_erofs_fixture(
        &compressed,
        PMEM_ALIGNMENT_BYTES,
        12,
        EROFS_FEATURE_INCOMPAT_CHUNKED_FILE | 0x02,
    );
    validate_erofs_dax_superblock(&compressed).unwrap_err();
}

#[test]
fn build_aligned_erofs_pads_to_2mib_and_rejects_undersized_explicit_mib() {
    let tmp = tempfile::tempdir().unwrap();
    let rootfs_dir = tmp.path().join("rootfs");
    fs::create_dir_all(&rootfs_dir).unwrap();
    let fake_mkfs = tmp.path().join("mkfs.erofs");

    let script = r#"#!/bin/sh
set -eu
out=""
for arg in "$@"; do
  case "$arg" in
--help) echo "--fsalignblks"; exit 0 ;;
  esac
done
case "$*" in
  *"-b 4096"*--chunksize=4096*"noinline_data"*) ;;
  *) echo "missing DAX flags: $*" >&2; exit 2 ;;
esac
shift $(( $# - 2 ))
out="$1"
python3 - "$out" <<'PY'
import sys, struct
buf = bytearray(8192)
buf[1024:1028] = b"\xe2\xe1\xf5\xe0"
buf[1036] = 12
struct.pack_into("<I", buf, 1104, 0x04)
open(sys.argv[1], "wb").write(buf)
PY
"#;
    fs::write(&fake_mkfs, script).unwrap();
    fs::set_permissions(&fake_mkfs, fs::Permissions::from_mode(0o755)).unwrap();

    let tooling = ErofsTooling::Host {
        mkfs_erofs: fake_mkfs,
        fsck_erofs: None,
    };
    let out_img = tmp.path().join("rootfs.erofs");
    let built = build_aligned_erofs(&rootfs_dir, &out_img, None, &tooling).unwrap();
    assert_eq!(built, PMEM_ALIGNMENT_BYTES);
    assert_eq!(fs::metadata(&out_img).unwrap().len(), PMEM_ALIGNMENT_BYTES);

    let out_4m = tmp.path().join("rootfs-4m.erofs");
    let built_4m = build_aligned_erofs(&rootfs_dir, &out_4m, Some(4), &tooling).unwrap();
    assert_eq!(built_4m, 4 * 1024 * 1024);
}

#[test]
fn list_and_inspect_recognize_erofs_images() {
    let tmp = tempfile::tempdir().unwrap();
    let img_dir = tmp.path().join("alpine-erofs");
    fs::create_dir_all(&img_dir).unwrap();
    let manifest = serde_json::json!({
        "asset_version": "oci-alpine-erofs-1234",
        "kernel_cmdline": format!("{DEFAULT_KERNEL_CMDLINE} rootfstype=erofs"),
        "assets": {
            "vmlinux": { "filename": "vmlinux", "size_bytes": 100, "sha256": "ksha" },
            "rootfs": {
                "filename": "rootfs.erofs",
                "fs_type": "erofs",
                "size_bytes": PMEM_ALIGNMENT_BYTES,
                "block_size": EROFS_BLOCK_SIZE,
                "chunk_size": EROFS_CHUNK_SIZE,
                "aligned_2mib": true,
                "dax_compatible": true,
                "sha256": "ersha"
            }
        },
        "sha256": { "vmlinux": "ksha", "rootfs.erofs": "ersha" }
    });
    fs::write(img_dir.join("manifest.json"), manifest.to_string()).unwrap();

    let listed = list_images(tmp.path()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rootfs_fs, ImageRootfsFs::Erofs);
    assert_eq!(listed[0].rootfs_size_bytes, PMEM_ALIGNMENT_BYTES);

    let inspected = inspect_image(tmp.path(), "alpine-erofs").unwrap();
    assert_eq!(inspected.rootfs_fs, ImageRootfsFs::Erofs);
    assert_eq!(inspected.rootfs_sha256, "ersha");
    assert!(inspected.kernel_cmdline.contains("rootfstype=erofs"));
}

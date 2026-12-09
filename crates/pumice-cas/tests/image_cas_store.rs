//! Integration tests for [`pumice_cas::ImageCasStore`].

use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::{fs, thread};

use pumice_cas::{
    CasError, Digest, EntryMode, IMAGE_CHUNK_SIZE, ImageCasStore, ImageEntryKind, ImageInputEntry,
    ImageTreeInput, RelPath,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_image_dedup_lifecycle_overwrite_and_gc() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ImageCasStore::open(tmp.path().join("image-cas")).unwrap();

        let shared_chunk_1 = vec![0xA1u8; IMAGE_CHUNK_SIZE];
        let shared_chunk_2 = vec![0xB2u8; IMAGE_CHUNK_SIZE];
        let mut shared_lib = shared_chunk_1.clone();
        shared_lib.extend_from_slice(&shared_chunk_2);

        let alpine_only = vec![0x01u8; 700];
        let python_only = vec![0x02u8; 2048];
        let node_only = vec![0x03u8; 1500];

        let alpine = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "alpine".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: Some(tmp.path().join("images/alpine")),
                entries: vec![
                    ImageInputEntry::Dir {
                        path: RelPath::parse("lib").unwrap(),
                        mode: EntryMode::dir_default(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("lib/libc.musl.so").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: shared_lib.clone(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("etc/alpine-release").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: alpine_only.clone(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("etc/empty").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: Vec::new(),
                    },
                    ImageInputEntry::Symlink {
                        path: RelPath::parse("bin/sh").unwrap(),
                        target: "/bin/busybox".to_owned(),
                    },
                ],
            })
            .unwrap();

        assert_eq!(alpine.logical_bytes, 8192 + 700);
        assert_eq!(alpine.unique_blob_count, 3);
        assert_eq!(alpine.shared_blob_count, 0);
        assert_eq!(alpine.unique_stored_bytes, 8192 + 700);
        assert_eq!(alpine.dedup_bytes_saved, 0);

        let python = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "python".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: Some(tmp.path().join("images/python")),
                entries: vec![
                    ImageInputEntry::ChunkedFile {
                        path: RelPath::parse("lib/libc.musl.so").unwrap(),
                        mode: EntryMode::executable_default(),
                        size: 8192,
                        chunks: vec![shared_chunk_1.clone(), shared_chunk_2.clone()],
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("usr/bin/python3").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: python_only.clone(),
                    },
                ],
            })
            .unwrap();

        assert_eq!(python.logical_bytes, 8192 + 2048);
        assert_eq!(python.shared_blob_count, 2);
        assert_eq!(python.unique_blob_count, 1);
        assert_eq!(python.unique_stored_bytes, 2048);
        assert_eq!(python.dedup_bytes_saved, 8192);

        let node = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "node".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: Some(tmp.path().join("images/node")),
                entries: vec![
                    ImageInputEntry::File {
                        path: RelPath::parse("lib/libc.musl.so").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: shared_lib.clone(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("usr/bin/node").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: node_only.clone(),
                    },
                ],
            })
            .unwrap();

        assert_eq!(node.shared_blob_count, 2);
        assert_eq!(node.unique_blob_count, 1);
        assert_eq!(node.dedup_bytes_saved, 8192);

        let listed = store.list_images().unwrap();
        let names: Vec<&str> = listed.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, vec!["alpine", "node", "python"]);

        let stats = store.stats().unwrap();
        assert_eq!(stats.image_count, 3);
        assert_eq!(stats.total_blobs, 5);
        assert_eq!(stats.referenced_blobs, 5);
        assert_eq!(stats.shared_blobs, 2);
        assert_eq!(stats.total_logical_bytes, 8192 * 3 + 700 + 2048 + 1500);
        assert_eq!(stats.total_stored_bytes, 8192 + 700 + 2048 + 1500);
        assert_eq!(stats.dedup_bytes_saved, 8192 * 2);

        let python_reimport = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "python".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: Some(tmp.path().join("images/python")),
                entries: vec![
                    ImageInputEntry::File {
                        path: RelPath::parse("lib/libc.musl.so").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: shared_lib.clone(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("usr/bin/python3").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: python_only.clone(),
                    },
                ],
            })
            .unwrap();
        assert_eq!(python_reimport.shared_blob_count, 2);
        assert_eq!(python_reimport.unique_blob_count, 1);
        let d1 = Digest::from_bytes(&shared_chunk_1);
        assert_eq!(store.refcount(d1).unwrap(), 3);
        assert_eq!(store.read_blob(d1).unwrap(), shared_chunk_1);

        let python_v2 = vec![0x29u8; 900];
        let _ = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "python".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: Some(tmp.path().join("images/python")),
                entries: vec![
                    ImageInputEntry::File {
                        path: RelPath::parse("lib/libc.musl.so").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: shared_lib,
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("usr/bin/python3").unwrap(),
                        mode: EntryMode::executable_default(),
                        data: python_v2.clone(),
                    },
                ],
            })
            .unwrap();
        assert_eq!(store.refcount(Digest::from_bytes(&python_only)).unwrap(), 0);
        assert_eq!(store.refcount(Digest::from_bytes(&python_v2)).unwrap(), 1);

        store.remove_image("alpine").unwrap();
        assert_eq!(store.refcount(d1).unwrap(), 2);

        let gc1 = store.gc().unwrap();
        assert_eq!(gc1.removed_blobs, 2);
        assert_eq!(gc1.reclaimed_bytes, 700 + 2048);
        assert_eq!(gc1.remaining_images, 2);
        assert_eq!(gc1.remaining_blobs, 4);

        store.remove_image("node").unwrap();
        let gc2 = store.gc().unwrap();
        assert_eq!(gc2.removed_blobs, 1);
        assert_eq!(gc2.reclaimed_bytes, 1500);
        assert_eq!(gc2.remaining_images, 1);
        assert_eq!(gc2.remaining_blobs, 3);
        assert!(store.has_blob(d1));

        store.remove_image("python").unwrap();
        let gc3 = store.gc().unwrap();
        assert_eq!(gc3.removed_blobs, 3);
        assert_eq!(gc3.reclaimed_bytes, 8192 + 900);
        assert_eq!(gc3.remaining_images, 0);
        assert_eq!(gc3.remaining_blobs, 0);
    }

    #[test]
    fn rejects_traversal_special_files_and_does_not_follow_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ImageCasStore::open(tmp.path().join("image-cas")).unwrap();

        let host_secret = tmp.path().join("host-secret.txt");
        fs::write(&host_secret, b"TOP_SECRET_DO_NOT_INDEX").unwrap();

        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        symlink(&host_secret, rootfs.join("etc/escape-link")).unwrap();

        let bad_name = store
            .import_rootfs_dir("../escape", "erofs", None, &rootfs)
            .unwrap_err();
        assert!(matches!(bad_name, CasError::InvalidImageName(_)));

        let man = store
            .import_rootfs_dir("safe-img", "erofs", None, &rootfs)
            .unwrap();
        assert_eq!(man.logical_bytes, 0);
        assert!(!store.has_blob(Digest::from_bytes(b"TOP_SECRET_DO_NOT_INDEX")));
        let link_entry = man
            .entries
            .iter()
            .find(|e| e.path.as_str() == "etc/escape-link")
            .unwrap();
        assert!(matches!(link_entry.kind, ImageEntryKind::Symlink { .. }));

        let fifo_path = rootfs.join("etc/pipe");
        let c_path = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0);

        let fifo_err = store
            .import_rootfs_dir("fifo-img", "erofs", None, &rootfs)
            .unwrap_err();
        assert!(matches!(fifo_err, CasError::UnsupportedEntryType { .. }));
    }

    #[test]
    fn rejects_missing_image_and_duplicate_or_nested_tree_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ImageCasStore::open(tmp.path().join("image-cas")).unwrap();

        assert!(matches!(
            store.get_image("does-not-exist").unwrap_err(),
            CasError::ImageNotFound(_)
        ));
        assert!(matches!(
            store.remove_image("does-not-exist").unwrap_err(),
            CasError::ImageNotFound(_)
        ));

        let dup_err = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "dup".to_owned(),
                fs_type: "ext4".to_owned(),
                asset_dir: None,
                entries: vec![
                    ImageInputEntry::File {
                        path: RelPath::parse("a/b").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: b"1".to_vec(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("a/b").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: b"2".to_vec(),
                    },
                ],
            })
            .unwrap_err();
        assert!(matches!(dup_err, CasError::InvalidPath(_)));

        let nested_err = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "nested".to_owned(),
                fs_type: "ext4".to_owned(),
                asset_dir: None,
                entries: vec![
                    ImageInputEntry::File {
                        path: RelPath::parse("a").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: b"file".to_vec(),
                    },
                    ImageInputEntry::File {
                        path: RelPath::parse("a/child").unwrap(),
                        mode: EntryMode::regular_default(),
                        data: b"child".to_vec(),
                    },
                ],
            })
            .unwrap_err();
        assert!(matches!(nested_err, CasError::UnsafePath(_)));
    }

    #[test]
    fn concurrent_imports_maintain_exact_refcounts() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(ImageCasStore::open(tmp.path().join("image-cas")).unwrap());
        let shared_data = vec![0x5Au8; IMAGE_CHUNK_SIZE + 123];

        let handles: Vec<_> = (0..6)
            .map(|idx| {
                let store = Arc::clone(&store);
                let shared_data = shared_data.clone();
                thread::spawn(move || {
                    store
                        .register_rootfs_tree(&ImageTreeInput {
                            name: format!("img-{idx}"),
                            fs_type: "erofs".to_owned(),
                            asset_dir: None,
                            entries: vec![
                                ImageInputEntry::File {
                                    path: RelPath::parse("shared.bin").unwrap(),
                                    mode: EntryMode::regular_default(),
                                    data: shared_data,
                                },
                                ImageInputEntry::File {
                                    path: RelPath::parse("unique.txt").unwrap(),
                                    mode: EntryMode::regular_default(),
                                    data: format!("unique-{idx}").into_bytes(),
                                },
                            ],
                        })
                        .unwrap();
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        let first_chunk_digest = Digest::from_bytes(&shared_data[..IMAGE_CHUNK_SIZE]);
        let second_chunk_digest = Digest::from_bytes(&shared_data[IMAGE_CHUNK_SIZE..]);
        assert_eq!(store.refcount(first_chunk_digest).unwrap(), 6);
        assert_eq!(store.refcount(second_chunk_digest).unwrap(), 6);
        assert_eq!(store.list_images().unwrap().len(), 6);
    }

    #[test]
    fn stats_counts_unreferenced_blobs_accurately_and_heals_or_rejects_tampered_blobs() {
        let tmp = tempfile::tempdir().unwrap();
        let cas_dir = tmp.path().join("image-cas");
        let store = ImageCasStore::open(&cas_dir).unwrap();

        let blob_a = b"alpha-chunk-payload".to_vec();
        let blob_b = b"beta-chunk-payload".to_vec();
        let digest_a = Digest::from_bytes(&blob_a);
        let digest_b = Digest::from_bytes(&blob_b);

        store
            .register_rootfs_tree(&ImageTreeInput {
                name: "img-a".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: None,
                entries: vec![ImageInputEntry::File {
                    path: RelPath::parse("a.txt").unwrap(),
                    mode: EntryMode::regular_default(),
                    data: blob_a.clone(),
                }],
            })
            .unwrap();
        store
            .register_rootfs_tree(&ImageTreeInput {
                name: "img-b".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: None,
                entries: vec![ImageInputEntry::File {
                    path: RelPath::parse("b.txt").unwrap(),
                    mode: EntryMode::regular_default(),
                    data: blob_b.clone(),
                }],
            })
            .unwrap();

        store.remove_image("img-a").unwrap();
        let hex_b = digest_b.to_hex();
        fs::remove_file(cas_dir.join("blobs").join(&hex_b[..2]).join(&hex_b[2..])).unwrap();

        let st = store.stats().unwrap();
        assert_eq!(st.unreferenced_blobs, 1);

        let hex_a = digest_a.to_hex();
        let path_a = cas_dir.join("blobs").join(&hex_a[..2]).join(&hex_a[2..]);
        fs::write(&path_a, b"short").unwrap();
        store
            .register_rootfs_tree(&ImageTreeInput {
                name: "img-a".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: None,
                entries: vec![ImageInputEntry::File {
                    path: RelPath::parse("a.txt").unwrap(),
                    mode: EntryMode::regular_default(),
                    data: blob_a.clone(),
                }],
            })
            .unwrap();
        assert_eq!(store.read_blob(digest_a).unwrap(), blob_a);

        let evil_target = tmp.path().join("evil-target");
        fs::write(&evil_target, b"evil").unwrap();
        let blob_c = b"gamma-chunk-payload".to_vec();
        let hex_c = Digest::from_bytes(&blob_c).to_hex();
        let path_c = cas_dir.join("blobs").join(&hex_c[..2]).join(&hex_c[2..]);
        fs::create_dir_all(path_c.parent().unwrap()).unwrap();
        symlink(&evil_target, &path_c).unwrap();
        let err = store
            .register_rootfs_tree(&ImageTreeInput {
                name: "img-c".to_owned(),
                fs_type: "erofs".to_owned(),
                asset_dir: None,
                entries: vec![ImageInputEntry::File {
                    path: RelPath::parse("c.txt").unwrap(),
                    mode: EntryMode::regular_default(),
                    data: blob_c,
                }],
            })
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)));

        fs::remove_file(&path_c).unwrap();
        store.remove_image("img-a").unwrap();
        store.remove_image("img-b").unwrap();
        let gc = store.gc().unwrap();
        assert_eq!(gc.remaining_images, 0);
        assert_eq!(gc.remaining_blobs, 0);
        assert_eq!(fs::read_dir(cas_dir.join("blobs")).unwrap().count(), 0);
    }
}

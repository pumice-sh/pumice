//! Integration and filesystem tests for `pumice-disk`.

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{FileExt, symlink};
    use std::path::Path;

    use pumice_disk::{
        CloneMethod, DiskError, DiskFormatOptions, DiskFormatter, DiskId, DiskStore,
        DiskStoreConfig, MkfsExt4Formatter, OverwritePolicy, SnapshotId, clone_image,
        clone_image_sparse_only, file_usage,
    };
    use tempfile::TempDir;

    #[derive(Debug, Default)]
    struct NoopFormatter;

    impl DiskFormatter for NoopFormatter {
        fn format_ext4(
            &self,
            _image_path: &Path,
            opts: &DiskFormatOptions,
        ) -> pumice_disk::Result<()> {
            opts.validate()
        }
    }

    #[test]
    fn identifier_and_format_option_validation_rejects_traversal_and_flags() {
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-flag",
            "a/b",
            "a\\b",
            "foo..bar",
            "bad name",
            "null\0byte",
        ] {
            assert!(
                matches!(DiskId::try_new(bad), Err(DiskError::InvalidName(_))),
                "DiskId should reject {bad:?}"
            );
            assert!(
                matches!(SnapshotId::try_new(bad), Err(DiskError::InvalidName(_))),
                "SnapshotId should reject {bad:?}"
            );
        }

        DiskId::try_new("ws_01.prod-a").unwrap();
        SnapshotId::try_new("snap_2026-11-28.1").unwrap();

        let too_long = "a".repeat(129);
        DiskId::try_new(too_long).unwrap_err();

        let bad_label = DiskFormatOptions {
            label: Some("this_label_is_way_too_long".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            bad_label.validate(),
            Err(DiskError::InvalidFormatOption(_))
        ));

        let dash_label = DiskFormatOptions {
            label: Some("-bad".to_string()),
            ..Default::default()
        };
        assert!(matches!(
            dash_label.validate(),
            Err(DiskError::InvalidFormatOption(_))
        ));

        let bad_bs = DiskFormatOptions {
            block_size: Some(8192),
            ..Default::default()
        };
        assert!(matches!(
            bad_bs.validate(),
            Err(DiskError::InvalidFormatOption(_))
        ));
    }

    #[test]
    fn missing_mkfs_binary_returns_formatter_unavailable_and_cleans_up() {
        let dir = TempDir::new().unwrap();
        let store = DiskStore::with_config(
            dir.path(),
            DiskStoreConfig::default(),
            MkfsExt4Formatter::with_binary("/nonexistent/bin/mkfs.ext4"),
        )
        .unwrap();
        let disk_id = DiskId::try_new("ws1").unwrap();
        let err = store
            .create_disk(&disk_id, 16 * 1024 * 1024, &DiskFormatOptions::default())
            .unwrap_err();
        assert!(
            matches!(err, DiskError::FormatterUnavailable(_)),
            "unexpected error: {err:?}"
        );
        assert!(!store.disk_path(&disk_id).exists());
    }

    #[test]
    fn real_mkfs_ext4_creates_sparse_formatted_image() {
        let dir = TempDir::new().unwrap();
        let store = DiskStore::open(dir.path()).unwrap();
        let disk_id = DiskId::try_new("ext4ws").unwrap();
        let logical_size = 64 * 1024 * 1024;
        let opts = DiskFormatOptions {
            label: Some("pumice-ws".to_string()),
            block_size: Some(4096),
            reserved_blocks_pct: Some(0),
        };

        match store.create_disk(&disk_id, logical_size, &opts) {
            Ok(info) => {
                assert_eq!(info.usage.logical_bytes, logical_size);
                assert!(
                    info.usage.is_sparse(),
                    "formatted 64 MiB ext4 image should remain sparse: {:?}",
                    info.usage
                );
                assert!(info.usage.allocated_bytes > 0);
                assert!(info.usage.allocated_bytes < logical_size / 2);

                let mut f = File::open(&info.path).unwrap();
                f.seek(SeekFrom::Start(1080)).unwrap();
                let mut magic = [0u8; 2];
                f.read_exact(&mut magic).unwrap();
                assert_eq!(u16::from_le_bytes(magic), 0xEF53);
            }
            Err(DiskError::FormatterUnavailable(_)) => {}
            Err(other) => panic!("unexpected mkfs.ext4 error: {other:?}"),
        }
    }

    #[test]
    fn sparse_hole_preservation_and_reflink_or_fallback_semantics() {
        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src.raw");
        let dst_auto = dir.path().join("dst_auto.raw");
        let dst_forced_sparse = dir.path().join("dst_sparse.raw");

        let logical_size: u64 = 32 * 1024 * 1024;
        {
            let f = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&src)
                .unwrap();
            f.set_len(logical_size).unwrap();
            f.write_all_at(b"HEADER_EXTENT", 0).unwrap();
            f.write_all_at(b"MIDDLE_EXTENT", 12 * 1024 * 1024).unwrap();
            f.write_all_at(b"TAIL_EXTENT!!", 28 * 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let src_usage = file_usage(&src, None).unwrap();
        assert_eq!(src_usage.logical_bytes, logical_size);
        assert!(src_usage.is_sparse());

        let auto_report =
            clone_image(&src, &dst_auto, OverwritePolicy::FailIfExists, None).unwrap();
        assert!(matches!(
            auto_report.method,
            CloneMethod::Reflink | CloneMethod::SparseCopy
        ));
        assert_eq!(auto_report.usage.logical_bytes, logical_size);
        assert!(
            auto_report.usage.allocated_bytes < 1024 * 1024,
            "cloned image must preserve holes: {:?}",
            auto_report.usage
        );

        let forced_report = clone_image_sparse_only(
            &src,
            &dst_forced_sparse,
            OverwritePolicy::FailIfExists,
            None,
        )
        .unwrap();
        assert_eq!(forced_report.method, CloneMethod::SparseCopy);
        assert_eq!(forced_report.usage.logical_bytes, logical_size);
        assert!(
            forced_report.usage.allocated_bytes < 1024 * 1024,
            "sparse copy must preserve holes: {:?}",
            forced_report.usage
        );

        for path in [&dst_auto, &dst_forced_sparse] {
            let f = File::open(path).unwrap();
            let mut buf = [0u8; 13];
            f.read_exact_at(&mut buf, 0).unwrap();
            assert_eq!(&buf, b"HEADER_EXTENT");

            let mut hole_buf = [0xAAu8; 4096];
            f.read_exact_at(&mut hole_buf, 4 * 1024 * 1024).unwrap();
            assert!(hole_buf.iter().all(|&b| b == 0));

            f.read_exact_at(&mut buf, 12 * 1024 * 1024).unwrap();
            assert_eq!(&buf, b"MIDDLE_EXTENT");

            f.read_exact_at(&mut buf, 28 * 1024 * 1024).unwrap();
            assert_eq!(&buf, b"TAIL_EXTENT!!");

            f.read_exact_at(&mut hole_buf, logical_size - 4096).unwrap();
            assert!(hole_buf.iter().all(|&b| b == 0));
        }

        let dup = clone_image(&src, &dst_auto, OverwritePolicy::FailIfExists, None);
        assert!(matches!(dup, Err(DiskError::AlreadyExists(_))));
    }

    #[test]
    fn snapshot_rollback_clone_and_delete_lifecycle() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();

        let disk = DiskId::try_new("workspace").unwrap();
        let snap1 = SnapshotId::try_new("s1").unwrap();
        let snap2 = SnapshotId::try_new("s2").unwrap();
        let cloned = DiskId::try_new("workspace-fork").unwrap();

        let info = store.create_disk_raw(&disk, 8 * 1024 * 1024).unwrap();
        assert_eq!(info.usage.logical_bytes, 8 * 1024 * 1024);

        {
            let f = OpenOptions::new().write(true).open(&info.path).unwrap();
            f.write_all_at(b"state-v1", 4096).unwrap();
            f.sync_all().unwrap();
        }
        let snap1_rep = store.snapshot(&disk, &snap1).unwrap();
        assert!(matches!(
            snap1_rep.method,
            CloneMethod::Reflink | CloneMethod::SparseCopy
        ));

        {
            let f = OpenOptions::new().write(true).open(&info.path).unwrap();
            f.write_all_at(b"state-v2", 4096).unwrap();
            f.write_all_at(b"extra-v2", 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }
        store.snapshot(&disk, &snap2).unwrap();

        assert_eq!(
            store.list_snapshots(&disk).unwrap(),
            vec![snap1.clone(), snap2.clone()]
        );

        {
            let f = OpenOptions::new().write(true).open(&info.path).unwrap();
            f.write_all_at(b"corrupt!", 4096).unwrap();
            f.sync_all().unwrap();
        }
        store.rollback(&disk, &snap1).unwrap();

        let mut buf = [0u8; 8];
        let f = File::open(&info.path).unwrap();
        f.read_exact_at(&mut buf, 4096).unwrap();
        assert_eq!(&buf, b"state-v1");
        f.read_exact_at(&mut buf, 1024 * 1024).unwrap();
        assert_eq!(&buf, &[0u8; 8]);

        store.clone_disk(&disk, &cloned).unwrap();
        assert_eq!(
            store.list_disks().unwrap(),
            vec![disk.clone(), cloned.clone()]
        );
        let f_clone = File::open(store.disk_path(&cloned)).unwrap();
        f_clone.read_exact_at(&mut buf, 4096).unwrap();
        assert_eq!(&buf, b"state-v1");

        store.delete_snapshot(&disk, &snap2).unwrap();
        assert_eq!(store.list_snapshots(&disk).unwrap(), vec![snap1]);
        store.delete_disk(&disk).unwrap();
        assert_eq!(store.list_disks().unwrap(), vec![cloned]);
        assert!(!store.disk_path(&disk).exists());
        assert!(store.list_snapshots(&disk).unwrap().is_empty());
        assert!(matches!(
            store.disk_usage(&disk),
            Err(DiskError::NotFound(_))
        ));
    }

    #[test]
    fn quota_accounting_and_enforcement() {
        let dir = TempDir::new().unwrap();
        let cfg = DiskStoreConfig {
            max_total_allocated_bytes: Some(256 * 1024),
            max_disk_logical_bytes: Some(64 * 1024 * 1024),
        };
        let store = DiskStore::with_config(dir.path(), cfg, NoopFormatter).unwrap();

        let big = DiskId::try_new("too-big").unwrap();
        let err = store.create_disk_raw(&big, 128 * 1024 * 1024).unwrap_err();
        assert!(matches!(err, DiskError::QuotaExceeded { .. }));
        assert!(!store.disk_path(&big).exists());

        let ws = DiskId::try_new("ws").unwrap();
        let info = store.create_disk_raw(&ws, 16 * 1024 * 1024).unwrap();
        assert_eq!(info.usage.allocated_bytes, 0);
        assert!(!info.usage.exceeds_quota());
        assert_eq!(info.usage.remaining_quota_bytes(), Some(256 * 1024));

        {
            let mut f = OpenOptions::new().write(true).open(&info.path).unwrap();
            let payload = vec![0x5Au8; 300 * 1024];
            f.write_all(&payload).unwrap();
            f.sync_all().unwrap();
        }
        let usage = store.disk_usage(&ws).unwrap();
        assert!(usage.allocated_bytes >= 300 * 1024);
        assert!(usage.exceeds_quota());
        assert_eq!(usage.remaining_quota_bytes(), Some(0));
        assert_eq!(
            store.total_allocated_bytes().unwrap(),
            usage.allocated_bytes
        );

        let snap = SnapshotId::try_new("over").unwrap();
        let snap_err = store.snapshot(&ws, &snap).unwrap_err();
        assert!(matches!(snap_err, DiskError::QuotaExceeded { .. }));
        assert!(!store.snapshot_path(&ws, &snap).exists());
    }

    #[test]
    fn advisory_lock_contention_and_symlink_rejection() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();
        let disk = DiskId::try_new("locked-ws").unwrap();
        store.create_disk_raw(&disk, 4 * 1024 * 1024).unwrap();

        let guard = store.acquire_lock(&disk).unwrap();
        let snap = SnapshotId::try_new("s1").unwrap();
        assert!(matches!(
            store.snapshot(&disk, &snap),
            Err(DiskError::Locked(_))
        ));
        drop(guard);
        store.snapshot(&disk, &snap).unwrap();

        let link_root = dir.path().join("link_root");
        symlink(dir.path(), &link_root).unwrap();
        assert!(matches!(
            DiskStore::open(&link_root),
            Err(DiskError::UnsafePath(_))
        ));

        let evil_target = dir.path().join("outside.raw");
        File::create(&evil_target).unwrap();
        let symlink_disk = DiskId::try_new("sym").unwrap();
        symlink(&evil_target, store.disk_path(&symlink_disk)).unwrap();
        assert!(matches!(
            store.disk_usage(&symlink_disk),
            Err(DiskError::UnsafePath(_))
        ));
        assert!(matches!(
            store.delete_disk(&symlink_disk),
            Err(DiskError::UnsafePath(_))
        ));
    }

    #[test]
    fn rollback_under_tight_quota_succeeds_without_false_double_counting() {
        let dir = TempDir::new().unwrap();
        let store_unbounded =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();
        let disk = DiskId::try_new("tight").unwrap();
        let snap = SnapshotId::try_new("s1").unwrap();

        let info = store_unbounded
            .create_disk_raw(&disk, 4 * 1024 * 1024)
            .unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&info.path).unwrap();
            f.write_all(&vec![0x11u8; 128 * 1024]).unwrap();
            f.sync_all().unwrap();
        }
        store_unbounded.snapshot(&disk, &snap).unwrap();
        let used = store_unbounded.total_allocated_bytes().unwrap();

        let tight_cfg = DiskStoreConfig {
            max_total_allocated_bytes: Some(used + 8192),
            max_disk_logical_bytes: None,
        };
        let tight_store = DiskStore::with_config(dir.path(), tight_cfg, NoopFormatter).unwrap();
        tight_store.rollback(&disk, &snap).unwrap();
    }

    #[test]
    fn snapshot_missing_disk_leaves_no_empty_snapshot_dir_and_clone_checks_logical_quota() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();
        let missing = DiskId::try_new("does-not-exist").unwrap();
        let snap = SnapshotId::try_new("s1").unwrap();

        let err = store.snapshot(&missing, &snap).unwrap_err();
        assert!(matches!(err, DiskError::NotFound(_)), "got: {err:?}");
        assert!(
            !dir.path().join("snapshots").join(missing.as_str()).exists(),
            "missing disk snapshot must not leave empty snapshot directory"
        );

        let src = DiskId::try_new("large-src").unwrap();
        store.create_disk_raw(&src, 16 * 1024 * 1024).unwrap();
        let tight_store = DiskStore::with_config(
            dir.path(),
            DiskStoreConfig {
                max_total_allocated_bytes: None,
                max_disk_logical_bytes: Some(8 * 1024 * 1024),
            },
            NoopFormatter,
        )
        .unwrap();
        let dst = DiskId::try_new("clone-dst").unwrap();
        let clone_err = tight_store.clone_disk(&src, &dst).unwrap_err();
        assert!(
            matches!(clone_err, DiskError::QuotaExceeded { .. }),
            "expected QuotaExceeded on logical cap, got: {clone_err:?}"
        );
        assert!(!tight_store.disk_path(&dst).exists());
    }
}

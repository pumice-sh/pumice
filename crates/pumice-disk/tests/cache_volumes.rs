//! Integration tests for anti-poisoning read-only cache volumes and CoW ephemeral clones.

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::io::{ErrorKind, Write};
    use std::os::unix::fs::{FileExt, MetadataExt, symlink};
    use std::path::Path;

    use pumice_disk::{
        CacheKey, CloneMethod, DiskError, DiskFormatter, DiskId, DiskStore, DiskStoreConfig,
    };
    use tempfile::TempDir;

    #[derive(Debug, Default)]
    struct NoopFormatter;

    impl DiskFormatter for NoopFormatter {
        fn format_ext4(
            &self,
            _image_path: &Path,
            opts: &pumice_disk::DiskFormatOptions,
        ) -> pumice_disk::Result<()> {
            opts.validate()
        }
    }

    fn is_root() -> bool {
        // SAFETY: `geteuid()` takes no pointers and has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn cache_key_rejects_traversal_slashes_empty_and_uppercase() {
        for bad in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            ".",
            "..",
            ".hidden",
            "-flag",
            "foo..bar",
            "UpperCase",
            "has space",
            "null\0byte",
        ] {
            assert!(
                matches!(CacheKey::try_new(bad), Err(DiskError::InvalidName(_))),
                "CacheKey must reject {bad:?}"
            );
        }

        let parsed: CacheKey = "rust-cargo_1.88".parse().unwrap();
        assert_eq!(parsed.as_str(), "rust-cargo_1.88");
    }

    #[test]
    fn ephemeral_clone_mutations_preserve_readonly_base_sha256_and_mode() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();

        let src_id = DiskId::try_new("seed-disk").unwrap();
        let key = CacheKey::try_new("deps-cache-v1").unwrap();
        let session_a = DiskId::try_new("session-a").unwrap();
        let session_b = DiskId::try_new("session-b").unwrap();

        let src_info = store.create_disk_raw(&src_id, 4 * 1024 * 1024).unwrap();
        {
            let f = OpenOptions::new().write(true).open(&src_info.path).unwrap();
            f.write_all_at(b"PRISTINE_HEAD_DATA", 0).unwrap();
            f.write_all_at(b"PRISTINE_MID_DATA!", 1024 * 1024).unwrap();
            f.sync_all().unwrap();
        }

        let base_info = store.promote_cache_base(&src_id, &key).unwrap();
        assert_eq!(base_info.key, key);
        assert_eq!(base_info.path, store.cache_base_path(&key));
        assert_eq!(base_info.logical_bytes, 4 * 1024 * 1024);
        assert!(base_info.allocated_bytes > 0);
        assert_eq!(base_info.digest_sha256.len(), 64);

        let base_meta = std::fs::symlink_metadata(&base_info.path).unwrap();
        assert_eq!(base_meta.mode() & 0o777, 0o444);
        if !is_root() {
            let write_err = OpenOptions::new()
                .write(true)
                .open(&base_info.path)
                .unwrap_err();
            assert_eq!(write_err.kind(), ErrorKind::PermissionDenied);
            let append_err = OpenOptions::new()
                .append(true)
                .open(&base_info.path)
                .unwrap_err();
            assert_eq!(append_err.kind(), ErrorKind::PermissionDenied);
        }

        let src_meta = std::fs::symlink_metadata(&src_info.path).unwrap();
        assert_eq!(src_meta.mode() & 0o777, 0o600);

        let clone_rep = store.clone_ephemeral_cache(&key, &session_a).unwrap();
        assert_eq!(clone_rep.src, base_info.path);
        assert_eq!(clone_rep.dst, store.disk_path(&session_a));
        assert!(matches!(
            clone_rep.method,
            CloneMethod::Reflink | CloneMethod::SparseCopy
        ));
        let clone_meta = std::fs::symlink_metadata(&clone_rep.dst).unwrap();
        assert_eq!(clone_meta.mode() & 0o777, 0o600);

        {
            let f = OpenOptions::new().write(true).open(&clone_rep.dst).unwrap();
            f.write_all_at(b"POISONED_HEAD_DATA", 0).unwrap();
            f.write_all_at(b"POISONED_MID_DATA!", 1024 * 1024).unwrap();
            f.write_all_at(b"POISONED_TAIL_DATA", 2 * 1024 * 1024)
                .unwrap();
            f.sync_all().unwrap();
        }

        let mut buf = [0u8; 18];
        File::open(&clone_rep.dst)
            .unwrap()
            .read_exact_at(&mut buf, 0)
            .unwrap();
        assert_eq!(&buf, b"POISONED_HEAD_DATA");

        let bases_after_mutation = store.list_cache_bases().unwrap();
        assert_eq!(bases_after_mutation, vec![base_info.clone()]);
        assert_eq!(
            bases_after_mutation[0].digest_sha256,
            base_info.digest_sha256
        );

        store.delete_disk(&session_a).unwrap();
        assert!(!store.disk_path(&session_a).exists());

        let bases_after_delete = store.list_cache_bases().unwrap();
        assert_eq!(bases_after_delete, vec![base_info.clone()]);

        let fresh_rep = store.clone_ephemeral_cache(&key, &session_b).unwrap();
        let fresh_file = File::open(&fresh_rep.dst).unwrap();
        fresh_file.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"PRISTINE_HEAD_DATA");
        fresh_file.read_exact_at(&mut buf, 1024 * 1024).unwrap();
        assert_eq!(&buf, b"PRISTINE_MID_DATA!");
        let mut zero_check = [0xFFu8; 18];
        fresh_file
            .read_exact_at(&mut zero_check, 2 * 1024 * 1024)
            .unwrap();
        assert_eq!(zero_check, [0u8; 18]);
    }

    #[test]
    fn promote_clone_list_and_delete_error_and_lifecycle_contracts() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();

        let missing_disk = DiskId::try_new("missing-disk").unwrap();
        let missing_key = CacheKey::try_new("missing-key").unwrap();
        let session = DiskId::try_new("session-1").unwrap();

        assert!(matches!(
            store.promote_cache_base(&missing_disk, &missing_key),
            Err(DiskError::NotFound(_))
        ));
        assert!(!store.cache_base_path(&missing_key).exists());

        assert!(matches!(
            store.clone_ephemeral_cache(&missing_key, &session),
            Err(DiskError::NotFound(_))
        ));
        assert!(!store.disk_path(&session).exists());

        let src_a = DiskId::try_new("src-a").unwrap();
        let src_b = DiskId::try_new("src-b").unwrap();
        store.create_disk_raw(&src_a, 1024 * 1024).unwrap();
        store.create_disk_raw(&src_b, 1024 * 1024).unwrap();

        let key_b = CacheKey::try_new("beta").unwrap();
        let key_a = CacheKey::try_new("alpha").unwrap();
        let info_b = store.promote_cache_base(&src_b, &key_b).unwrap();
        let info_a = store.promote_cache_base(&src_a, &key_a).unwrap();

        assert!(matches!(
            store.promote_cache_base(&src_a, &key_a),
            Err(DiskError::AlreadyExists(_))
        ));

        assert_eq!(store.list_cache_bases().unwrap(), vec![info_a, info_b]);

        assert!(matches!(
            store.clone_ephemeral_cache(&key_a, &src_b),
            Err(DiskError::AlreadyExists(_))
        ));

        store.delete_cache_base(&key_a).unwrap();
        assert!(!store.cache_base_path(&key_a).exists());
        assert!(matches!(
            store.delete_cache_base(&key_a),
            Err(DiskError::NotFound(_))
        ));
        assert_eq!(
            store
                .list_cache_bases()
                .unwrap()
                .into_iter()
                .map(|b| b.key)
                .collect::<Vec<_>>(),
            vec![key_b]
        );
    }

    #[test]
    fn symlink_rejection_lock_contention_and_quota_accounting() {
        let dir = TempDir::new().unwrap();
        let store =
            DiskStore::with_config(dir.path(), DiskStoreConfig::default(), NoopFormatter).unwrap();

        let outside = dir.path().join("outside-target.img");
        {
            let mut f = File::create(&outside).unwrap();
            f.write_all(b"keep-me").unwrap();
        }
        let evil_key = CacheKey::try_new("evil-sym").unwrap();
        symlink(&outside, store.cache_base_path(&evil_key)).unwrap();

        assert!(matches!(
            store.list_cache_bases(),
            Err(DiskError::UnsafePath(_))
        ));
        assert!(matches!(
            store.delete_cache_base(&evil_key),
            Err(DiskError::UnsafePath(_))
        ));
        let sess = DiskId::try_new("sess-sym").unwrap();
        assert!(matches!(
            store.clone_ephemeral_cache(&evil_key, &sess),
            Err(DiskError::UnsafePath(_))
        ));
        assert!(outside.exists());
        std::fs::remove_file(store.cache_base_path(&evil_key)).unwrap();

        let src = DiskId::try_new("locked-src").unwrap();
        let info = store.create_disk_raw(&src, 1024 * 1024).unwrap();
        {
            let mut f = OpenOptions::new().write(true).open(&info.path).unwrap();
            f.write_all(&vec![0x33u8; 64 * 1024]).unwrap();
            f.sync_all().unwrap();
        }
        let good_key = CacheKey::try_new("good-base").unwrap();

        let src_guard = store.acquire_lock(&src).unwrap();
        assert!(matches!(
            store.promote_cache_base(&src, &good_key),
            Err(DiskError::Locked(_))
        ));
        drop(src_guard);

        let before_total = store.total_allocated_bytes().unwrap();
        let base_info = store.promote_cache_base(&src, &good_key).unwrap();
        let after_promote_total = store.total_allocated_bytes().unwrap();
        assert_eq!(
            after_promote_total,
            before_total.saturating_add(base_info.allocated_bytes)
        );

        let dst_guard = store.acquire_lock(&sess).unwrap();
        assert!(matches!(
            store.clone_ephemeral_cache(&good_key, &sess),
            Err(DiskError::Locked(_))
        ));
        drop(dst_guard);

        let tight_store = DiskStore::with_config(
            dir.path(),
            DiskStoreConfig {
                max_total_allocated_bytes: Some(after_promote_total + 4096),
                max_disk_logical_bytes: None,
            },
            NoopFormatter,
        )
        .unwrap();
        assert!(matches!(
            tight_store.clone_ephemeral_cache(&good_key, &sess),
            Err(DiskError::QuotaExceeded { .. })
        ));
        assert!(!tight_store.disk_path(&sess).exists());

        let logical_tight = DiskStore::with_config(
            dir.path(),
            DiskStoreConfig {
                max_total_allocated_bytes: None,
                max_disk_logical_bytes: Some(512 * 1024),
            },
            NoopFormatter,
        )
        .unwrap();
        let other_key = CacheKey::try_new("too-big").unwrap();
        assert!(matches!(
            logical_tight.promote_cache_base(&src, &other_key),
            Err(DiskError::QuotaExceeded { .. })
        ));
        assert!(matches!(
            logical_tight.clone_ephemeral_cache(&good_key, &sess),
            Err(DiskError::QuotaExceeded { .. })
        ));

        store.delete_cache_base(&good_key).unwrap();
        assert_eq!(store.total_allocated_bytes().unwrap(), before_total);
    }
}

//! Env-gated integration test proving real `FICLONE` reflink snapshots, clones,
//! CoW mutation isolation, and atomic rollbacks on Btrfs / XFS (`reflink=1`).
//!
//! Skips cleanly unless `PUMICE_DISK_REFLINK_TEST_DIR` points to an existing
//! writable directory backed by a reflink-capable filesystem.

#[cfg(test)]
mod tests {
    use std::env;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::path::PathBuf;

    use pumice_disk::{CloneMethod, DiskId, DiskStore, SnapshotId, clone_image_sparse_only};
    use tempfile::Builder;

    const ENV_REFLINK_DIR: &str = "PUMICE_DISK_REFLINK_TEST_DIR";
    const DISK_SIZE_BYTES: u64 = 16 * 1024 * 1024;
    const MID_OFFSET: u64 = 4 * 1024 * 1024;
    const HEAD_V1: &[u8] = b"PUMICE-REFLINK-HEAD-V1";
    const MID_V1: &[u8] = b"PUMICE-REFLINK-MID-V1!";
    const CLONE_MUTATED: &[u8] = b"PUMICE-CLONE-MUTATED!!";
    const BASE_OVERWRITTEN_HEAD: &[u8] = b"PUMICE-BASE-CORRUPTED!";
    const BASE_OVERWRITTEN_MID: &[u8] = b"PUMICE-MID-CORRUPTED!!";

    fn write_at(path: &std::path::Path, offset: u64, data: &[u8]) {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        f.write_all(data).unwrap();
        f.sync_all().unwrap();
    }

    fn read_exact_at(path: &std::path::Path, offset: u64, len: usize) -> Vec<u8> {
        let mut f = OpenOptions::new().read(true).open(path).unwrap();
        f.seek(SeekFrom::Start(offset)).unwrap();
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf).unwrap();
        buf
    }

    #[test]
    fn reflink_snapshot_clone_and_rollback_on_real_reflink_fs() {
        let Ok(raw_dir) = env::var(ENV_REFLINK_DIR) else {
            eprintln!("skipping reflink_fs test: {ENV_REFLINK_DIR} is not set");
            return;
        };
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            eprintln!("skipping reflink_fs test: {ENV_REFLINK_DIR} is empty");
            return;
        }

        let parent_dir = PathBuf::from(trimmed);
        assert!(
            parent_dir.is_dir(),
            "{ENV_REFLINK_DIR} does not exist or is not a directory: {}",
            parent_dir.display()
        );

        let tmp = Builder::new()
            .prefix("pumice-reflink-")
            .tempdir_in(&parent_dir)
            .expect("create reflink test tempdir");
        let store = DiskStore::open(tmp.path()).expect("open DiskStore on reflink filesystem");

        let base_id = DiskId::try_new("base").unwrap();
        let clone_id = DiskId::try_new("clone1").unwrap();
        let snap_id = SnapshotId::try_new("snap1").unwrap();

        store
            .create_disk_raw(&base_id, DISK_SIZE_BYTES)
            .expect("create raw base disk");
        let base_path = store.disk_path(&base_id);
        write_at(&base_path, 0, HEAD_V1);
        write_at(&base_path, MID_OFFSET, MID_V1);

        let snap_rep = store
            .snapshot(&base_id, &snap_id)
            .expect("snapshot base disk");
        assert_eq!(
            snap_rep.method,
            CloneMethod::Reflink,
            "expected kernel FICLONE reflink on {}, got {:?}",
            parent_dir.display(),
            snap_rep.method
        );

        let clone_rep = store
            .clone_disk(&base_id, &clone_id)
            .expect("clone base disk");
        assert_eq!(
            clone_rep.method,
            CloneMethod::Reflink,
            "expected kernel FICLONE reflink clone on {}",
            parent_dir.display()
        );

        let clone_path = store.disk_path(&clone_id);
        let snap_path = store.snapshot_path(&base_id, &snap_id);
        write_at(&clone_path, 0, CLONE_MUTATED);
        assert_eq!(
            read_exact_at(&clone_path, 0, CLONE_MUTATED.len()),
            CLONE_MUTATED
        );
        assert_eq!(read_exact_at(&base_path, 0, HEAD_V1.len()), HEAD_V1);
        assert_eq!(read_exact_at(&snap_path, 0, HEAD_V1.len()), HEAD_V1);

        write_at(&base_path, 0, BASE_OVERWRITTEN_HEAD);
        write_at(&base_path, MID_OFFSET, BASE_OVERWRITTEN_MID);
        let rb_rep = store
            .rollback(&base_id, &snap_id)
            .expect("rollback base disk");
        assert_eq!(
            rb_rep.method,
            CloneMethod::Reflink,
            "expected kernel FICLONE reflink rollback on {}",
            parent_dir.display()
        );
        assert_eq!(read_exact_at(&base_path, 0, HEAD_V1.len()), HEAD_V1);
        assert_eq!(read_exact_at(&base_path, MID_OFFSET, MID_V1.len()), MID_V1);
        assert_eq!(
            read_exact_at(&clone_path, 0, CLONE_MUTATED.len()),
            CLONE_MUTATED
        );

        let sparse_dst = tmp.path().join("sparse-copy-check.raw");
        let sparse_rep = clone_image_sparse_only(
            &base_path,
            &sparse_dst,
            pumice_disk::OverwritePolicy::FailIfExists,
            None,
        )
        .expect("sparse fallback clone");
        assert_eq!(sparse_rep.method, CloneMethod::SparseCopy);
        assert_eq!(read_exact_at(&sparse_dst, 0, HEAD_V1.len()), HEAD_V1);
        assert_eq!(read_exact_at(&sparse_dst, MID_OFFSET, MID_V1.len()), MID_V1);

        store.delete_disk(&clone_id).expect("delete clone disk");
        store
            .delete_snapshot(&base_id, &snap_id)
            .expect("delete snapshot");
        store.delete_disk(&base_id).expect("delete base disk");
    }
}

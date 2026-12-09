//! Integration tests for CAS lifecycle: dedup, zero-copy branching, DAG/LCA, integrity, and GC.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use pumice_cas::{
    BranchName, CasError, CheckoutMode, CheckoutOptions, CommitOptions, Compression, Digest,
    IngestOptions, WorkspaceStore,
};

fn write_file(root: &Path, rel: &str, content: &[u8], mode: u32) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&path, content).expect("write fixture file");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod fixture file");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_deduplication_checkout_and_tar_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let src = tmp.path().join("workspace");
        write_file(&src, "README.md", b"hello pumice\n", 0o644);
        write_file(&src, "dup/copy.md", b"hello pumice\n", 0o644);
        write_file(&src, "scripts/run.sh", b"#!/bin/sh\necho ok\n", 0o755);
        fs::create_dir_all(src.join("empty_dir")).expect("create empty dir");
        symlink("README.md", src.join("readme_link")).expect("create internal symlink");

        let snap1 = store
            .snapshot_directory(&src, &IngestOptions::default())
            .expect("snapshot 1");
        assert_eq!(snap1.files, 3);
        assert_eq!(snap1.symlinks, 1);
        assert_eq!(
            snap1.new_blobs, 2,
            "identical file content should deduplicate"
        );
        assert_eq!(snap1.deduplicated_blobs, 1);

        let snap2 = store
            .snapshot_directory(&src, &IngestOptions::default())
            .expect("snapshot 2");
        assert_eq!(snap1.tree, snap2.tree);
        assert_eq!(snap2.new_blobs, 0);
        assert_eq!(snap2.deduplicated_blobs, 3);

        let checkout_dir = tmp.path().join("checkout");
        let checkout_stats = store
            .checkout_tree(snap1.tree, &checkout_dir, &CheckoutOptions::default())
            .expect("checkout clean");
        assert_eq!(checkout_stats.files_written, 3);
        assert_eq!(checkout_stats.symlinks_created, 1);
        assert!(checkout_dir.join("empty_dir").is_dir());
        let run_mode = fs::symlink_metadata(checkout_dir.join("scripts/run.sh"))
            .expect("stat run.sh")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(run_mode, 0o755);
        assert_eq!(
            fs::read_link(checkout_dir.join("readme_link")).expect("read_link"),
            Path::new("README.md")
        );

        let err = store
            .checkout_tree(snap1.tree, &checkout_dir, &CheckoutOptions::default())
            .unwrap_err();
        assert!(matches!(err, CasError::DestinationNotEmpty(_)), "err={err}");

        let overlay_opts = CheckoutOptions {
            mode: CheckoutMode::OverlayExisting,
            ..CheckoutOptions::default()
        };
        let _ = store
            .checkout_tree(snap1.tree, &checkout_dir, &overlay_opts)
            .expect("overlay checkout");

        for compression in [Compression::None, Compression::Gzip] {
            let tar_bytes = store
                .export_tree_tar(snap1.tree, compression)
                .expect("export tar");
            let reingested = store
                .ingest_tar(&tar_bytes, compression, &IngestOptions::default())
                .expect("ingest tar");
            assert_eq!(
                reingested.tree, snap1.tree,
                "tar roundtrip with {compression:?} must preserve exact Merkle tree digest"
            );
        }
    }

    #[test]
    fn zero_copy_branching_dag_lca_and_gc() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "shared.txt", b"shared base content\n", 0o644);
        let main_branch = BranchName::parse("main").expect("branch name");
        let c0 = store
            .commit_directory(
                &main_branch,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("initial"),
            )
            .expect("commit c0");

        let feat = BranchName::parse("feat").expect("branch");
        let feat_sub = BranchName::parse("feat/run-1").expect("branch");
        let h1 = store.fork_branch(&main_branch, &feat).expect("fork feat");
        let h2 = store
            .fork_branch(&main_branch, &feat_sub)
            .expect("fork feat/run-1");
        assert_eq!(h1, c0.commit);
        assert_eq!(h2, c0.commit);

        let dup = store.fork_branch(&main_branch, &feat).unwrap_err();
        assert!(matches!(dup, CasError::BranchExists(_)), "err={dup}");

        write_file(&ws, "feat_only.txt", b"orphanable data\n", 0o644);
        let c_feat = store
            .commit_directory(
                &feat,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("feat commit"),
            )
            .expect("commit feat");

        fs::remove_file(ws.join("feat_only.txt")).expect("remove feat_only");
        write_file(&ws, "sub_only.txt", b"kept branch data\n", 0o644);
        let c_sub = store
            .commit_directory(
                &feat_sub,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("sub commit"),
            )
            .expect("commit sub");

        let lca = store
            .common_ancestor(c_feat.commit, c_sub.commit)
            .expect("lca");
        assert_eq!(lca, Some(c0.commit));
        let log = store.log(c_sub.commit, 10).expect("log");
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].0, c_sub.commit);
        assert_eq!(log[1].0, c0.commit);

        let branches = store.list_branches().expect("list branches");
        let names: Vec<&str> = branches.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, vec!["feat", "feat/run-1", "main"]);

        let orphan_blob = Digest::from_bytes(b"orphanable data\n");
        let shared_blob = Digest::from_bytes(b"shared base content\n");
        let kept_blob = Digest::from_bytes(b"kept branch data\n");

        assert!(store.objects().has_blob(orphan_blob));
        store.delete_branch(&feat).expect("delete feat");

        let gc = store.gc(&[], &[]).expect("gc");
        assert!(gc.pruned_blobs >= 1, "expected orphan blob pruned: {gc:?}");
        assert!(
            gc.pruned_commits >= 1,
            "expected orphan commit pruned: {gc:?}"
        );
        assert!(gc.reclaimed_bytes > 0);
        assert!(!store.objects().has_blob(orphan_blob));
        assert!(store.objects().has_blob(shared_blob));
        assert!(store.objects().has_blob(kept_blob));
        assert_eq!(
            store.objects().get_blob(shared_blob).expect("read shared"),
            b"shared base content\n"
        );
    }

    #[test]
    fn detects_on_disk_object_corruption() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let digest = store
            .objects()
            .put_blob(b"integrity-checked payload")
            .expect("put blob");

        let hex = digest.to_hex();
        let (prefix, rest) = hex.split_at(2);
        let obj_path = tmp.path().join("cas/objects/blobs").join(prefix).join(rest);
        fs::write(&obj_path, b"tampered payload").expect("corrupt blob on disk");

        let err = store.objects().get_blob(digest).unwrap_err();
        assert!(
            matches!(err, CasError::CorruptObject { kind: "blob", .. }),
            "expected CorruptObject, got {err}"
        );
    }
}

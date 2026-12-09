//! Integration tests for Merkle diffing, Git-compatible unified patches, and incremental delta sync.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;

use pumice_cas::{
    CasError, CheckoutOptions, Compression, DiffEntry, Digest, IngestOptions, SyncOptions,
    UnifiedDiffOptions, WorkspaceStore,
};

fn write_file(root: &Path, rel: &str, content: &[u8], mode: u32) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&path, content).expect("write file");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_diff_skips_unchanged_subtrees_and_produces_git_apply_valid_patch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        for i in 0..10 {
            write_file(
                &ws,
                &format!("unchanged/file_{i}.txt"),
                format!("stable line {i}\n").as_bytes(),
                0o644,
            );
        }
        write_file(
            &ws,
            "src/lib.rs",
            b"fn alpha() {\n    println!(\"old\");\n}\n\nfn beta() {}\n",
            0o644,
        );
        write_file(&ws, "remove_me.txt", b"bye\n", 0o644);
        write_file(&ws, "bin/tool.sh", b"#!/bin/sh\necho hi\n", 0o644);
        write_file(&ws, "assets/blob.bin", &[0u8, 1, 2, 3, 255], 0o644);

        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("base snapshot");

        let apply_target = tmp.path().join("apply_target");
        store
            .checkout_tree(base.tree, &apply_target, &CheckoutOptions::default())
            .expect("checkout apply_target");
        let init = Command::new("git")
            .arg("-C")
            .arg(&apply_target)
            .args(["init", "-q"])
            .status()
            .expect("git init");
        assert!(init.success());

        write_file(
            &ws,
            "src/lib.rs",
            b"fn alpha() {\n    println!(\"new\");\n}\n\nfn beta() {}\n",
            0o644,
        );
        write_file(&ws, "src/added.rs", b"pub const VERSION: u32 = 1;\n", 0o644);
        fs::remove_file(ws.join("remove_me.txt")).expect("delete remove_me");
        fs::set_permissions(ws.join("bin/tool.sh"), fs::Permissions::from_mode(0o755))
            .expect("chmod +x");

        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("target snapshot");

        let diff = store.diff_trees(base.tree, target.tree).expect("diff");
        assert!(
            diff.stats.skipped_subtrees >= 2,
            "expected unchanged & assets subtrees skipped in O(1): {:?}",
            diff.stats
        );
        assert!(diff.entries.iter().any(
            |e| matches!(e, DiffEntry::Modified { path, .. } if path.as_str() == "src/lib.rs")
        ));
        assert!(diff.entries.iter().any(
            |e| matches!(e, DiffEntry::Added { path, .. } if path.as_str() == "src/added.rs")
        ));
        assert!(diff.entries.iter().any(
            |e| matches!(e, DiffEntry::Deleted { path, .. } if path.as_str() == "remove_me.txt")
        ));

        let patch = store
            .render_unified_diff(&diff, &UnifiedDiffOptions::default())
            .expect("render patch");
        assert!(patch.contains("diff --git a/src/lib.rs b/src/lib.rs"));
        assert!(patch.contains("-    println!(\"old\");"));
        assert!(patch.contains("+    println!(\"new\");"));
        assert!(patch.contains("old mode 100644"));
        assert!(patch.contains("new mode 100755"));
        assert!(patch.contains("new file mode 100644"));
        assert!(patch.contains("deleted file mode 100644"));

        let patch_file = tmp.path().join("review.patch");
        fs::write(&patch_file, &patch).expect("write patch file");
        let check = Command::new("git")
            .arg("-C")
            .arg(&apply_target)
            .args(["apply", "--check"])
            .arg(&patch_file)
            .output()
            .expect("run git apply --check");
        assert!(
            check.status.success(),
            "git apply --check failed:\nstdout={}\nstderr={}\npatch=\n{patch}",
            String::from_utf8_lossy(&check.stdout),
            String::from_utf8_lossy(&check.stderr)
        );
    }

    #[test]
    fn incremental_delta_bundle_and_in_place_host_sync() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        let big_blob = vec![b'A'; 128 * 1024];
        write_file(&ws, "large/unchanged.dat", &big_blob, 0o644);
        write_file(&ws, "keep.txt", b"unchanged text\n", 0o644);
        write_file(&ws, "modify.txt", b"v1\n", 0o644);
        write_file(&ws, "old_dir/nested/gone.txt", b"delete me\n", 0o644);
        write_file(&ws, "flip_to_dir", b"i was a file\n", 0o644);
        write_file(&ws, "flip_to_file/inside.txt", b"i was a dir\n", 0o644);
        symlink("keep.txt", ws.join("sym")).expect("symlink v1");

        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("base snapshot");

        let sync_dir = tmp.path().join("sync_target");
        store
            .checkout_tree(base.tree, &sync_dir, &CheckoutOptions::default())
            .expect("checkout sync_target");
        let unchanged_ino_before = fs::symlink_metadata(sync_dir.join("large/unchanged.dat"))
            .expect("stat unchanged")
            .ino();

        write_file(&ws, "modify.txt", b"v2 updated\n", 0o644);
        write_file(&ws, "added/new.txt", b"hello delta\n", 0o644);
        fs::remove_dir_all(ws.join("old_dir")).expect("remove old_dir");
        fs::remove_file(ws.join("flip_to_dir")).expect("remove flip_to_dir");
        write_file(&ws, "flip_to_dir/child.txt", b"now a dir\n", 0o644);
        fs::remove_dir_all(ws.join("flip_to_file")).expect("remove flip_to_file");
        write_file(&ws, "flip_to_file", b"now a file\n", 0o644);
        fs::remove_file(ws.join("sym")).expect("remove old sym");
        symlink("modify.txt", ws.join("sym")).expect("symlink v2");

        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("target snapshot");

        let full_tar = store
            .export_tree_tar(target.tree, Compression::None)
            .expect("full tar");
        let bundle = store
            .export_delta_bundle(base.tree, target.tree, Compression::Gzip)
            .expect("delta bundle");
        assert!(
            bundle.unchanged_bytes >= 128 * 1024,
            "expected large unchanged blob skipped: {bundle:?}"
        );
        assert!(
            bundle.transfer_bytes < 1024,
            "expected tiny delta transfer_bytes, got {}",
            bundle.transfer_bytes
        );
        assert!(
            bundle.archive.len() < full_tar.len() / 20,
            "expected delta archive ({}) << full tar ({})",
            bundle.archive.len(),
            full_tar.len()
        );

        let store2 = WorkspaceStore::open(tmp.path().join("cas2")).expect("open cas2");
        let base_tar = store
            .export_tree_tar(base.tree, Compression::None)
            .expect("export base");
        let seeded_base = store2
            .ingest_tar(&base_tar, Compression::None, &IngestOptions::default())
            .expect("seed base in cas2");
        assert_eq!(seeded_base.tree, base.tree);

        let rebuilt = store2
            .apply_delta_bundle(seeded_base.tree, &bundle, &IngestOptions::default())
            .expect("apply delta bundle");
        assert_eq!(rebuilt, target.tree);

        let mut bad_bundle = bundle.clone();
        bad_bundle.target_tree = Digest::from_bytes(b"wrong");
        let err = store2
            .apply_delta_bundle(seeded_base.tree, &bad_bundle, &IngestOptions::default())
            .unwrap_err();
        assert!(
            matches!(err, CasError::DeltaTargetMismatch { .. }),
            "err={err}"
        );

        let sync_stats = store
            .sync_directory_incremental(base.tree, target.tree, &sync_dir, &SyncOptions::default())
            .expect("sync incremental");
        assert!(sync_stats.entries_deleted >= 1);
        assert!(sync_stats.files_written >= 3);
        let unchanged_ino_after = fs::symlink_metadata(sync_dir.join("large/unchanged.dat"))
            .expect("stat unchanged after")
            .ino();
        assert_eq!(
            unchanged_ino_before, unchanged_ino_after,
            "unchanged file inode must remain untouched during incremental sync"
        );

        let verified = store
            .snapshot_directory(&sync_dir, &IngestOptions::default())
            .expect("resnapshot synced dir");
        assert_eq!(verified.tree, target.tree);
    }

    #[test]
    fn multi_hunk_and_no_trailing_newline_patch_passes_git_apply() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        let mut base_lines = String::new();
        for i in 1..=20 {
            base_lines.push_str(&format!("line {i:02}\n"));
        }
        write_file(&ws, "multi.txt", base_lines.as_bytes(), 0o644);
        write_file(&ws, "no_nl.txt", b"first\nlast-without-nl", 0o644);
        write_file(&ws, "empty.txt", b"", 0o644);

        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("base");

        let apply_dir = tmp.path().join("apply");
        store
            .checkout_tree(base.tree, &apply_dir, &CheckoutOptions::default())
            .expect("checkout");
        let init = Command::new("git")
            .arg("-C")
            .arg(&apply_dir)
            .args(["init", "-q"])
            .status()
            .expect("git init");
        assert!(init.success());

        let updated_lines = base_lines
            .replace("line 02\n", "line 02 EDITED\n")
            .replace("line 19\n", "line 19 EDITED\n");
        write_file(&ws, "multi.txt", updated_lines.as_bytes(), 0o644);
        write_file(&ws, "no_nl.txt", b"first\nlast-edited-no-nl", 0o644);
        write_file(&ws, "empty.txt", b"now populated\n", 0o644);

        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("target");
        let diff = store.diff_trees(base.tree, target.tree).expect("diff");
        let patch = store
            .render_unified_diff(&diff, &UnifiedDiffOptions::default())
            .expect("patch");

        assert!(
            patch.matches("@@ -").count() >= 4,
            "expected >=4 hunks across multi/no_nl/empty:\n{patch}"
        );
        assert!(patch.contains("\\ No newline at end of file"));

        let patch_file = tmp.path().join("multi.patch");
        fs::write(&patch_file, &patch).expect("write patch");
        let check = Command::new("git")
            .arg("-C")
            .arg(&apply_dir)
            .args(["apply", "--check"])
            .arg(&patch_file)
            .output()
            .expect("git apply --check");
        assert!(
            check.status.success(),
            "git apply --check failed:\nstderr={}\npatch=\n{patch}",
            String::from_utf8_lossy(&check.stderr)
        );
    }
}

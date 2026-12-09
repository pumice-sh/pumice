//! Integration tests for v0.5 CAS security guards (`openat2`, `.git` hard block,
//! high-risk Host-RCE path warnings/blocking) and remote content-addressed delta sync.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use pumice_cas::{
    BranchName, CasError, CheckoutOptions, CommitOptions, Digest, GitDirPolicy, IngestOptions,
    MergeBackOptions, WorkspaceStore,
};

fn write_file(root: &Path, rel: &str, content: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&path, content).expect("write file");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_manifest_and_merge_reject_symlink_escapes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join("secret.txt"), b"top-secret").expect("write outside");

        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).expect("mkdir ws");
        symlink(&outside, ws.join("escape_dir")).expect("symlink escape dir");

        let err = store
            .scan_directory_manifest(&ws, &IngestOptions::default())
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let src_dir = tmp.path().join("src");
        write_file(&src_dir, "escape_dir/pwn.txt", b"payload");
        let empty = store.objects().empty_tree().expect("empty tree");
        let target = store
            .snapshot_directory(&src_dir, &IngestOptions::default())
            .expect("snapshot src");
        let err = store
            .sync_directory_incremental(
                empty,
                target.tree,
                &ws,
                &pumice_cas::SyncOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");
        assert!(
            !outside.join("pwn.txt").exists(),
            "outside directory must remain untouched"
        );
    }

    #[test]
    fn merge_back_hard_blocks_git_paths_unconditionally() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let evil_src = tmp.path().join("evil_src");
        write_file(&evil_src, "src/lib.rs", b"pub fn ok() {}\n");
        write_file(&evil_src, ".git/hooks/pre-commit", b"#!/bin/sh\nid\n");

        let ingest_allow_git = IngestOptions {
            git_dir_policy: GitDirPolicy::Allow,
            ..IngestOptions::default()
        };
        let base = store.objects().empty_tree().expect("empty");
        let target = store
            .snapshot_directory(&evil_src, &ingest_allow_git)
            .expect("snapshot with .git");

        let host_dir = tmp.path().join("host");
        fs::create_dir_all(&host_dir).expect("mkdir host");

        let permissive_opts = MergeBackOptions {
            git_dir_policy: GitDirPolicy::Allow,
            allow_high_risk_paths: true,
            ..MergeBackOptions::default()
        };

        let plan_err = store
            .plan_merge_back(base, target.tree, &host_dir, &permissive_opts)
            .unwrap_err();
        assert!(
            matches!(
                &plan_err,
                CasError::UnsafeMergePath { path, .. } if path.as_str() == ".git" || path.as_str().starts_with(".git/")
            ),
            "unexpected plan error: {plan_err}"
        );

        let merge_err = store
            .merge_back_to_directory(base, target.tree, &host_dir, &permissive_opts)
            .unwrap_err();
        assert!(
            matches!(
                &merge_err,
                CasError::UnsafeMergePath { path, .. } if path.as_str() == ".git" || path.as_str().starts_with(".git/")
            ),
            "unexpected merge error: {merge_err}"
        );
        assert!(!host_dir.join(".git/hooks/pre-commit").exists());
        assert!(!host_dir.join("src/lib.rs").exists());
    }

    #[test]
    fn high_risk_paths_warn_in_plan_fail_closed_by_default_and_allow_explicit_override() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let base_dir = tmp.path().join("base");
        write_file(&base_dir, "Cargo.toml", b"[package]\nname = \"demo\"\n");
        write_file(&base_dir, "src/lib.rs", b"pub fn v() -> u32 { 1 }\n");
        let base = store
            .snapshot_directory(&base_dir, &IngestOptions::default())
            .expect("base snapshot");

        let host_dir = tmp.path().join("host");
        store
            .checkout_tree(base.tree, &host_dir, &CheckoutOptions::default())
            .expect("checkout host");

        let safe_target_dir = tmp.path().join("safe_target");
        write_file(
            &safe_target_dir,
            "Cargo.toml",
            b"[package]\nname = \"demo\"\n",
        );
        write_file(&safe_target_dir, "src/lib.rs", b"pub fn v() -> u32 { 2 }\n");
        let safe_target = store
            .snapshot_directory(&safe_target_dir, &IngestOptions::default())
            .expect("safe target");

        let default_opts = MergeBackOptions::default();
        let safe_plan = store
            .plan_merge_back(base.tree, safe_target.tree, &host_dir, &default_opts)
            .expect("safe plan");
        assert!(
            safe_plan.security_warnings.is_empty(),
            "unexpected warnings: {:?}",
            safe_plan.security_warnings
        );
        let safe_res = store
            .merge_back_to_directory(base.tree, safe_target.tree, &host_dir, &default_opts)
            .expect("safe merge-back succeeds");
        assert!(safe_res.security_warnings.is_empty());

        let risky_dir = tmp.path().join("risky_target");
        write_file(&risky_dir, "Cargo.toml", b"[package]\nname = \"demo\"\n");
        write_file(&risky_dir, "src/lib.rs", b"pub fn v() -> u32 { 3 }\n");
        write_file(
            &risky_dir,
            ".vscode/tasks.json",
            b"{\"version\":\"2.0.0\"}\n",
        );
        write_file(&risky_dir, "crates/sub/build.rs", b"fn main() {}\n");
        write_file(&risky_dir, ".github/workflows/ci.yml", b"on: push\n");
        write_file(&risky_dir, ".envrc", b"export EVIL=1\n");
        let risky_target = store
            .snapshot_directory(&risky_dir, &IngestOptions::default())
            .expect("risky target");

        let plan = store
            .plan_merge_back(
                safe_target.tree,
                risky_target.tree,
                &host_dir,
                &default_opts,
            )
            .expect("plan_merge_back returns warnings without failing");
        let warned_paths: Vec<&str> = plan
            .security_warnings
            .iter()
            .map(|w| w.path.as_str())
            .collect();
        assert!(warned_paths.contains(&".vscode/tasks.json"));
        assert!(warned_paths.contains(&"crates/sub/build.rs"));
        assert!(warned_paths.contains(&".github/workflows/ci.yml"));
        assert!(warned_paths.contains(&".envrc"));

        let err = store
            .merge_back_to_directory(
                safe_target.tree,
                risky_target.tree,
                &host_dir,
                &default_opts,
            )
            .unwrap_err();
        match err {
            CasError::HighRiskMergeBlocked { warnings } => {
                assert_eq!(warnings, plan.security_warnings);
            }
            other => panic!("expected HighRiskMergeBlocked, got {other}"),
        }
        assert!(!host_dir.join(".vscode/tasks.json").exists());
        assert_eq!(
            fs::read_to_string(host_dir.join("src/lib.rs")).expect("read lib.rs"),
            "pub fn v() -> u32 { 2 }\n"
        );

        let allow_opts = MergeBackOptions {
            allow_high_risk_paths: true,
            ..MergeBackOptions::default()
        };
        let res = store
            .merge_back_to_directory(safe_target.tree, risky_target.tree, &host_dir, &allow_opts)
            .expect("explicitly allowed merge-back succeeds");
        assert_eq!(res.security_warnings, plan.security_warnings);
        assert_eq!(res.plan.security_warnings, plan.security_warnings);
        assert!(host_dir.join(".vscode/tasks.json").exists());
        assert!(host_dir.join("crates/sub/build.rs").exists());
    }

    #[test]
    fn remote_delta_sync_and_merge_back_roundtrip_across_isolated_stores() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let client_store = WorkspaceStore::open(tmp.path().join("client_cas")).expect("client cas");
        let remote_store = WorkspaceStore::open(tmp.path().join("remote_cas")).expect("remote cas");
        let local_ws = tmp.path().join("local_ws");
        let remote_host = tmp.path().join("remote_host");

        write_file(&local_ws, "README.md", b"# Remote Sync v1\n");
        write_file(
            &local_ws,
            "src/main.rs",
            b"fn main() { println!(\"v1\"); }\n",
        );
        write_file(&local_ws, "src/keep.rs", b"pub const K: u32 = 42;\n");
        write_file(&local_ws, "dup/keep_copy.rs", b"pub const K: u32 = 42;\n");
        write_file(&local_ws, "obsolete.txt", b"remove me in v2\n");
        symlink("keep.rs", local_ws.join("src/keep_link.rs")).expect("symlink");

        let ingest_opts = IngestOptions::for_host_git_worktree();
        let (manifest_v1, blob_paths_v1) = client_store
            .scan_directory_manifest(&local_ws, &ingest_opts)
            .expect("scan v1");
        let digests_v1: Vec<Digest> = blob_paths_v1.keys().copied().collect();
        assert_eq!(
            client_store.missing_blobs(&digests_v1).len(),
            digests_v1.len(),
            "scan_directory_manifest must be read-only"
        );

        let missing_v1 = remote_store.missing_blobs(&digests_v1);
        assert_eq!(missing_v1.len(), digests_v1.len());
        let first_digest = missing_v1[0];
        let err = remote_store
            .put_verified_blob(first_digest, b"tampered-bytes")
            .unwrap_err();
        assert!(matches!(err, CasError::CorruptObject { kind: "blob", .. }));

        for digest in missing_v1 {
            let path = &blob_paths_v1[&digest];
            let bytes = fs::read(path).expect("read local blob");
            remote_store
                .put_verified_blob(digest, &bytes)
                .expect("upload verified blob");
        }
        assert!(remote_store.missing_blobs(&digests_v1).is_empty());

        let branch = BranchName::parse("agent/remote").expect("branch");
        let snap_v1 = remote_store
            .commit_flat_tree(&branch, manifest_v1, &CommitOptions::new("remote v1"))
            .expect("commit v1");
        let head_v1 = remote_store.branch_head(&branch).expect("head v1");

        remote_store
            .checkout_tree(snap_v1.tree, &remote_host, &CheckoutOptions::default())
            .expect("checkout v1 on remote host");

        write_file(
            &local_ws,
            "src/main.rs",
            b"fn main() { println!(\"v2\"); }\n",
        );
        write_file(&local_ws, "src/added.rs", b"pub fn added() {}\n");
        fs::remove_file(local_ws.join("obsolete.txt")).expect("remove obsolete");

        let (manifest_v2, blob_paths_v2) = client_store
            .scan_directory_manifest(&local_ws, &ingest_opts)
            .expect("scan v2");
        let digests_v2: Vec<Digest> = blob_paths_v2.keys().copied().collect();
        let missing_v2 = remote_store.missing_blobs(&digests_v2);
        assert_eq!(
            missing_v2.len(),
            2,
            "expected delta of 2 blobs, got {missing_v2:?}"
        );
        let expected_missing: BTreeMap<Digest, ()> = [
            (Digest::from_bytes(b"fn main() { println!(\"v2\"); }\n"), ()),
            (Digest::from_bytes(b"pub fn added() {}\n"), ()),
        ]
        .into_iter()
        .collect();
        for d in &missing_v2 {
            assert!(expected_missing.contains_key(d));
            let bytes = fs::read(&blob_paths_v2[d]).expect("read missing blob");
            remote_store
                .put_verified_blob(*d, &bytes)
                .expect("upload delta blob");
        }

        let snap_v2 = remote_store
            .commit_flat_tree(&branch, manifest_v2, &CommitOptions::new("remote v2"))
            .expect("commit v2");
        let head_v2 = remote_store.branch_head(&branch).expect("head v2");
        let commit_v2 = remote_store.get_commit(head_v2).expect("get commit v2");
        assert_eq!(commit_v2.parents, vec![head_v1]);

        let merge_res = remote_store
            .merge_back_to_directory(
                snap_v1.tree,
                snap_v2.tree,
                &remote_host,
                &MergeBackOptions::default(),
            )
            .expect("remote merge-back");
        assert!(merge_res.security_warnings.is_empty());
        assert_eq!(
            fs::read_to_string(remote_host.join("src/main.rs")).expect("read remote main"),
            "fn main() { println!(\"v2\"); }\n"
        );
        assert_eq!(
            fs::read_to_string(remote_host.join("src/added.rs")).expect("read remote added"),
            "pub fn added() {}\n"
        );
        assert!(!remote_host.join("obsolete.txt").exists());
        assert_eq!(
            fs::read_link(remote_host.join("src/keep_link.rs")).expect("read remote symlink"),
            Path::new("keep.rs")
        );
    }
}

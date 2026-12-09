//! Adversarial review and regression tests covering security, DAG LCA, Myers edge cases,
//! read-only directories, symlink chains, Git porcelain parsing, and concurrent GC safety.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;

use pumice_cas::{
    BranchMergeOutcome, BranchName, CasError, CheckoutOptions, CommitOptions, Compression,
    DriftPolicy, EntryMode, GitMergeMode, IngestOptions, MergeBackOptions, MergeOutcome,
    MergeStrategy, SyncOptions, UnifiedDiffOptions, WorkspaceStore, inspect_git_repo,
};
use tar::{Builder, EntryType, Header};

fn write_file(root: &Path, rel: &str, content: &[u8], mode: u32) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&path, content).expect("write file");
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir repo");
    run_git(dir, &["init", "-q", "-b", "main"]);
    write_file(dir, "README.md", b"# Repo\n", 0o644);
    write_file(dir, "obsolete.txt", b"old\n", 0o644);
    run_git(dir, &["add", "-A"]);
    run_git(
        dir,
        &[
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=tester@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_mode_deserialize_rejects_special_bits() {
        let suid_json = format!("{}", 0o4755u32);
        let parsed: Result<EntryMode, _> = serde_json::from_str(&suid_json);
        assert!(
            parsed.is_err(),
            "deserializing setuid mode 0o4755 must fail, got {parsed:?}"
        );

        let ok: EntryMode = serde_json::from_str(&format!("{}", 0o755u32)).expect("valid mode");
        assert_eq!(ok.bits(), 0o755);
    }

    #[test]
    fn myers_diff_max_edit_distance_zero_does_not_panic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "a.txt", b"one\ntwo\nthree\n", 0o644);
        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("base");

        write_file(&ws, "a.txt", b"one\nTWO\nthree\nfour\n", 0o644);
        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("target");

        let diff = store.diff_trees(base.tree, target.tree).expect("diff");
        let opts = UnifiedDiffOptions {
            max_edit_distance: 0,
            ..UnifiedDiffOptions::default()
        };
        let patch = store
            .render_unified_diff(&diff, &opts)
            .expect("render with max_edit_distance=0");
        assert!(patch.contains("-two"), "patch={patch}");
        assert!(patch.contains("+TWO"), "patch={patch}");

        let line_opts = UnifiedDiffOptions {
            max_lines_per_file: 1,
            ..UnifiedDiffOptions::default()
        };
        let line_patch = store
            .render_unified_diff(&diff, &line_opts)
            .expect("render with max_lines_per_file=1");
        assert!(line_patch.contains("-one"), "line_patch={line_patch}");
        assert!(line_patch.contains("+four"), "line_patch={line_patch}");

        let size_opts = UnifiedDiffOptions {
            max_file_bytes: 4,
            ..UnifiedDiffOptions::default()
        };
        let size_patch = store
            .render_unified_diff(&diff, &size_opts)
            .expect("render with max_file_bytes=4");
        assert!(
            size_patch.contains("Binary files a/a.txt and b/a.txt differ"),
            "size_patch={size_patch}"
        );
    }

    #[test]
    fn checkout_and_sync_support_read_only_directories() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "ro/nested/deep.txt", b"deep v1\n", 0o644);
        write_file(&ws, "ro/child.txt", b"child v1\n", 0o644);
        fs::set_permissions(ws.join("ro/nested"), fs::Permissions::from_mode(0o555))
            .expect("chmod nested 0555");
        fs::set_permissions(ws.join("ro"), fs::Permissions::from_mode(0o555))
            .expect("chmod ro 0555");

        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("snapshot ro base");

        fs::set_permissions(ws.join("ro"), fs::Permissions::from_mode(0o755)).expect("chmod ro");
        fs::set_permissions(ws.join("ro/nested"), fs::Permissions::from_mode(0o755))
            .expect("chmod nested");

        let out = tmp.path().join("checkout");
        store
            .checkout_tree(base.tree, &out, &CheckoutOptions::default())
            .expect("checkout read-only dirs");
        assert_eq!(
            fs::read_to_string(out.join("ro/nested/deep.txt")).expect("read deep"),
            "deep v1\n"
        );
        let ro_mode = fs::symlink_metadata(out.join("ro"))
            .expect("stat ro")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ro_mode, 0o555, "ro dir mode should be preserved");

        write_file(&ws, "ro/child.txt", b"child v2\n", 0o644);
        write_file(&ws, "ro/added.txt", b"new in ro\n", 0o644);
        fs::remove_dir_all(ws.join("ro/nested")).expect("rm nested");
        fs::set_permissions(ws.join("ro"), fs::Permissions::from_mode(0o555)).expect("chmod ro");
        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("snapshot ro target");
        fs::set_permissions(ws.join("ro"), fs::Permissions::from_mode(0o755)).expect("restore ro");

        store
            .sync_directory_incremental(base.tree, target.tree, &out, &SyncOptions::default())
            .expect("incremental sync into read-only dir");

        assert_eq!(
            fs::read_to_string(out.join("ro/child.txt")).expect("read child v2"),
            "child v2\n"
        );
        assert_eq!(
            fs::read_to_string(out.join("ro/added.txt")).expect("read added"),
            "new in ro\n"
        );
        assert!(!out.join("ro/nested").exists());
        let ro_mode_after = fs::symlink_metadata(out.join("ro"))
            .expect("stat ro after")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ro_mode_after, 0o555);

        fs::set_permissions(out.join("ro"), fs::Permissions::from_mode(0o755))
            .expect("cleanup chmod");
    }

    #[test]
    fn unified_diff_handles_non_exec_chmod_dir_to_file_and_symlinks_in_git_apply() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "mode_only.txt", b"same\n", 0o644);
        write_file(&ws, "dir_to_file/inside.txt", b"nested\n", 0o644);
        write_file(&ws, "file_to_dir", b"was file\n", 0o644);
        write_file(&ws, "target_a.txt", b"a\n", 0o644);
        write_file(&ws, "target_b.txt", b"b\n", 0o644);
        symlink("target_a.txt", ws.join("sym_mod")).expect("sym_mod");
        symlink("target_a.txt", ws.join("sym_del")).expect("sym_del");
        write_file(&ws, "del_empty.txt", b"", 0o644);

        let base = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("base");

        let apply_dir = tmp.path().join("apply");
        store
            .checkout_tree(base.tree, &apply_dir, &CheckoutOptions::default())
            .expect("checkout");
        run_git(&apply_dir, &["init", "-q"]);

        fs::set_permissions(ws.join("mode_only.txt"), fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");
        fs::remove_dir_all(ws.join("dir_to_file")).expect("rm dir_to_file");
        write_file(&ws, "dir_to_file", b"now a regular file\n", 0o644);
        fs::remove_file(ws.join("file_to_dir")).expect("rm file_to_dir");
        write_file(&ws, "file_to_dir/child.txt", b"now in dir\n", 0o644);
        fs::remove_file(ws.join("sym_mod")).expect("rm sym_mod");
        symlink("target_b.txt", ws.join("sym_mod")).expect("sym_mod v2");
        fs::remove_file(ws.join("sym_del")).expect("rm sym_del");
        symlink("target_b.txt", ws.join("sym_add")).expect("sym_add");
        fs::remove_file(ws.join("del_empty.txt")).expect("rm del_empty");
        write_file(&ws, "add_empty.txt", b"", 0o644);

        let target = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("target");
        let diff = store.diff_trees(base.tree, target.tree).expect("diff");
        let patch = store
            .render_unified_diff(&diff, &UnifiedDiffOptions::default())
            .expect("patch");

        assert!(
            !patch.contains("mode_only.txt"),
            "non-git-visible chmod should not emit empty diff header:\n{patch}"
        );

        let patch_file = tmp.path().join("edge.patch");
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

        let apply = Command::new("git")
            .arg("-C")
            .arg(&apply_dir)
            .arg("apply")
            .arg(&patch_file)
            .output()
            .expect("git apply");
        assert!(
            apply.status.success(),
            "git apply failed:\nstderr={}\npatch=\n{patch}",
            String::from_utf8_lossy(&apply.stderr)
        );
        assert_eq!(
            fs::read_to_string(apply_dir.join("dir_to_file")).expect("read dir_to_file"),
            "now a regular file\n"
        );
        assert_eq!(
            fs::read_link(apply_dir.join("sym_mod")).expect("read_link sym_mod"),
            Path::new("target_b.txt")
        );
    }

    #[test]
    fn checkout_supports_chained_and_dangling_in_workspace_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "target.txt", b"hello\n", 0o644);
        symlink("zz_link", ws.join("a_link")).expect("a_link");
        symlink("a_link", ws.join("m_link")).expect("m_link");
        symlink("target.txt", ws.join("zz_link")).expect("zz_link");
        symlink("missing_local.txt", ws.join("d_first")).expect("d_first");
        symlink("d_first", ws.join("d_second")).expect("d_second");

        let snap = store
            .snapshot_directory(&ws, &IngestOptions::default())
            .expect("snapshot valid chained symlinks");

        let dest = tmp.path().join("dest");
        store
            .checkout_tree(snap.tree, &dest, &CheckoutOptions::default())
            .expect("checkout must succeed for valid chained and dangling symlinks");

        assert_eq!(
            fs::read_to_string(dest.join("m_link")).expect("read through chain"),
            "hello\n"
        );
        assert_eq!(
            fs::read_link(dest.join("d_second")).expect("read dangling link"),
            Path::new("d_first")
        );
    }

    #[test]
    fn rejects_intermediate_git_traversal_in_symlink_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let mut b = Builder::new(Vec::new());
        let mut h = Header::new_gnu();
        h.set_size(0);
        h.set_mode(0o777);
        h.set_entry_type(EntryType::Symlink);
        b.append_link(&mut h, "sneaky", ".git/hooks/../..")
            .expect("append symlink");
        let raw = b.into_inner().expect("tar bytes");

        let err = store
            .ingest_tar(&raw, Compression::None, &IngestOptions::default())
            .unwrap_err();
        assert!(
            matches!(err, CasError::ProtectedPath(_)),
            "expected ProtectedPath for intermediate .git traversal, got {err}"
        );
    }

    #[test]
    fn ingest_tar_rejects_duplicate_and_conflicting_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let mut b = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_entry_type(EntryType::Regular);
        h1.set_mode(0o644);
        h1.set_size(3);
        b.append_data(&mut h1, "dup.txt", &b"one"[..])
            .expect("append first");

        let mut h2 = Header::new_gnu();
        h2.set_entry_type(EntryType::Regular);
        h2.set_mode(0o644);
        h2.set_size(3);
        b.append_data(&mut h2, "dup.txt", &b"two"[..])
            .expect("append duplicate");
        let raw = b.into_inner().expect("tar");

        let err = store
            .ingest_tar(&raw, Compression::None, &IngestOptions::default())
            .unwrap_err();
        assert!(
            matches!(err, CasError::UnsafePath(_)),
            "duplicate file path in untrusted tar must be rejected, got {err}"
        );
    }

    #[test]
    fn common_ancestor_returns_true_lca_in_shortcut_dag() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let empty = store.objects().empty_tree().expect("empty tree");

        let p = store
            .create_commit(empty, vec![], CommitOptions::new("P"))
            .expect("P");
        let q = store
            .create_commit(empty, vec![p], CommitOptions::new("Q"))
            .expect("Q");
        let c1 = store
            .create_commit(empty, vec![q], CommitOptions::new("C1"))
            .expect("C1");
        let c2 = store
            .create_commit(empty, vec![c1], CommitOptions::new("C2"))
            .expect("C2");
        let c3 = store
            .create_commit(empty, vec![c2], CommitOptions::new("C3"))
            .expect("C3");
        let a = store
            .create_commit(empty, vec![c3, p], CommitOptions::new("A"))
            .expect("A");

        let lca = store.common_ancestor(a, q).expect("lca");
        assert_eq!(
            lca,
            Some(q),
            "true DAG LCA of (A, Q) must be Q, not dominated ancestor P"
        );

        let ba = BranchName::parse("branch-a").expect("ba");
        let bb = BranchName::parse("branch-b").expect("bb");
        store.create_branch(&ba, a).expect("create a");
        store.create_branch(&bb, q).expect("create b");
        let outcome = store
            .merge_branches(
                &ba,
                &bb,
                MergeStrategy::FastForwardOrMerge,
                CommitOptions::new("noop"),
            )
            .expect("merge");
        assert_eq!(outcome, BranchMergeOutcome::AlreadyUpToDate { commit: a });
    }

    #[test]
    fn three_way_merge_preserves_custom_dir_mode_when_one_side_deletes_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let ws_base = tmp.path().join("base");
        let ws_ours = tmp.path().join("ours");
        let ws_theirs = tmp.path().join("theirs");

        write_file(&ws_base, "restricted/old.txt", b"old\n", 0o644);
        fs::set_permissions(
            ws_base.join("restricted"),
            fs::Permissions::from_mode(0o700),
        )
        .expect("chmod 0700");

        fs::create_dir_all(&ws_ours).expect("empty ours");

        write_file(&ws_theirs, "restricted/new.txt", b"new\n", 0o644);
        fs::set_permissions(
            ws_theirs.join("restricted"),
            fs::Permissions::from_mode(0o700),
        )
        .expect("chmod 0700");

        let b = store
            .snapshot_directory(&ws_base, &IngestOptions::default())
            .expect("base");
        let o = store
            .snapshot_directory(&ws_ours, &IngestOptions::default())
            .expect("ours");
        let t = store
            .snapshot_directory(&ws_theirs, &IngestOptions::default())
            .expect("theirs");

        match store.merge_trees(b.tree, o.tree, t.tree).expect("merge") {
            MergeOutcome::Clean { tree, .. } => {
                let flat = store.objects().flatten_tree(tree).expect("flatten");
                let dir_entry = flat
                    .get(&"restricted".parse().expect("path"))
                    .expect("restricted dir present");
                assert_eq!(
                    dir_entry,
                    &pumice_cas::FlatEntry::Dir {
                        mode: EntryMode::from_raw(0o700)
                    },
                    "directory mode 0o700 must be preserved instead of resetting to 0o755"
                );
            }
            other => panic!("expected Clean merge, got {other:?}"),
        }
    }

    #[test]
    fn inspect_git_repo_handles_staged_renames_accurately() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        run_git(&repo, &["mv", "obsolete.txt", "renamed.txt"]);
        let status = inspect_git_repo(&repo).expect("inspect rename");
        assert!(!status.is_clean);
        assert!(
            status.dirty_paths.contains(&"renamed.txt".to_owned()),
            "dirty_paths={:?}",
            status.dirty_paths
        );
        assert!(
            status.dirty_paths.contains(&"obsolete.txt".to_owned()),
            "rename original path must be preserved intact: {:?}",
            status.dirty_paths
        );
        assert!(
            !status.dirty_paths.iter().any(|p| p == "olete.txt"),
            "rename source path must not be sliced by 3 bytes: {:?}",
            status.dirty_paths
        );
    }

    #[test]
    fn git_new_branch_commit_ignores_gpgsign_and_works_on_detached_head() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        run_git(&repo, &["config", "commit.gpgsign", "true"]);
        run_git(&repo, &["config", "gpg.format", "openpgp"]);
        run_git(&repo, &["config", "gpg.program", "/bin/false"]);
        let head = run_git(&repo, &["rev-parse", "HEAD"]).trim().to_owned();
        run_git(&repo, &["checkout", "-q", "--detach", &head]);

        let cas_main = BranchName::parse("main").expect("main");
        let snap = store
            .snapshot_git_repo(&repo, &cas_main, CommitOptions::new("detached snap"))
            .expect("snapshot detached repo");
        assert_eq!(snap.git_status.branch, None);

        let agent_dir = tmp.path().join("agent");
        store
            .checkout_tree(
                snap.commit.snapshot.tree,
                &agent_dir,
                &CheckoutOptions::default(),
            )
            .expect("checkout");
        write_file(&agent_dir, "README.md", b"# Updated\n", 0o644);
        let target = store
            .snapshot_directory(&agent_dir, &IngestOptions::default())
            .expect("target");

        let head_err = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                target.tree,
                &repo,
                GitMergeMode::NewBranchCommit {
                    branch_name: BranchName::parse("HEAD").expect("HEAD parses"),
                    base_rev: None,
                    commit_message: "ambiguous".to_owned(),
                    author_name: "Pumice".to_owned(),
                    author_email: "pumice@local".to_owned(),
                },
                &MergeBackOptions::default(),
            )
            .unwrap_err();
        assert!(
            matches!(head_err, CasError::InvalidBranchName(_)),
            "expected InvalidBranchName for HEAD, got {head_err}"
        );

        let res = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                target.tree,
                &repo,
                GitMergeMode::NewBranchCommit {
                    branch_name: BranchName::parse("pumice/no-gpg").expect("branch"),
                    base_rev: None,
                    commit_message: "feat: no gpg hang".to_owned(),
                    author_name: "Pumice".to_owned(),
                    author_email: "pumice@local".to_owned(),
                },
                &MergeBackOptions::default(),
            )
            .expect("NewBranchCommit must succeed even when commit.gpgsign=true");
        assert!(res.applied);
        assert!(res.commit_oid.is_some());
    }

    #[test]
    fn merge_back_overwrite_replaces_host_type_drift() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let base_dir = tmp.path().join("base");
        fs::create_dir_all(&base_dir).expect("mkdir base");
        let base = store
            .snapshot_directory(&base_dir, &IngestOptions::default())
            .expect("empty base");

        let target_dir = tmp.path().join("target");
        write_file(&target_dir, "item", b"target file\n", 0o644);
        write_file(&target_dir, "sym_item", b"now regular\n", 0o644);
        let target = store
            .snapshot_directory(&target_dir, &IngestOptions::default())
            .expect("target");

        let host_dir = tmp.path().join("host");
        write_file(&host_dir, "item/local.txt", b"host dir\n", 0o644);
        write_file(&host_dir, "real.txt", b"untouched\n", 0o644);
        symlink("real.txt", host_dir.join("sym_item")).expect("host symlink");

        let opts = MergeBackOptions {
            drift_policy: DriftPolicy::Overwrite,
            ..MergeBackOptions::default()
        };
        store
            .merge_back_to_directory(base.tree, target.tree, &host_dir, &opts)
            .expect("Overwrite must replace drifted host dir and symlink cleanly");

        assert_eq!(
            fs::read_to_string(host_dir.join("item")).expect("read item"),
            "target file\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("sym_item")).expect("read sym_item"),
            "now regular\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("real.txt")).expect("read real.txt"),
            "untouched\n",
            "symlink target must never be overwritten"
        );
    }

    #[test]
    fn concurrent_commits_and_gc_preserve_all_branch_objects() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(WorkspaceStore::open(tmp.path().join("cas")).expect("open store"));
        let barrier = Arc::new(Barrier::new(6));

        let mut handles = Vec::new();
        for worker in 0..4usize {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let work_dir = tmp.path().join(format!("ws-{worker}"));
            handles.push(thread::spawn(move || {
                let branch = BranchName::parse(&format!("worker/{worker}")).expect("branch");
                barrier.wait();
                for iter in 0..20usize {
                    write_file(
                        &work_dir,
                        "data.txt",
                        format!("worker-{worker}-iter-{iter}\n").as_bytes(),
                        0o644,
                    );
                    let res = store
                        .commit_directory(
                            &branch,
                            &work_dir,
                            &IngestOptions::default(),
                            CommitOptions::new(format!("w{worker}-{iter}")),
                        )
                        .expect("commit_directory during concurrent gc");
                    let flat = store
                        .objects()
                        .flatten_tree(res.snapshot.tree)
                        .expect("flatten committed tree");
                    let entry = flat.get(&"data.txt".parse().expect("path")).expect("data");
                    let digest = entry.file_digest().expect("file digest");
                    let bytes = store
                        .objects()
                        .get_blob(digest)
                        .expect("blob must not be pruned by concurrent gc");
                    assert_eq!(bytes, format!("worker-{worker}-iter-{iter}\n").as_bytes());
                }
            }));
        }

        for _ in 0..2usize {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..25usize {
                    let _ = store.gc(&[], &[]).expect("concurrent gc");
                }
            }));
        }

        for handle in handles {
            handle.join().expect("worker thread panicked");
        }

        let branches = store.list_branches().expect("list branches");
        assert_eq!(branches.len(), 4);
        for b in branches {
            let commit = store.get_commit(b.head).expect("get head commit");
            let flat = store
                .objects()
                .flatten_tree(commit.tree)
                .expect("flatten head tree");
            for entry in flat.values() {
                if let Some(d) = entry.file_digest() {
                    let _ = store.objects().get_blob(d).expect("blob intact");
                }
            }
        }
    }

    #[test]
    fn concurrent_create_branch_is_atomic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(WorkspaceStore::open(tmp.path().join("cas")).expect("open store"));
        let empty = store.objects().empty_tree().expect("empty tree");
        let c0 = store
            .create_commit(empty, vec![], CommitOptions::new("init"))
            .expect("commit");

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8usize {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let branch = BranchName::parse("race/same-branch").expect("branch");
                barrier.wait();
                store.create_branch(&branch, c0)
            }));
        }

        let mut ok_count = 0usize;
        let mut exists_count = 0usize;
        for h in handles {
            match h.join().expect("thread join") {
                Ok(()) => ok_count += 1,
                Err(CasError::BranchExists(_)) => exists_count += 1,
                Err(other) => panic!("unexpected error from concurrent create_branch: {other}"),
            }
        }
        assert_eq!(ok_count, 1, "exactly one racer must create the branch");
        assert_eq!(
            exists_count, 7,
            "all other racers must observe BranchExists"
        );
    }
}

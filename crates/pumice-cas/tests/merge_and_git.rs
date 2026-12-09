//! Integration tests for 3-way CAS tree/branch merging, host drift protection, and real Git merge-back.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use pumice_cas::{
    AllowDirtyWorktree, BranchMergeOutcome, BranchName, CasError, CommitOptions, DriftPolicy,
    DriftReason, GitMergeMode, IngestOptions, MergeBackOptions, MergeConflictKind, MergeOutcome,
    MergeStrategy, WorkspaceStore, inspect_git_repo,
};

fn write_file(root: &Path, rel: &str, content: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&path, content).expect("write file");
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
    write_file(dir, "README.md", b"# Pumice Test Repo\n");
    write_file(
        dir,
        "src/app.rs",
        b"fn main() {\n    println!(\"v1\");\n}\n",
    );
    write_file(dir, "obsolete.txt", b"old file\n");
    run_git(dir, &["add", "-A"]);
    run_git(
        dir,
        &[
            "-c",
            "user.name=Tester",
            "-c",
            "user.email=tester@example.com",
            "commit",
            "-q",
            "-m",
            "initial commit",
        ],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_way_branch_merge_clean_and_conflict_modes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let ws = tmp.path().join("ws");

        write_file(&ws, "base.txt", b"base\n");
        write_file(&ws, "shared.txt", b"initial\n");
        let main_b = BranchName::parse("main").expect("main");
        let agent_a = BranchName::parse("agent/a").expect("agent/a");
        let agent_b = BranchName::parse("agent/b").expect("agent/b");

        let c0 = store
            .commit_directory(
                &main_b,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("base"),
            )
            .expect("commit base");
        store.fork_branch(&main_b, &agent_a).expect("fork a");
        store.fork_branch(&main_b, &agent_b).expect("fork b");

        write_file(&ws, "a.txt", b"from a\n");
        let ca = store
            .commit_directory(
                &agent_a,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("add a"),
            )
            .expect("commit a");

        fs::remove_file(ws.join("a.txt")).expect("rm a");
        write_file(&ws, "b.txt", b"from b\n");
        let _cb = store
            .commit_directory(
                &agent_b,
                &ws,
                &IngestOptions::default(),
                CommitOptions::new("add b"),
            )
            .expect("commit b");

        let ff = store
            .merge_branches(
                &main_b,
                &agent_a,
                MergeStrategy::FastForwardOrMerge,
                CommitOptions::new("ff"),
            )
            .expect("ff merge");
        assert_eq!(ff, BranchMergeOutcome::FastForwarded { commit: ca.commit });

        let merged = store
            .merge_branches(
                &main_b,
                &agent_b,
                MergeStrategy::FastForwardOrMerge,
                CommitOptions::new("merge agent/b"),
            )
            .expect("3-way merge");
        let merge_commit_id = match merged {
            BranchMergeOutcome::Merged { commit, tree, .. } => {
                let flat = store.objects().flatten_tree(tree).expect("flatten merged");
                assert!(flat.contains_key(&"a.txt".parse().expect("path")));
                assert!(flat.contains_key(&"b.txt".parse().expect("path")));
                assert!(flat.contains_key(&"base.txt".parse().expect("path")));
                commit
            }
            other => panic!("expected Merged, got {other:?}"),
        };
        let merge_commit = store.get_commit(merge_commit_id).expect("get merge commit");
        assert_eq!(merge_commit.parents.len(), 2);

        let ws_base = tmp.path().join("ws_base_conflict");
        let ws_ours = tmp.path().join("ws_ours");
        let ws_theirs = tmp.path().join("ws_theirs");

        write_file(&ws_base, "base.txt", b"base\n");
        write_file(&ws_base, "shared.txt", b"initial\n");
        write_file(&ws_base, "dir_vs_file/old.rs", b"old\n");
        write_file(&ws_base, "mod_del.txt", b"stay or go\n");

        write_file(&ws_ours, "base.txt", b"base\n");
        write_file(&ws_ours, "shared.txt", b"ours edit\n");
        write_file(&ws_ours, "dir_vs_file", b"now a regular file\n");
        write_file(&ws_ours, "pkg", b"file at pkg\n");
        write_file(&ws_ours, "mod_del.txt", b"ours kept and edited\n");

        write_file(&ws_theirs, "base.txt", b"base\n");
        write_file(&ws_theirs, "shared.txt", b"theirs edit\n");
        write_file(&ws_theirs, "dir_vs_file/old.rs", b"old\n");
        write_file(&ws_theirs, "dir_vs_file/new.rs", b"new child\n");
        write_file(&ws_theirs, "pkg/mod.rs", b"nested module\n");

        let base_snap = store
            .snapshot_directory(&ws_base, &IngestOptions::default())
            .expect("base_conflict");
        let ours_snap = store
            .snapshot_directory(&ws_ours, &IngestOptions::default())
            .expect("ours");
        let theirs_snap = store
            .snapshot_directory(&ws_theirs, &IngestOptions::default())
            .expect("theirs");

        let outcome = store
            .merge_trees(base_snap.tree, ours_snap.tree, theirs_snap.tree)
            .expect("merge conflict check");
        match outcome {
            MergeOutcome::Conflict { conflicts } => {
                assert!(
                    conflicts.iter().any(|c| {
                        c.path.as_str() == "shared.txt" && c.kind == MergeConflictKind::ModifyModify
                    }),
                    "expected ModifyModify on shared.txt: {conflicts:?}"
                );
                assert!(
                    conflicts.iter().any(|c| {
                        c.path.as_str() == "mod_del.txt"
                            && c.kind == MergeConflictKind::ModifyDelete
                    }),
                    "expected ModifyDelete on mod_del.txt: {conflicts:?}"
                );
                assert!(
                    conflicts
                        .iter()
                        .any(|c| c.path.as_str() == "pkg" && c.kind == MergeConflictKind::AddAdd),
                    "expected AddAdd on pkg: {conflicts:?}"
                );
                assert!(
                    conflicts.iter().any(|c| {
                        c.path.as_str() == "dir_vs_file/new.rs"
                            && c.kind == MergeConflictKind::PathPrefixConflict
                    }),
                    "expected PathPrefixConflict on dir_vs_file/new.rs: {conflicts:?}"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }
        let _ = c0;
    }

    #[test]
    fn host_directory_merge_back_drift_detection_and_preservation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let host_dir = tmp.path().join("host");
        write_file(&host_dir, "agent.txt", b"original\n");
        write_file(&host_dir, "user.txt", b"user original\n");
        write_file(&host_dir, "shared.txt", b"shared original\n");

        let base = store
            .snapshot_directory(&host_dir, &IngestOptions::default())
            .expect("base snapshot");

        let agent_ws = tmp.path().join("agent_ws");
        write_file(&agent_ws, "agent.txt", b"agent updated\n");
        write_file(&agent_ws, "user.txt", b"user original\n");
        write_file(&agent_ws, "shared.txt", b"agent shared update\n");
        let target = store
            .snapshot_directory(&agent_ws, &IngestOptions::default())
            .expect("target snapshot");

        write_file(&host_dir, "user.txt", b"user local wip\n");
        write_file(&host_dir, "shared.txt", b"user conflicting edit\n");

        let plan = store
            .plan_merge_back(
                base.tree,
                target.tree,
                &host_dir,
                &MergeBackOptions::default(),
            )
            .expect("plan merge back");
        assert_eq!(plan.drift_conflicts.len(), 1);
        assert_eq!(plan.drift_conflicts[0].path.as_str(), "shared.txt");
        assert_eq!(plan.drift_conflicts[0].reason, DriftReason::ModifiedOnHost);
        assert_eq!(plan.non_conflicting_drift.len(), 1);
        assert_eq!(plan.non_conflicting_drift[0].path.as_str(), "user.txt");
        assert!(plan.patch.contains("+agent updated"));

        let err = store
            .merge_back_to_directory(
                base.tree,
                target.tree,
                &host_dir,
                &MergeBackOptions::default(),
            )
            .unwrap_err();
        assert!(
            matches!(err, CasError::HostDrift { ref conflicts } if conflicts.len() == 1),
            "err={err}"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("agent.txt")).expect("read agent.txt"),
            "original\n",
            "aborted merge-back must not partially write clean files"
        );

        write_file(&host_dir, "shared.txt", b"shared original\n");

        let strict_opts = MergeBackOptions {
            drift_policy: DriftPolicy::FailOnAnyDrift,
            ..MergeBackOptions::default()
        };
        let err = store
            .merge_back_to_directory(base.tree, target.tree, &host_dir, &strict_opts)
            .unwrap_err();
        assert!(matches!(err, CasError::HostDrift { .. }), "err={err}");

        let res = store
            .merge_back_to_directory(
                base.tree,
                target.tree,
                &host_dir,
                &MergeBackOptions::default(),
            )
            .expect("merge back");
        assert_eq!(res.sync.files_written, 2);
        assert_eq!(
            fs::read_to_string(host_dir.join("agent.txt")).expect("read agent"),
            "agent updated\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("shared.txt")).expect("read shared"),
            "agent shared update\n"
        );
        assert_eq!(
            fs::read_to_string(host_dir.join("user.txt")).expect("read user"),
            "user local wip\n",
            "non-conflicting user edit must be preserved"
        );
    }

    #[test]
    fn atomic_git_merge_back_new_branch_and_working_tree_modes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        let cas_main = BranchName::parse("main").expect("main");
        let snap = store
            .snapshot_git_repo(&repo, &cas_main, CommitOptions::new("snapshot main"))
            .expect("snapshot git repo");
        assert_eq!(snap.git_status.branch.as_deref(), Some("main"));
        assert!(snap.git_status.is_clean);
        let recorded = store
            .get_commit(snap.commit.commit)
            .expect("load cas commit");
        assert_eq!(
            recorded.metadata.get("git_head").map(String::as_str),
            Some(snap.git_status.head_oid.as_str())
        );

        let agent_dir = tmp.path().join("agent_run");
        store
            .checkout_tree(
                snap.commit.snapshot.tree,
                &agent_dir,
                &pumice_cas::CheckoutOptions::default(),
            )
            .expect("checkout agent_dir");
        write_file(
            &agent_dir,
            "src/app.rs",
            b"fn main() {\n    println!(\"v2 from agent\");\n}\n",
        );
        fs::remove_file(agent_dir.join("obsolete.txt")).expect("rm obsolete");
        write_file(&agent_dir, "scripts/check.sh", b"#!/bin/sh\nexit 0\n");
        fs::set_permissions(
            agent_dir.join("scripts/check.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("chmod script");

        let agent_branch = BranchName::parse("agent/fix-1").expect("agent branch");
        let agent_commit = store
            .commit_directory(
                &agent_branch,
                &agent_dir,
                &IngestOptions::default(),
                CommitOptions::new("agent fix"),
            )
            .expect("commit agent");

        write_file(&repo, "user_uncommitted.txt", b"do not touch me\n");
        let status_before = inspect_git_repo(&repo).expect("inspect before");
        assert!(!status_before.is_clean);

        let review_branch = BranchName::parse("pumice/agent-fix-1").expect("git branch");
        let git_res = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                agent_commit.snapshot.tree,
                &repo,
                GitMergeMode::NewBranchCommit {
                    branch_name: review_branch.clone(),
                    base_rev: Some(snap.git_status.head_oid.clone()),
                    commit_message: "feat: apply agent fix".to_owned(),
                    author_name: "Pumice Agent".to_owned(),
                    author_email: "agent@pumice.local".to_owned(),
                },
                &MergeBackOptions::default(),
            )
            .expect("merge back to new git branch");

        assert!(git_res.applied);
        assert_eq!(git_res.branch.as_deref(), Some("pumice/agent-fix-1"));
        assert!(git_res.commit_oid.is_some());
        assert!(git_res.patch.contains("+    println!(\"v2 from agent\");"));

        assert_eq!(
            fs::read_to_string(repo.join("src/app.rs")).expect("read main app.rs"),
            "fn main() {\n    println!(\"v1\");\n}\n"
        );
        assert_eq!(
            fs::read_to_string(repo.join("user_uncommitted.txt")).expect("read wip"),
            "do not touch me\n"
        );
        assert_eq!(
            run_git(&repo, &["rev-parse", "HEAD"]).trim(),
            snap.git_status.head_oid
        );

        let wt_list = run_git(&repo, &["worktree", "list", "--porcelain"]);
        assert_eq!(
            wt_list.matches("worktree ").count(),
            1,
            "expected temp worktree cleaned up:\n{wt_list}"
        );

        let diff_names = run_git(
            &repo,
            &["diff", "--name-status", "main..pumice/agent-fix-1"],
        );
        assert!(diff_names.contains("D\tobsolete.txt"), "diff={diff_names}");
        assert!(
            diff_names.contains("A\tscripts/check.sh"),
            "diff={diff_names}"
        );
        assert!(diff_names.contains("M\tsrc/app.rs"), "diff={diff_names}");

        let dup_err = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                agent_commit.snapshot.tree,
                &repo,
                GitMergeMode::NewBranchCommit {
                    branch_name: review_branch,
                    base_rev: None,
                    commit_message: "duplicate".to_owned(),
                    author_name: "Pumice".to_owned(),
                    author_email: "pumice@local".to_owned(),
                },
                &MergeBackOptions::default(),
            )
            .unwrap_err();
        assert!(
            matches!(dup_err, CasError::BranchExists(_)),
            "err={dup_err}"
        );

        let dirty_err = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                agent_commit.snapshot.tree,
                &repo,
                GitMergeMode::WorkingTree {
                    allow_dirty: AllowDirtyWorktree::No,
                },
                &MergeBackOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(dirty_err, CasError::Git { .. }), "err={dirty_err}");

        fs::remove_file(repo.join("user_uncommitted.txt")).expect("remove wip");
        let wt_res = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                agent_commit.snapshot.tree,
                &repo,
                GitMergeMode::WorkingTree {
                    allow_dirty: AllowDirtyWorktree::No,
                },
                &MergeBackOptions::default(),
            )
            .expect("working tree merge back");
        assert!(wt_res.applied);
        assert!(wt_res.commit_oid.is_none());
        assert!(!repo.join("obsolete.txt").exists());
        assert_eq!(
            fs::read_to_string(repo.join("src/app.rs")).expect("read updated app.rs"),
            "fn main() {\n    println!(\"v2 from agent\");\n}\n"
        );
        let wt_status = inspect_git_repo(&repo).expect("inspect after");
        assert!(!wt_status.is_clean);
    }

    #[test]
    fn git_new_branch_commit_rolls_back_atomically_on_drift_error() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        let cas_main = BranchName::parse("main").expect("main");
        let snap = store
            .snapshot_git_repo(&repo, &cas_main, CommitOptions::new("base"))
            .expect("snapshot");

        write_file(
            &repo,
            "src/app.rs",
            b"fn main() {\n    println!(\"host advanced\");\n}\n",
        );
        run_git(&repo, &["add", "-A"]);
        run_git(
            &repo,
            &[
                "-c",
                "user.name=Host",
                "-c",
                "user.email=host@example.com",
                "commit",
                "-q",
                "-m",
                "host commit",
            ],
        );

        let agent_dir = tmp.path().join("agent");
        store
            .checkout_tree(
                snap.commit.snapshot.tree,
                &agent_dir,
                &pumice_cas::CheckoutOptions::default(),
            )
            .expect("checkout");
        write_file(
            &agent_dir,
            "src/app.rs",
            b"fn main() {\n    println!(\"agent edit\");\n}\n",
        );
        let agent_snap = store
            .snapshot_directory(&agent_dir, &IngestOptions::default())
            .expect("agent snap");

        let aborted_branch = BranchName::parse("pumice/aborted-branch").expect("branch");
        let err = store
            .merge_back_to_git(
                snap.commit.snapshot.tree,
                agent_snap.tree,
                &repo,
                GitMergeMode::NewBranchCommit {
                    branch_name: aborted_branch,
                    base_rev: None,
                    commit_message: "should rollback".to_owned(),
                    author_name: "Pumice".to_owned(),
                    author_email: "pumice@local".to_owned(),
                },
                &MergeBackOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(err, CasError::HostDrift { .. }), "err={err}");

        let branches = run_git(&repo, &["branch", "--list", "pumice/aborted-branch"]);
        assert!(
            branches.trim().is_empty(),
            "aborted branch should have been rolled back: {branches}"
        );
        let wt_list = run_git(&repo, &["worktree", "list", "--porcelain"]);
        assert_eq!(
            wt_list.matches("worktree ").count(),
            1,
            "temp worktree should have been cleaned up:\n{wt_list}"
        );
    }
}

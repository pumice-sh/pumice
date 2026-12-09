use std::fs;
use std::process::Command as StdCommand;

use pumice_cas::{BranchName, CasError, CommitOptions, GitDirPolicy, IngestOptions, RelPath};
use pumice_proto::v1::{
    DiffWorkspaceRequest, ForkWorkspaceBranchRequest, MergeBackWorkspaceRequest,
    SnapshotWorkspaceRequest, WorkspaceConfig, WorkspaceGitMergeMode,
};
use tempfile::TempDir;

use super::sandbox_sync::{MAX_DELETE_PATHS_PER_BATCH, chunk_remove_paths};
use super::*;

#[tokio::test]
async fn snapshot_fork_diff_delta_and_drift_checked_merge_back_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let store_dir = tmp.path().join("cas");
    let host_dir = tmp.path().join("repo");
    fs::create_dir_all(&host_dir).unwrap();
    fs::write(host_dir.join("hello.txt"), "hello v1\n").unwrap();
    fs::write(host_dir.join("keep.txt"), "unchanged\n").unwrap();

    let mgr = WorkspaceCasManager::open(&store_dir).unwrap();

    let snap = mgr
        .snapshot_workspace(SnapshotWorkspaceRequest {
            host_path: host_dir.to_string_lossy().into_owned(),
            branch: "main".to_string(),
            message: "initial".to_string(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(snap.branch, "main");
    assert_eq!(snap.file_count, 2);

    let forked = mgr
        .fork_branch(ForkWorkspaceBranchRequest {
            source_branch: "main".to_string(),
            new_branch: "agent/edit-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(forked.branch.unwrap().name, "agent/edit-1");

    let push1 = mgr
        .prepare_push_to_sandbox("sb-1", "agent/edit-1", "/workspace", false, None)
        .await
        .unwrap();
    assert!(!push1.incremental);
    assert_eq!(push1.written_entries, 2);
    mgr.record_push_complete("sb-1", &push1).unwrap();

    let mut tar_buf = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::default());
        let mut builder = tar::Builder::new(gz);
        for (name, data) in [
            ("hello.txt", b"hello v2 from sandbox\n".as_slice()),
            ("keep.txt", b"unchanged\n".as_slice()),
            ("new.txt", b"added\n".as_slice()),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, name, data).unwrap();
        }
        let gz = builder.into_inner().unwrap();
        gz.finish().unwrap();
    }
    let (pulled, _) = mgr
        .commit_pulled_tar(
            "sb-1",
            "agent/edit-1",
            "/workspace",
            tar_buf,
            "agent edits".to_string(),
            String::new(),
        )
        .await
        .unwrap();
    assert_eq!(pulled.file_count, 3);
    let diff_stats = pulled.diff_from_parent.unwrap();
    assert_eq!(diff_stats.added, 1);
    assert_eq!(diff_stats.modified, 1);

    let diff = mgr
        .diff_workspace(DiffWorkspaceRequest {
            base_ref: "main".to_string(),
            target_ref: "agent/edit-1".to_string(),
            include_patch: true,
            context_lines: 3,
        })
        .await
        .unwrap();
    assert!(diff.unified_patch.contains("-hello v1"));
    assert!(diff.unified_patch.contains("+hello v2 from sandbox"));

    let push2 = mgr
        .prepare_push_to_sandbox("sb-1", "main", "/workspace", false, None)
        .await
        .unwrap();
    assert!(push2.incremental);
    assert_eq!(push2.unchanged_entries, 1);
    assert_eq!(push2.deletes.len(), 1);
    assert_eq!(push2.deletes[0].as_str(), "new.txt");

    fs::write(host_dir.join("hello.txt"), "host conflicting edit\n").unwrap();
    let dry = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "main".to_string(),
            target_ref: "agent/edit-1".to_string(),
            host_dir: host_dir.to_string_lossy().into_owned(),
            dry_run: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert!(!dry.applied);
    assert_eq!(dry.conflicting_drift.len(), 1);
    assert_eq!(dry.conflicting_drift[0].path, "hello.txt");

    let blocked = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "main".to_string(),
            target_ref: "agent/edit-1".to_string(),
            host_dir: host_dir.to_string_lossy().into_owned(),
            dry_run: false,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(blocked, SandboxError::FailedPrecondition(_)));

    fs::write(host_dir.join("hello.txt"), "hello v1\n").unwrap();
    fs::write(host_dir.join("host_note.txt"), "keep me\n").unwrap();
    let merged = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "main".to_string(),
            target_ref: "agent/edit-1".to_string(),
            host_dir: host_dir.to_string_lossy().into_owned(),
            dry_run: false,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(merged.applied);
    assert_eq!(
        fs::read_to_string(host_dir.join("hello.txt")).unwrap(),
        "hello v2 from sandbox\n"
    );
    assert_eq!(
        fs::read_to_string(host_dir.join("new.txt")).unwrap(),
        "added\n"
    );
    assert_eq!(
        fs::read_to_string(host_dir.join("host_note.txt")).unwrap(),
        "keep me\n"
    );
}

#[test]
fn rejects_root_or_traversal_guest_workspace_paths() {
    assert!(matches!(
        normalize_workspace_guest_path("/"),
        Err(SandboxError::InvalidArgument(_))
    ));
    assert!(matches!(
        normalize_workspace_guest_path("/workspace/../etc"),
        Err(SandboxError::InvalidArgument(_))
    ));
    assert!(matches!(
        normalize_workspace_guest_path("relative/path"),
        Err(SandboxError::InvalidArgument(_))
    ));
    assert_eq!(
        normalize_workspace_guest_path("").unwrap(),
        DEFAULT_WORKSPACE_GUEST_PATH
    );
    assert_eq!(
        normalize_workspace_guest_path("/workspace/").unwrap(),
        "/workspace"
    );
}

#[test]
fn rejects_orphaned_workspace_config_fields() {
    let tmp = TempDir::new().unwrap();
    let mgr = WorkspaceCasManager::open(tmp.path().join("cas")).unwrap();

    assert!(
        mgr.validate_workspace_config(&WorkspaceConfig::default())
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        mgr.validate_workspace_config(&WorkspaceConfig {
            mount_path: "/repo".to_string(),
            ..Default::default()
        }),
        Err(SandboxError::InvalidArgument(_))
    ));
    assert!(matches!(
        mgr.validate_workspace_config(&WorkspaceConfig {
            git_repo: true,
            ..Default::default()
        }),
        Err(SandboxError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn pre_remove_paths_handles_type_changes_full_sync_and_batch_chunking() {
    let tmp = TempDir::new().unwrap();
    let mgr = WorkspaceCasManager::open(tmp.path().join("cas")).unwrap();

    let dir_v1 = tmp.path().join("v1");
    fs::create_dir_all(dir_v1.join("swap_dir")).unwrap();
    fs::write(dir_v1.join("swap_dir/inner.txt"), "inside dir\n").unwrap();
    fs::write(dir_v1.join("swap_file"), "was a file\n").unwrap();
    fs::write(dir_v1.join("removed.txt"), "delete me\n").unwrap();

    mgr.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: dir_v1.to_string_lossy().into_owned(),
        branch: "v1".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();

    let dir_v2 = tmp.path().join("v2");
    fs::create_dir_all(dir_v2.join("swap_file")).unwrap();
    fs::write(dir_v2.join("swap_file/nested.txt"), "now a dir\n").unwrap();
    fs::write(dir_v2.join("swap_dir"), "now a file\n").unwrap();

    mgr.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: dir_v2.to_string_lossy().into_owned(),
        branch: "v2".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();

    let push1 = mgr
        .prepare_push_to_sandbox("sb-tc", "v1", "/workspace", false, None)
        .await
        .unwrap();
    assert!(!push1.incremental);
    assert!(push1.pre_remove_paths.is_empty());
    mgr.record_push_complete("sb-tc", &push1).unwrap();

    let push2 = mgr
        .prepare_push_to_sandbox("sb-tc", "v2", "/workspace", false, None)
        .await
        .unwrap();
    assert!(push2.incremental);
    let pre_strs: Vec<&str> = push2.pre_remove_paths.iter().map(RelPath::as_str).collect();
    assert!(
        pre_strs.contains(&"removed.txt"),
        "pre_remove: {pre_strs:?}"
    );
    assert!(pre_strs.contains(&"swap_dir"), "pre_remove: {pre_strs:?}");
    assert!(pre_strs.contains(&"swap_file"), "pre_remove: {pre_strs:?}");
    assert!(
        pre_strs.contains(&"swap_dir/inner.txt"),
        "pre_remove: {pre_strs:?}"
    );

    let full_push = mgr
        .prepare_push_to_sandbox("sb-tc", "v2", "/workspace", true, None)
        .await
        .unwrap();
    assert!(!full_push.incremental);
    let full_pre: Vec<&str> = full_push
        .pre_remove_paths
        .iter()
        .map(RelPath::as_str)
        .collect();
    assert!(full_pre.contains(&"removed.txt"), "full_pre: {full_pre:?}");
    assert!(full_pre.contains(&"swap_dir"), "full_pre: {full_pre:?}");
    assert!(full_pre.contains(&"swap_file"), "full_pre: {full_pre:?}");

    let push_second_mount = mgr
        .prepare_push_to_sandbox("sb-tc", "v2", "/workspace-b", false, None)
        .await
        .unwrap();
    mgr.record_push_complete("sb-tc", &push_second_mount)
        .unwrap();
    let latest = mgr.get_sandbox_info("sb-tc").unwrap();
    assert_eq!(latest.mount_path, "/workspace-b");
    assert_eq!(latest.branch, "v2");

    let many: Vec<RelPath> = (0..300)
        .map(|i| RelPath::parse(&format!("dir/file-{i:04}.txt")).unwrap())
        .collect();
    let batches = chunk_remove_paths("/workspace", &many);
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0].len(), 3 + MAX_DELETE_PATHS_PER_BATCH);
    assert_eq!(batches[1].len(), 3 + MAX_DELETE_PATHS_PER_BATCH);
    assert_eq!(batches[2].len(), 3 + (300 - 2 * MAX_DELETE_PATHS_PER_BATCH));
    for batch in &batches {
        assert_eq!(&batch[..3], &["/bin/rm", "-rf", "--"]);
    }
}

#[tokio::test]
async fn git_merge_back_dry_run_enforces_dirty_and_branch_preconditions() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("git-repo");
    fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let out = StdCommand::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Tester"]);
    git(&["config", "user.email", "tester@example.com"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "init"]);

    let mgr = WorkspaceCasManager::open(tmp.path().join("cas")).unwrap();
    mgr.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: repo.to_string_lossy().into_owned(),
        branch: "base".to_string(),
        git_repo: true,
        ..Default::default()
    })
    .await
    .unwrap();

    let edited = tmp.path().join("edited");
    fs::create_dir_all(&edited).unwrap();
    fs::write(edited.join("a.txt"), "v2\n").unwrap();
    mgr.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: edited.to_string_lossy().into_owned(),
        branch: "agent".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();

    let exists_err = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "base".to_string(),
            target_ref: "agent".to_string(),
            host_dir: repo.to_string_lossy().into_owned(),
            dry_run: true,
            git_mode: WorkspaceGitMergeMode::NewBranch as i32,
            git_branch: "main".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(exists_err, SandboxError::FailedPrecondition(_)));

    let head_err = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "base".to_string(),
            target_ref: "agent".to_string(),
            host_dir: repo.to_string_lossy().into_owned(),
            dry_run: true,
            git_mode: WorkspaceGitMergeMode::NewBranch as i32,
            git_branch: "HEAD".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(head_err, SandboxError::InvalidArgument(_)));

    let bad_rev_err = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "base".to_string(),
            target_ref: "agent".to_string(),
            host_dir: repo.to_string_lossy().into_owned(),
            dry_run: true,
            git_mode: WorkspaceGitMergeMode::NewBranch as i32,
            git_branch: "pumice/new-branch".to_string(),
            git_base_rev: "--bad-flag".to_string(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(bad_rev_err, SandboxError::InvalidArgument(_)));

    fs::write(repo.join("untracked.txt"), "dirty\n").unwrap();
    let dirty_err = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "base".to_string(),
            target_ref: "agent".to_string(),
            host_dir: repo.to_string_lossy().into_owned(),
            dry_run: true,
            git_mode: WorkspaceGitMergeMode::WorkingTree as i32,
            git_allow_dirty: false,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert!(matches!(dirty_err, SandboxError::FailedPrecondition(_)));

    let allowed = mgr
        .merge_back(MergeBackWorkspaceRequest {
            base_ref: "base".to_string(),
            target_ref: "agent".to_string(),
            host_dir: repo.to_string_lossy().into_owned(),
            dry_run: true,
            git_mode: WorkspaceGitMergeMode::WorkingTree as i32,
            git_allow_dirty: true,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(allowed.dry_run);
    assert!(!allowed.applied);
}

#[tokio::test]
async fn git_merge_back_new_branch_dry_run_rejects_dot_git_paths() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("git-repo");
    fs::create_dir_all(&repo).unwrap();

    let git = |args: &[&str]| {
        let out = StdCommand::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Tester"]);
    git(&["config", "user.email", "tester@example.com"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "init"]);

    let mgr = WorkspaceCasManager::open(tmp.path().join("cas")).unwrap();
    mgr.snapshot_workspace(SnapshotWorkspaceRequest {
        host_path: repo.to_string_lossy().into_owned(),
        branch: "base".to_string(),
        git_repo: true,
        ..Default::default()
    })
    .await
    .unwrap();

    let allow_git_ingest = IngestOptions {
        git_dir_policy: GitDirPolicy::Allow,
        ..IngestOptions::default()
    };

    let poison_root = tmp.path().join("poison-root-git");
    fs::create_dir_all(poison_root.join(".git/hooks")).unwrap();
    fs::write(poison_root.join("a.txt"), "v2\n").unwrap();
    fs::write(
        poison_root.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho pwn\n",
    )
    .unwrap();
    mgr.store()
        .commit_directory(
            &BranchName::parse("poison-root").unwrap(),
            &poison_root,
            &allow_git_ingest,
            CommitOptions::new("poison root"),
        )
        .unwrap();

    let poison_nested = tmp.path().join("poison-nested-git");
    fs::create_dir_all(poison_nested.join("sub/.GIT")).unwrap();
    fs::write(poison_nested.join("a.txt"), "v2\n").unwrap();
    fs::write(poison_nested.join("sub/.GIT/config"), "[core]\n").unwrap();
    mgr.store()
        .commit_directory(
            &BranchName::parse("poison-nested").unwrap(),
            &poison_nested,
            &allow_git_ingest,
            CommitOptions::new("poison nested"),
        )
        .unwrap();

    for (target_ref, expected_branch, expected_path) in [
        ("poison-root", "pumice/poison-root", ".git"),
        ("poison-nested", "pumice/poison-nested", "sub/.GIT"),
    ] {
        let err = mgr
            .merge_back_detailed(
                MergeBackWorkspaceRequest {
                    base_ref: "base".to_string(),
                    target_ref: target_ref.to_string(),
                    host_dir: repo.to_string_lossy().into_owned(),
                    dry_run: true,
                    git_mode: WorkspaceGitMergeMode::NewBranch as i32,
                    git_branch: expected_branch.to_string(),
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap_err();
        match err {
            MergeBackDetailedError::Cas(CasError::UnsafeMergePath { path, .. }) => {
                assert!(
                    path.as_str().contains(expected_path),
                    "unexpected unsafe path: {}",
                    path.as_str()
                );
            }
            other => panic!("expected CasError::UnsafeMergePath, got {other:?}"),
        }

        let rpc_err = mgr
            .merge_back(MergeBackWorkspaceRequest {
                base_ref: "base".to_string(),
                target_ref: target_ref.to_string(),
                host_dir: repo.to_string_lossy().into_owned(),
                dry_run: true,
                git_mode: WorkspaceGitMergeMode::NewBranch as i32,
                git_branch: expected_branch.to_string(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(rpc_err, SandboxError::InvalidArgument(_)));
    }
}

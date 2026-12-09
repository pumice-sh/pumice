//! Safe, atomic host Git repository snapshotting and reviewable merge-back.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::diff::TreeDiff;
use crate::error::{CasError, Result};
use crate::merge::MergeBackOptions;
use crate::store::{CommitOptions, CommitResult, IngestOptions, WorkspaceStore};
use crate::types::{BranchName, Digest, GitDirPolicy};

static WT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Observed status of a host Git repository worktree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRepoStatus {
    /// Canonical root path of the Git working tree.
    pub repo_root: PathBuf,
    /// Commit SHA currently at `HEAD`.
    pub head_oid: String,
    /// Checked-out branch name, or `None` if detached `HEAD`.
    pub branch: Option<String>,
    /// True when the worktree has no staged, unstaged, or untracked changes.
    pub is_clean: bool,
    /// Relative paths reported as dirty by `git status --porcelain=v1 -z`.
    pub dirty_paths: Vec<String>,
}

/// Summary returned after snapshotting a host Git repository into CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSnapshotResult {
    /// Observed Git repository metadata recorded into commit metadata.
    pub git_status: GitRepoStatus,
    /// CAS commit and tree snapshot details.
    pub commit: CommitResult,
}

/// Whether [`GitMergeMode::WorkingTree`] allows applying into a dirty host Git worktree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowDirtyWorktree {
    /// Refuse to touch a dirty Git working tree (safest default).
    #[default]
    No,
    /// Permit non-conflicting local changes, still failing on conflicting host drift.
    YesIfNoConflict,
}

/// Strategy for merging a CAS workspace delta back into a host Git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitMergeMode {
    /// Apply the validated delta directly into the host Git working tree for manual `git diff`
    /// review (never touches `.git/` and never auto-commits).
    WorkingTree {
        /// Policy for existing uncommitted changes in the host worktree.
        allow_dirty: AllowDirtyWorktree,
    },
    /// Create a brand-new reviewable Git branch inside an isolated temporary `git worktree`,
    /// apply the validated delta, commit cleanly, and remove the temporary worktree.
    ///
    /// Leaves the user's active checked-out working tree completely untouched and rolls back
    /// atomically on any error.
    NewBranchCommit {
        /// New Git branch name (fails if this branch already exists).
        branch_name: BranchName,
        /// Optional base Git revision (defaults to `HEAD`).
        base_rev: Option<String>,
        /// Commit message for the reviewable branch commit.
        commit_message: String,
        /// Git commit author name.
        author_name: String,
        /// Git commit author email.
        author_email: String,
    },
}

/// Summary returned after merging a CAS tree delta back into a host Git repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitMergeResult {
    /// Canonical host Git repository root.
    pub repo_root: PathBuf,
    /// Branch name created (in `NewBranchCommit`) or currently checked out (in `WorkingTree`).
    pub branch: Option<String>,
    /// Newly created Git commit SHA (populated in `NewBranchCommit` when changes were applied).
    pub commit_oid: Option<String>,
    /// True when at least one filesystem change was applied.
    pub applied: bool,
    /// Structured CAS diff between `base_tree` and `target_tree`.
    pub diff: TreeDiff,
    /// Reviewable Git-compatible unified patch.
    pub patch: String,
}

/// Inspect a host Git repository worktree at `repo_dir`.
///
/// # Errors
///
/// Returns [`CasError::Git`] if `repo_dir` is not inside a Git worktree or has no `HEAD` commit.
pub fn inspect_git_repo(repo_dir: impl AsRef<Path>) -> Result<GitRepoStatus> {
    let dir = repo_dir.as_ref();
    let top = run_git(dir, &["rev-parse", "--show-toplevel"])?;
    let repo_root = fs::canonicalize(top.trim())
        .map_err(|e| CasError::io(format!("canonicalize git root {}", top.trim()), e))?;

    let head_oid = run_git(&repo_root, &["rev-parse", "--verify", "HEAD"])?
        .trim()
        .to_owned();

    let branch = match run_git(&repo_root, &["symbolic-ref", "--short", "-q", "HEAD"]) {
        Ok(name) => {
            let trimmed = name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Err(_) => None,
    };

    let porcelain = run_git_raw(&repo_root, &["status", "--porcelain=v1", "-z"])?;
    let mut dirty_paths = Vec::new();
    let mut entries = porcelain.split(|&b| b == 0);
    while let Some(entry) = entries.next() {
        if entry.len() <= 3 {
            continue;
        }
        let is_rename_or_copy = matches!(entry[0], b'R' | b'C') || matches!(entry[1], b'R' | b'C');
        dirty_paths.push(String::from_utf8_lossy(&entry[3..]).into_owned());
        if is_rename_or_copy
            && let Some(orig_path) = entries.next()
            && !orig_path.is_empty()
        {
            dirty_paths.push(String::from_utf8_lossy(orig_path).into_owned());
        }
    }

    Ok(GitRepoStatus {
        repo_root,
        head_oid,
        branch,
        is_clean: dirty_paths.is_empty(),
        dirty_paths,
    })
}

impl WorkspaceStore {
    /// Snapshot a host Git repository worktree (excluding `.git`) into a CAS branch, recording
    /// `git_head` and `git_branch` in commit metadata.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Git`] if `repo_dir` is not a valid Git repo, or ingestion errors.
    pub fn snapshot_git_repo(
        &self,
        repo_dir: impl AsRef<Path>,
        branch: &BranchName,
        mut commit_options: CommitOptions,
    ) -> Result<GitSnapshotResult> {
        let git_status = inspect_git_repo(repo_dir)?;
        commit_options
            .metadata
            .insert("git_head".to_owned(), git_status.head_oid.clone());
        if let Some(ref b) = git_status.branch {
            commit_options
                .metadata
                .insert("git_branch".to_owned(), b.clone());
        }

        let ingest = IngestOptions::for_host_git_worktree();
        let commit =
            self.commit_directory(branch, &git_status.repo_root, &ingest, commit_options)?;
        Ok(GitSnapshotResult { git_status, commit })
    }

    /// Safely merge a CAS tree delta (`base_tree -> target_tree`) back into a host Git repository.
    ///
    /// Unconditionally enforces [`GitDirPolicy::Protect`] so untrusted workspace trees can never
    /// modify `.git/hooks`, `.git/config`, or any `.git` internals.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ProtectedPath`], [`CasError::BranchExists`], [`CasError::HostDrift`],
    /// [`CasError::Git`], or Invariant I7 security errors.
    pub fn merge_back_to_git(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        repo_dir: impl AsRef<Path>,
        mode: GitMergeMode,
        options: &MergeBackOptions,
    ) -> Result<GitMergeResult> {
        if options.git_dir_policy != GitDirPolicy::Protect {
            return Err(CasError::ProtectedPath(
                "host Git merge-back requires GitDirPolicy::Protect".to_owned(),
            ));
        }

        let status = inspect_git_repo(repo_dir)?;
        let mut enforced = options.clone();
        enforced.git_dir_policy = GitDirPolicy::Protect;
        enforced.ignore_names.insert(".git".to_owned());

        let diff = self.diff_trees(base_tree, target_tree)?;
        let patch = self.render_unified_diff(&diff, &enforced.diff_options)?;

        match mode {
            GitMergeMode::WorkingTree { allow_dirty } => {
                if allow_dirty == AllowDirtyWorktree::No && !status.is_clean {
                    return Err(CasError::Git {
                        command: "status".to_owned(),
                        message: format!(
                            "working tree has {} dirty path(s): {}",
                            status.dirty_paths.len(),
                            status.dirty_paths.join(", ")
                        ),
                    });
                }
                if diff.is_empty() {
                    return Ok(GitMergeResult {
                        repo_root: status.repo_root,
                        branch: status.branch,
                        commit_oid: None,
                        applied: false,
                        diff,
                        patch,
                    });
                }
                let _ = self.merge_back_to_directory(
                    base_tree,
                    target_tree,
                    &status.repo_root,
                    &enforced,
                )?;
                Ok(GitMergeResult {
                    repo_root: status.repo_root,
                    branch: status.branch,
                    commit_oid: None,
                    applied: true,
                    diff,
                    patch,
                })
            }
            GitMergeMode::NewBranchCommit {
                branch_name,
                base_rev,
                commit_message,
                author_name,
                author_email,
            } => {
                if branch_name.as_str() == "HEAD" {
                    return Err(CasError::InvalidBranchName(
                        "refusing ambiguous Git branch name 'HEAD'".to_owned(),
                    ));
                }
                let rev = base_rev.as_deref().unwrap_or("HEAD");
                validate_git_revision(rev)?;

                let ref_name = format!("refs/heads/{branch_name}");
                if git_ref_exists(&status.repo_root, &ref_name)? {
                    return Err(CasError::BranchExists(branch_name.as_str().to_owned()));
                }

                if diff.is_empty() {
                    return Ok(GitMergeResult {
                        repo_root: status.repo_root,
                        branch: None,
                        commit_oid: None,
                        applied: false,
                        diff,
                        patch,
                    });
                }

                let parent_tmp = create_private_worktree_parent()?;
                let wt_dir = parent_tmp.join("wt");
                let wt_str = wt_dir.to_str().ok_or_else(|| {
                    CasError::InvalidPath(format!("non-UTF-8 temp path {}", wt_dir.display()))
                })?;

                let mut guard = WorktreeGuard {
                    repo_root: status.repo_root.clone(),
                    parent_tmp: parent_tmp.clone(),
                    wt_dir: wt_dir.clone(),
                    branch_name: branch_name.as_str().to_owned(),
                    worktree_created: false,
                    committed: false,
                };

                run_git(
                    &status.repo_root,
                    &[
                        "worktree",
                        "add",
                        "-b",
                        branch_name.as_str(),
                        "--",
                        wt_str,
                        rev,
                    ],
                )?;
                guard.worktree_created = true;

                let _ = self.merge_back_to_directory(base_tree, target_tree, &wt_dir, &enforced)?;

                run_git(&wt_dir, &["add", "-A", "--", "."])?;
                let wt_status = run_git(&wt_dir, &["status", "--porcelain=v1"])?;
                if wt_status.trim().is_empty() {
                    return Ok(GitMergeResult {
                        repo_root: status.repo_root,
                        branch: None,
                        commit_oid: None,
                        applied: false,
                        diff,
                        patch,
                    });
                }

                let user_name_arg = format!("user.name={author_name}");
                let user_email_arg = format!("user.email={author_email}");
                run_git(
                    &wt_dir,
                    &[
                        "-c",
                        &user_name_arg,
                        "-c",
                        &user_email_arg,
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "commit.gpgsign=false",
                        "commit",
                        "--no-verify",
                        "--no-gpg-sign",
                        "-m",
                        &commit_message,
                    ],
                )?;

                let commit_oid = run_git(&wt_dir, &["rev-parse", "HEAD"])?.trim().to_owned();
                guard.committed = true;
                drop(guard);

                Ok(GitMergeResult {
                    repo_root: status.repo_root,
                    branch: Some(branch_name.as_str().to_owned()),
                    commit_oid: Some(commit_oid),
                    applied: true,
                    diff,
                    patch,
                })
            }
        }
    }
}

/// RAII cleanup guard ensuring temporary Git worktrees (and uncommitted branches) are always
/// cleaned up on error or early return.
struct WorktreeGuard {
    repo_root: PathBuf,
    parent_tmp: PathBuf,
    wt_dir: PathBuf,
    branch_name: String,
    worktree_created: bool,
    committed: bool,
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        if self.worktree_created {
            if let Some(wt_str) = self.wt_dir.to_str() {
                let _ = Command::new("git")
                    .arg("-C")
                    .arg(&self.repo_root)
                    .args(["worktree", "remove", "--force", "--", wt_str])
                    .output();
            }
            if !self.committed {
                let _ = Command::new("git")
                    .arg("-C")
                    .arg(&self.repo_root)
                    .args(["branch", "-D", "--", &self.branch_name])
                    .output();
            }
        }
        let _ = fs::remove_dir_all(&self.parent_tmp);
    }
}

/// Create a private `0o700` parent directory for a disposable `git worktree` without colliding on
/// predictable names in shared temp directories.
fn create_private_worktree_parent() -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = WT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("pumice-cas-wt-{pid}-{nanos:x}-{seq}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(CasError::io(
                    format!("create private temp dir {}", candidate.display()),
                    e,
                ));
            }
        }
    }
    Err(CasError::io(
        "create private temp dir for git worktree",
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted unique worktree temp directory attempts",
        ),
    ))
}

fn validate_git_revision(rev: &str) -> Result<()> {
    if rev.is_empty() || rev.starts_with('-') || rev.contains('\0') {
        return Err(CasError::Git {
            command: "rev-parse".to_owned(),
            message: format!("invalid git revision: {rev:?}"),
        });
    }
    Ok(())
}

fn git_ref_exists(repo_root: &Path, full_ref: &str) -> Result<bool> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show-ref", "--verify", "--quiet", "--", full_ref])
        .output()
        .map_err(|e| CasError::io("spawn git show-ref", e))?;
    Ok(output.status.success())
}

fn run_git(repo_dir: &Path, args: &[&str]) -> Result<String> {
    let raw = run_git_raw(repo_dir, args)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn run_git_raw(repo_dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .map_err(|e| CasError::io(format!("spawn git {}", args.join(" ")), e))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return Err(CasError::Git {
            command: args.first().copied().unwrap_or("git").to_owned(),
            message: detail,
        });
    }
    Ok(output.stdout)
}

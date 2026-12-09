use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use pumice_cas::classify_high_risk_diff;
use pumice_cas::{
    AllowDirtyWorktree, BranchName, CasError, DiffEntry, DriftPolicy, GitDirPolicy, GitMergeMode,
    MergeBackOptions, RelPath, inspect_git_repo,
};
use pumice_proto::v1::{
    MergeBackWorkspaceRequest, MergeBackWorkspaceResponse, WorkspaceDriftPolicy,
    WorkspaceGitMergeMode,
};

use crate::sandbox_state::SandboxError;

use super::proto::{drift_to_proto, map_cas_error, tree_diff_stats_to_proto};
use super::{
    MergeBackDetailedError, MergeBackDetailedResult, WorkspaceCasManager, resolve_ref_to_tree,
};

impl WorkspaceCasManager {
    /// Perform a drift-checked merge-back (or dry-run review) into a host directory or Git repo.
    pub async fn merge_back(
        &self,
        req: MergeBackWorkspaceRequest,
    ) -> Result<MergeBackWorkspaceResponse, SandboxError> {
        self.merge_back_detailed(req, false)
            .await
            .map(|r| r.response)
            .map_err(MergeBackDetailedError::into_sandbox_error)
    }

    /// Perform a drift-checked merge-back with explicit high-risk path override and security warnings.
    pub async fn merge_back_detailed(
        &self,
        req: MergeBackWorkspaceRequest,
        allow_high_risk_paths: bool,
    ) -> Result<MergeBackDetailedResult, MergeBackDetailedError> {
        if req.target_ref.is_empty() {
            return Err(
                SandboxError::InvalidArgument("target_ref must not be empty".to_string()).into(),
            );
        }
        if req.host_dir.is_empty() {
            return Err(
                SandboxError::InvalidArgument("host_dir must not be empty".to_string()).into(),
            );
        }
        let host_dir = PathBuf::from(&req.host_dir);
        if !host_dir.is_dir() {
            return Err(SandboxError::InvalidArgument(format!(
                "host_dir `{}` does not exist or is not a directory",
                req.host_dir
            ))
            .into());
        }

        let drift_policy = match WorkspaceDriftPolicy::try_from(req.drift_policy)
            .unwrap_or(WorkspaceDriftPolicy::Unspecified)
        {
            WorkspaceDriftPolicy::Unspecified | WorkspaceDriftPolicy::FailOnConflict => {
                DriftPolicy::FailOnConflict
            }
            WorkspaceDriftPolicy::FailOnAnyDrift => DriftPolicy::FailOnAnyDrift,
            WorkspaceDriftPolicy::ForceOverwrite => DriftPolicy::Overwrite,
        };

        let git_mode = match WorkspaceGitMergeMode::try_from(req.git_mode)
            .unwrap_or(WorkspaceGitMergeMode::Unspecified)
        {
            WorkspaceGitMergeMode::Unspecified | WorkspaceGitMergeMode::None => {
                WorkspaceGitMergeMode::None
            }
            WorkspaceGitMergeMode::WorkingTree => WorkspaceGitMergeMode::WorkingTree,
            WorkspaceGitMergeMode::NewBranch => WorkspaceGitMergeMode::NewBranch,
        };

        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let (target_commit_opt, target_tree) = resolve_ref_to_tree(&store, &req.target_ref)?;
            let base_tree = if !req.base_ref.is_empty() {
                resolve_ref_to_tree(&store, &req.base_ref)?.1
            } else if let Some(cid) = target_commit_opt {
                let commit = store.get_commit(cid)?;
                let parent_id = commit.parents.first().copied().ok_or_else(|| {
                    SandboxError::InvalidArgument(format!(
                        "base_ref is empty and target_ref `{}` has no parent commit",
                        req.target_ref
                    ))
                })?;
                store.get_commit(parent_id)?.tree
            } else {
                return Err(SandboxError::InvalidArgument(
                    "base_ref is required when target_ref is a raw tree digest".to_string(),
                )
                .into());
            };

            let opts = MergeBackOptions {
                drift_policy,
                git_dir_policy: GitDirPolicy::Protect,
                allow_high_risk_paths,
                ..MergeBackOptions::default()
            };

            match git_mode {
                WorkspaceGitMergeMode::None | WorkspaceGitMergeMode::Unspecified => {
                    if req.dry_run {
                        let plan =
                            store.plan_merge_back(base_tree, target_tree, &host_dir, &opts)?;
                        let security_warnings = plan.security_warnings;
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: false,
                                dry_run: true,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&plan.diff)),
                                unified_patch: plan.patch,
                                conflicting_drift: plan
                                    .drift_conflicts
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                non_conflicting_drift: plan
                                    .non_conflicting_drift
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                git_branch: String::new(),
                                git_commit_oid: String::new(),
                            },
                            security_warnings,
                        })
                    } else {
                        let res = store.merge_back_to_directory(
                            base_tree,
                            target_tree,
                            &host_dir,
                            &opts,
                        )?;
                        let security_warnings = res.security_warnings;
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: !res.plan.diff.is_empty(),
                                dry_run: false,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&res.plan.diff)),
                                unified_patch: res.plan.patch,
                                conflicting_drift: res
                                    .plan
                                    .drift_conflicts
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                non_conflicting_drift: res
                                    .plan
                                    .non_conflicting_drift
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                git_branch: String::new(),
                                git_commit_oid: String::new(),
                            },
                            security_warnings,
                        })
                    }
                }
                WorkspaceGitMergeMode::WorkingTree => {
                    let allow_dirty = if req.git_allow_dirty {
                        AllowDirtyWorktree::YesIfNoConflict
                    } else {
                        AllowDirtyWorktree::No
                    };
                    if req.dry_run {
                        let status = inspect_git_repo(&host_dir)?;
                        if allow_dirty == AllowDirtyWorktree::No && !status.is_clean {
                            return Err(CasError::Git {
                                command: "status".to_owned(),
                                message: format!(
                                    "working tree has {} dirty path(s): {}",
                                    status.dirty_paths.len(),
                                    status.dirty_paths.join(", ")
                                ),
                            }
                            .into());
                        }
                        let plan = store.plan_merge_back(
                            base_tree,
                            target_tree,
                            &status.repo_root,
                            &opts,
                        )?;
                        let security_warnings = plan.security_warnings;
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: false,
                                dry_run: true,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&plan.diff)),
                                unified_patch: plan.patch,
                                conflicting_drift: plan
                                    .drift_conflicts
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                non_conflicting_drift: plan
                                    .non_conflicting_drift
                                    .iter()
                                    .map(drift_to_proto)
                                    .collect(),
                                git_branch: status.branch.unwrap_or_default(),
                                git_commit_oid: String::new(),
                            },
                            security_warnings,
                        })
                    } else {
                        let res = store.merge_back_to_git(
                            base_tree,
                            target_tree,
                            &host_dir,
                            GitMergeMode::WorkingTree { allow_dirty },
                            &opts,
                        )?;
                        let security_warnings = classify_high_risk_diff(&res.diff.entries);
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: res.applied,
                                dry_run: false,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&res.diff)),
                                unified_patch: res.patch,
                                conflicting_drift: Vec::new(),
                                non_conflicting_drift: Vec::new(),
                                git_branch: res.branch.unwrap_or_default(),
                                git_commit_oid: res.commit_oid.unwrap_or_default(),
                            },
                            security_warnings,
                        })
                    }
                }
                WorkspaceGitMergeMode::NewBranch => {
                    let branch_name = BranchName::parse(&req.git_branch)?;
                    if req.dry_run {
                        let status = inspect_git_repo(&host_dir)?;
                        if branch_name.as_str() == "HEAD" {
                            return Err(CasError::InvalidBranchName(
                                "refusing ambiguous Git branch name 'HEAD'".to_owned(),
                            )
                            .into());
                        }
                        let rev = if req.git_base_rev.is_empty() {
                            "HEAD"
                        } else {
                            req.git_base_rev.as_str()
                        };
                        validate_git_dry_run_new_branch(&status.repo_root, &branch_name, rev)?;
                        let target_entries = store.objects().flatten_tree(target_tree)?;
                        ensure_no_unsafe_git_paths(target_entries.keys())?;
                        let diff = store.diff_trees(base_tree, target_tree)?;
                        ensure_no_unsafe_git_paths(diff.entries.iter().map(DiffEntry::path))?;
                        let security_warnings = classify_high_risk_diff(&diff.entries);
                        let patch = store.render_unified_diff(&diff, &opts.diff_options)?;
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: false,
                                dry_run: true,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&diff)),
                                unified_patch: patch,
                                conflicting_drift: Vec::new(),
                                non_conflicting_drift: Vec::new(),
                                git_branch: branch_name.as_str().to_string(),
                                git_commit_oid: String::new(),
                            },
                            security_warnings,
                        })
                    } else {
                        let commit_message = if req.commit_message.is_empty() {
                            format!("pumice: merge workspace {}", req.target_ref)
                        } else {
                            req.commit_message
                        };
                        let author_name = if req.author_name.is_empty() {
                            "Pumice Agent".to_string()
                        } else {
                            req.author_name
                        };
                        let author_email = if req.author_email.is_empty() {
                            "pumice@localhost".to_string()
                        } else {
                            req.author_email
                        };
                        let base_rev = (!req.git_base_rev.is_empty()).then_some(req.git_base_rev);
                        let res = store.merge_back_to_git(
                            base_tree,
                            target_tree,
                            &host_dir,
                            GitMergeMode::NewBranchCommit {
                                branch_name,
                                base_rev,
                                commit_message,
                                author_name,
                                author_email,
                            },
                            &opts,
                        )?;
                        let security_warnings = classify_high_risk_diff(&res.diff.entries);
                        Ok(MergeBackDetailedResult {
                            response: MergeBackWorkspaceResponse {
                                applied: res.applied,
                                dry_run: false,
                                base_tree: base_tree.to_hex(),
                                target_tree: target_tree.to_hex(),
                                stats: Some(tree_diff_stats_to_proto(&res.diff)),
                                unified_patch: res.patch,
                                conflicting_drift: Vec::new(),
                                non_conflicting_drift: Vec::new(),
                                git_branch: res.branch.unwrap_or_default(),
                                git_commit_oid: res.commit_oid.unwrap_or_default(),
                            },
                            security_warnings,
                        })
                    }
                }
            }
        })
        .await
        .map_err(|err| SandboxError::Internal(format!("workspace CAS worker failed: {err}")))?
    }
}

fn ensure_no_unsafe_git_paths<'a>(
    paths: impl IntoIterator<Item = &'a RelPath>,
) -> Result<(), CasError> {
    for path in paths {
        let raw = path.as_str();
        if raw == ".git" || raw.starts_with(".git/") || path.has_git_dir_component() {
            return Err(CasError::UnsafeMergePath {
                path: path.clone(),
                reason: "merge-back into `.git` or `.git/**` is unconditionally forbidden"
                    .to_owned(),
            });
        }
    }
    Ok(())
}

fn validate_git_dry_run_new_branch(
    repo_root: &Path,
    branch_name: &BranchName,
    rev: &str,
) -> Result<(), SandboxError> {
    if rev.is_empty()
        || rev.starts_with('-')
        || rev
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SandboxError::InvalidArgument(format!(
            "invalid git_base_rev `{rev}`"
        )));
    }

    let rev_check = StdCommand::new("git")
        .current_dir(repo_root)
        .args([
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ])
        .output()
        .map_err(|err| SandboxError::Internal(format!("failed to invoke git rev-parse: {err}")))?;
    if !rev_check.status.success() {
        return Err(map_cas_error(CasError::Git {
            command: "rev-parse".to_owned(),
            message: format!("base revision `{rev}` does not resolve to a commit"),
        }));
    }

    let ref_name = format!("refs/heads/{branch_name}");
    let ref_check = StdCommand::new("git")
        .current_dir(repo_root)
        .args(["show-ref", "--verify", "--quiet", &ref_name])
        .output()
        .map_err(|err| SandboxError::Internal(format!("failed to invoke git show-ref: {err}")))?;
    if ref_check.status.success() {
        return Err(map_cas_error(CasError::BranchExists(
            branch_name.as_str().to_owned(),
        )));
    }
    Ok(())
}

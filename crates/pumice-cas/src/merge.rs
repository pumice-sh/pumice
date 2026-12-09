//! Three-way CAS tree merging and safe, drift-checked host directory merge-back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::delta::{SyncOptions, SyncStats, diff_affected_paths};
use crate::diff::{DiffEntry, TreeDiff};
use crate::error::{CasError, DriftReason, HostDriftConflict, Result};
use crate::host_fs::{canonicalize_root, walk_host_dir_safe};
use crate::merge_guard::{
    MergeSecurityWarning, classify_high_risk_diff, ensure_no_unsafe_git_paths,
};
use crate::object::FlatEntry;
use crate::patch::UnifiedDiffOptions;
use crate::path_guard::validate_complete_tree;
use crate::store::{CommitOptions, WorkspaceStore};
use crate::types::{BranchName, CasLimits, Digest, DriftPolicy, GitDirPolicy, RelPath};

/// Classification of a 3-way merge conflict between `base`, `ours`, and `theirs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MergeConflictKind {
    /// Both branches modified the same path differently.
    ModifyModify,
    /// Both branches added the same path with different contents or metadata.
    AddAdd,
    /// Target branch modified a path that the source branch deleted.
    ModifyDelete,
    /// Target branch deleted a path that the source branch modified.
    DeleteModify,
    /// Both branches changed the path to incompatible entry kinds.
    TypeConflict,
    /// One branch placed a file or symlink at a path that is a directory ancestor in the other.
    PathPrefixConflict,
}

/// Detailed record of a single conflicting path during a 3-way CAS merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    /// Conflicting workspace-relative path.
    pub path: RelPath,
    /// Conflict classification.
    pub kind: MergeConflictKind,
    /// Entry in the common ancestor base tree, if present.
    pub base: Option<FlatEntry>,
    /// Entry in `ours` (target) tree, if present.
    pub ours: Option<FlatEntry>,
    /// Entry in `theirs` (source) tree, if present.
    pub theirs: Option<FlatEntry>,
}

/// Result of a 3-way CAS tree merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Merge succeeded with zero conflicts and produced a new persisted tree digest.
    Clean {
        /// Resulting merged Merkle tree digest.
        tree: Digest,
        /// Diff from `ours` to the merged `tree`.
        diff_from_ours: TreeDiff,
    },
    /// Merge halted because one or more paths conflicted.
    Conflict {
        /// Sorted list of all conflicting paths.
        conflicts: Vec<MergeConflict>,
    },
}

/// Strategy controlling fast-forward behavior in [`WorkspaceStore::merge_branches`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MergeStrategy {
    /// Fast-forward when `target` is a direct ancestor of `source`; otherwise create a merge commit.
    #[default]
    FastForwardOrMerge,
    /// Always create a two-parent merge commit when `source` introduces new changes.
    AlwaysCreateMergeCommit,
}

/// Result of merging two CAS branches via [`WorkspaceStore::merge_branches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchMergeOutcome {
    /// Target branch already contains `source`.
    AlreadyUpToDate {
        /// Unchanged target commit digest.
        commit: Digest,
    },
    /// Target branch was fast-forwarded to `source`.
    FastForwarded {
        /// New target commit digest.
        commit: Digest,
    },
    /// Three-way merge succeeded and recorded a two-parent merge commit on `target`.
    Merged {
        /// New merge commit digest.
        commit: Digest,
        /// Resulting merged tree digest.
        tree: Digest,
        /// Diff relative to the previous `target` tree.
        diff_from_target: TreeDiff,
    },
    /// Merge aborted without moving `target` because of conflicts.
    Conflict {
        /// Sorted list of all conflicting paths.
        conflicts: Vec<MergeConflict>,
    },
}

/// Options controlling dry-run planning and execution of host directory merge-back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeBackOptions {
    /// Policy for handling external modifications in the host directory.
    pub drift_policy: DriftPolicy,
    /// Policy controlling whether `.git` paths are rejected (default: [`GitDirPolicy::Protect`]).
    pub git_dir_policy: GitDirPolicy,
    /// Resource and symlink limits enforced during drift scanning and application.
    pub limits: CasLimits,
    /// Unified diff formatting options for reviewable patch output.
    pub diff_options: UnifiedDiffOptions,
    /// Directory/file names ignored when scanning the host directory for drift (default: `.git`).
    pub ignore_names: BTreeSet<String>,
    /// Allow merge-back changes touching high-risk host auto-execution surfaces (default: `false`).
    pub allow_high_risk_paths: bool,
}

impl Default for MergeBackOptions {
    fn default() -> Self {
        let mut ignore_names = BTreeSet::new();
        ignore_names.insert(".git".to_owned());
        Self {
            drift_policy: DriftPolicy::FailOnConflict,
            git_dir_policy: GitDirPolicy::Protect,
            limits: CasLimits::default(),
            diff_options: UnifiedDiffOptions::default(),
            ignore_names,
            allow_high_risk_paths: false,
        }
    }
}

/// Dry-run review plan generated before mutating a host directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeBackPlan {
    /// Base tree from which the workspace branch diverged.
    pub base_tree: Digest,
    /// Candidate target tree to merge back.
    pub target_tree: Digest,
    /// Structured diff (`base_tree -> target_tree`).
    pub diff: TreeDiff,
    /// Git-compatible unified patch for human or automated code review.
    pub patch: String,
    /// Host modifications overlapping with `diff` (block merge-back under `FailOnConflict`).
    pub drift_conflicts: Vec<HostDriftConflict>,
    /// Host modifications disjoint from `diff` (preserved under `FailOnConflict`).
    pub non_conflicting_drift: Vec<HostDriftConflict>,
    /// High-risk host auto-execution path warnings detected in `diff`.
    pub security_warnings: Vec<MergeSecurityWarning>,
}

/// Result returned after safely applying a merge-back plan to a host directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeBackResult {
    /// Review plan that was executed.
    pub plan: MergeBackPlan,
    /// High-risk host auto-execution path warnings from `plan`.
    pub security_warnings: Vec<MergeSecurityWarning>,
    /// Filesystem sync statistics.
    pub sync: SyncStats,
}

impl WorkspaceStore {
    /// Perform a deterministic 3-way merge of `ours` and `theirs` relative to `base`.
    ///
    /// Never silently overwrites conflicting edits, modify/delete collisions, or file-vs-directory
    /// path-prefix conflicts.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or security validation
    /// errors if the merged tree violates Invariant I7.
    pub fn merge_trees(&self, base: Digest, ours: Digest, theirs: Digest) -> Result<MergeOutcome> {
        let _lock = self.objects().lock_shared()?;
        self.merge_trees_unlocked(base, ours, theirs)
    }

    fn merge_trees_unlocked(
        &self,
        base: Digest,
        ours: Digest,
        theirs: Digest,
    ) -> Result<MergeOutcome> {
        let base_map = self.objects().flatten_tree(base)?;
        let ours_map = self.objects().flatten_tree(ours)?;
        let theirs_map = self.objects().flatten_tree(theirs)?;

        let all_paths: BTreeSet<RelPath> = base_map
            .keys()
            .chain(ours_map.keys())
            .chain(theirs_map.keys())
            .cloned()
            .collect();

        let mut merged: BTreeMap<RelPath, FlatEntry> = BTreeMap::new();
        let mut conflicts: Vec<MergeConflict> = Vec::new();

        for path in all_paths {
            let b = base_map.get(&path);
            let o = ours_map.get(&path);
            let t = theirs_map.get(&path);

            if o == t {
                if let Some(entry) = o {
                    merged.insert(path, entry.clone());
                }
            } else if o == b {
                if let Some(entry) = t {
                    merged.insert(path, entry.clone());
                }
            } else if t == b {
                if let Some(entry) = o {
                    merged.insert(path, entry.clone());
                }
            } else {
                let kind = match (b, o, t) {
                    (None, Some(_), Some(_)) => MergeConflictKind::AddAdd,
                    (Some(_), Some(_), None) => MergeConflictKind::ModifyDelete,
                    (Some(_), None, Some(_)) => MergeConflictKind::DeleteModify,
                    (Some(_), Some(oe), Some(te)) if oe.kind_name() != te.kind_name() => {
                        MergeConflictKind::TypeConflict
                    }
                    _ => MergeConflictKind::ModifyModify,
                };
                conflicts.push(MergeConflict {
                    path,
                    kind,
                    base: b.cloned(),
                    ours: o.cloned(),
                    theirs: t.cloned(),
                });
            }
        }

        let mut prefix_conflict_paths = BTreeSet::new();
        for path in merged.keys() {
            let mut cur = path.parent();
            while let Some(anc) = cur {
                if let Some(anc_entry) = merged.get(&anc)
                    && !matches!(anc_entry, FlatEntry::Dir { .. })
                    && prefix_conflict_paths.insert(path.clone())
                {
                    conflicts.push(MergeConflict {
                        path: path.clone(),
                        kind: MergeConflictKind::PathPrefixConflict,
                        base: base_map.get(path).cloned(),
                        ours: ours_map.get(path).cloned(),
                        theirs: theirs_map.get(path).cloned(),
                    });
                }
                cur = anc.parent();
            }
        }

        if !conflicts.is_empty() {
            conflicts.sort_by(|a, b| a.path.cmp(&b.path));
            return Ok(MergeOutcome::Conflict { conflicts });
        }

        let mut missing_ancestors: BTreeMap<RelPath, FlatEntry> = BTreeMap::new();
        for path in merged.keys() {
            let mut cur = path.parent();
            while let Some(anc) = cur {
                if !merged.contains_key(&anc) && !missing_ancestors.contains_key(&anc) {
                    let preserved = ours_map
                        .get(&anc)
                        .filter(|e| matches!(e, FlatEntry::Dir { .. }))
                        .or_else(|| {
                            theirs_map
                                .get(&anc)
                                .filter(|e| matches!(e, FlatEntry::Dir { .. }))
                        })
                        .or_else(|| {
                            base_map
                                .get(&anc)
                                .filter(|e| matches!(e, FlatEntry::Dir { .. }))
                        });
                    if let Some(dir_entry) = preserved {
                        missing_ancestors.insert(anc.clone(), dir_entry.clone());
                    }
                }
                cur = anc.parent();
            }
        }
        merged.extend(missing_ancestors);

        validate_complete_tree(&merged, &CasLimits::default(), GitDirPolicy::Protect)?;
        let tree = self.objects().write_tree_from_flat_unlocked(&merged)?;
        let diff_from_ours = self.diff_trees(ours, tree)?;
        Ok(MergeOutcome::Clean {
            tree,
            diff_from_ours,
        })
    }

    /// Merge `source` branch into `target` branch using their lowest common ancestor in the DAG.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::BranchNotFound`] if either branch is missing, or storage/validation
    /// errors on failure.
    pub fn merge_branches(
        &self,
        target: &BranchName,
        source: &BranchName,
        strategy: MergeStrategy,
        commit_options: CommitOptions,
    ) -> Result<BranchMergeOutcome> {
        let _lock = self.objects().lock_shared()?;
        let target_head = self.branch_head(target)?;
        let source_head = self.branch_head(source)?;
        let lca = self.common_ancestor(target_head, source_head)?;

        if lca == Some(source_head) {
            return Ok(BranchMergeOutcome::AlreadyUpToDate {
                commit: target_head,
            });
        }
        if lca == Some(target_head) && strategy == MergeStrategy::FastForwardOrMerge {
            self.update_branch_unlocked(target, source_head)?;
            return Ok(BranchMergeOutcome::FastForwarded {
                commit: source_head,
            });
        }

        let base_tree = match lca {
            Some(cid) => self.get_commit(cid)?.tree,
            None => self.objects().empty_tree_unlocked()?,
        };
        let target_tree = self.get_commit(target_head)?.tree;
        let source_tree = self.get_commit(source_head)?.tree;

        match self.merge_trees_unlocked(base_tree, target_tree, source_tree)? {
            MergeOutcome::Conflict { conflicts } => Ok(BranchMergeOutcome::Conflict { conflicts }),
            MergeOutcome::Clean {
                tree,
                diff_from_ours,
            } => {
                let commit = self.create_commit_unlocked(
                    tree,
                    vec![target_head, source_head],
                    commit_options,
                )?;
                self.update_branch_unlocked(target, commit)?;
                Ok(BranchMergeOutcome::Merged {
                    commit,
                    tree,
                    diff_from_target: diff_from_ours,
                })
            }
        }
    }

    /// Compute a side-effect-free review plan (diff, unified patch, and host drift report) before
    /// merging `target_tree` back into `host_dir`.
    ///
    /// Neither `host_dir` nor the CAS object store is modified by this call.
    ///
    /// # Errors
    ///
    /// Returns security, limit, or I/O errors if scanning `host_dir` or loading CAS trees fails.
    pub fn plan_merge_back(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        host_dir: impl AsRef<Path>,
        options: &MergeBackOptions,
    ) -> Result<MergeBackPlan> {
        let (plan, _, _) =
            self.plan_merge_back_with_host(base_tree, target_tree, host_dir.as_ref(), options)?;
        Ok(plan)
    }

    fn plan_merge_back_with_host(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        host_dir: &Path,
        options: &MergeBackOptions,
    ) -> Result<(
        MergeBackPlan,
        std::path::PathBuf,
        BTreeMap<RelPath, FlatEntry>,
    )> {
        let target_entries = self.objects().flatten_tree(target_tree)?;
        ensure_no_unsafe_git_paths(target_entries.keys())?;
        validate_complete_tree(&target_entries, &options.limits, options.git_dir_policy)?;

        let canonical_host = canonicalize_root(host_dir)?;
        let host_entries = scan_host_dir_readonly(&canonical_host, options)?;
        let base_entries = self.objects().flatten_tree(base_tree)?;

        let diff = self.diff_trees(base_tree, target_tree)?;
        ensure_no_unsafe_git_paths(diff.entries.iter().map(DiffEntry::path))?;
        let security_warnings = classify_high_risk_diff(&diff.entries);
        let patch = self.render_unified_diff(&diff, &options.diff_options)?;
        let target_paths = diff_affected_paths(&diff.entries);

        let all_host_paths: BTreeSet<RelPath> = base_entries
            .keys()
            .chain(host_entries.keys())
            .cloned()
            .collect();

        let mut drift_conflicts = Vec::new();
        let mut non_conflicting_drift = Vec::new();

        for path in all_host_paths {
            let reason = match (base_entries.get(&path), host_entries.get(&path)) {
                (Some(b), Some(h)) if b == h => None,
                (None, Some(_)) => Some(DriftReason::AddedOnHost),
                (Some(_), None) => Some(DriftReason::DeletedOnHost),
                (Some(b), Some(h)) if b.kind_name() != h.kind_name() => {
                    Some(DriftReason::TypeChangedOnHost)
                }
                (Some(_), Some(_)) => Some(DriftReason::ModifiedOnHost),
                (None, None) => None,
            };

            if let Some(reason) = reason {
                let conflict = HostDriftConflict {
                    path: path.clone(),
                    reason,
                };
                if overlaps_target_changes(&path, &target_paths) {
                    drift_conflicts.push(conflict);
                } else {
                    non_conflicting_drift.push(conflict);
                }
            }
        }

        let plan = MergeBackPlan {
            base_tree,
            target_tree,
            diff,
            patch,
            drift_conflicts,
            non_conflicting_drift,
            security_warnings,
        };
        Ok((plan, canonical_host, host_entries))
    }

    /// Safely apply changes from `base_tree -> target_tree` back into `host_dir`.
    ///
    /// Performs full drift detection and Invariant I7 / `.git` protection checks BEFORE mutating
    /// any file on disk. Under [`DriftPolicy::FailOnConflict`], non-conflicting local host edits
    /// are preserved untouched.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::UnsafeMergePath`] for `.git` paths,
    /// [`CasError::HighRiskMergeBlocked`] if high-risk paths are touched without
    /// `options.allow_high_risk_paths`, [`CasError::HostDrift`] if host drift violates
    /// `options.drift_policy`, or security/I/O errors on invalid paths or symlinks.
    pub fn merge_back_to_directory(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        host_dir: impl AsRef<Path>,
        options: &MergeBackOptions,
    ) -> Result<MergeBackResult> {
        let (plan, canonical_host, host_entries) =
            self.plan_merge_back_with_host(base_tree, target_tree, host_dir.as_ref(), options)?;

        if !options.allow_high_risk_paths && !plan.security_warnings.is_empty() {
            return Err(CasError::HighRiskMergeBlocked {
                warnings: plan.security_warnings,
            });
        }

        match options.drift_policy {
            DriftPolicy::FailOnConflict => {
                if !plan.drift_conflicts.is_empty() {
                    return Err(CasError::HostDrift {
                        conflicts: plan.drift_conflicts,
                    });
                }
            }
            DriftPolicy::FailOnAnyDrift => {
                if !plan.drift_conflicts.is_empty() || !plan.non_conflicting_drift.is_empty() {
                    let mut all = plan.drift_conflicts;
                    all.extend(plan.non_conflicting_drift);
                    all.sort_by(|a, b| a.path.cmp(&b.path));
                    return Err(CasError::HostDrift { conflicts: all });
                }
            }
            DriftPolicy::Overwrite => {}
        }

        let delta_plan = self.plan_delta(base_tree, target_tree)?;
        let sync_opts = SyncOptions {
            limits: options.limits,
            git_dir_policy: options.git_dir_policy,
        };
        let host_overrides =
            (options.drift_policy == DriftPolicy::Overwrite).then_some(&host_entries);
        let sync =
            self.apply_delta_plan_to_dir(&canonical_host, &delta_plan, &sync_opts, host_overrides)?;

        let security_warnings = plan.security_warnings.clone();
        Ok(MergeBackResult {
            plan,
            security_warnings,
            sync,
        })
    }
}

fn overlaps_target_changes(path: &RelPath, target_paths: &BTreeSet<RelPath>) -> bool {
    if target_paths.contains(path) {
        return true;
    }
    let mut cur = path.parent();
    while let Some(anc) = cur {
        if target_paths.contains(&anc) {
            return true;
        }
        cur = anc.parent();
    }
    let prefix = format!("{}/", path.as_str());
    target_paths
        .iter()
        .any(|tp| tp.as_str().starts_with(&prefix))
}

/// Read-only scan of a host directory computing SHA-256 fingerprints without mutating CAS.
fn scan_host_dir_readonly(
    canonical_root: &Path,
    options: &MergeBackOptions,
) -> Result<BTreeMap<RelPath, FlatEntry>> {
    let (entries, _) = walk_host_dir_safe(
        canonical_root,
        &options.limits,
        options.git_dir_policy,
        &options.ignore_names,
        &mut |bytes| Ok(Digest::from_bytes(bytes)),
    )?;
    Ok(entries)
}

//! Incremental content-hash delta planning, archive bundling, and in-place directory sync.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::archive_io;
use crate::diff::DiffEntry;
use crate::error::{CasError, Result};
use crate::host_fs::{
    canonicalize_root, create_dir_chain_no_symlinks, create_symlink_nofollow,
    ensure_dir_owner_writable, remove_dir_tree_nofollow, remove_path_nofollow,
    set_dir_mode_nofollow, write_file_atomic_nofollow,
};
use crate::object::FlatEntry;
use crate::path_guard::{validate_complete_tree, validate_rel_path_policy};
use crate::store::{IngestOptions, WorkspaceStore};
use crate::types::{CasLimits, Compression, Digest, EntryMode, GitDirPolicy, RelPath};

/// Compact serializable content-hash manifest of a workspace tree for delta negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeManifest {
    /// Root Merkle tree digest (may be zeroed/synthetic if built from an unstored remote view).
    pub tree: Digest,
    /// Sorted map of workspace paths to their content/metadata fingerprints.
    pub entries: BTreeMap<RelPath, FlatEntry>,
}

/// Single write operation in an incremental [`DeltaPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaWrite {
    /// Workspace-relative destination path.
    pub path: RelPath,
    /// Target entry to write.
    pub entry: FlatEntry,
    /// Previous entry at `path`, if this write replaces or modifies an existing entry.
    pub previous: Option<FlatEntry>,
}

/// Content-hash delta plan describing the minimal changes to transform a base state into a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaPlan {
    /// Base tree digest.
    pub base_tree: Digest,
    /// Target tree digest.
    pub target_tree: Digest,
    /// Entries to create or update (files, directories, symlinks).
    pub writes: Vec<DeltaWrite>,
    /// Paths to delete, ordered deepest-first so children are removed before parent directories.
    pub deletes: Vec<RelPath>,
    /// Unique blob digests referenced by `writes` that were not present in the base state.
    pub missing_blobs: BTreeSet<Digest>,
    /// Count of entries unchanged between base and target.
    pub unchanged_entries: u64,
    /// Total file bytes skipped because their content hashes matched.
    pub unchanged_bytes: u64,
    /// Total file bytes requiring transfer across `writes`.
    pub transfer_bytes: u64,
}

impl DeltaPlan {
    /// Return `true` if no writes or deletions are required.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty() && self.deletes.is_empty()
    }
}

/// Self-contained incremental delta bundle ready to stream over `CopyToSandbox` / `CopyFromSandbox`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaBundle {
    /// Expected base tree digest.
    pub base_tree: Digest,
    /// Expected target tree digest after applying `deletes` and `archive`.
    pub target_tree: Digest,
    /// Compression used for `archive`.
    pub compression: Compression,
    /// Tar (or `.tar.gz`) payload containing only added/modified entries.
    pub archive: Vec<u8>,
    /// Explicit tombstone paths deleted between base and target (ordered deepest-first).
    pub deletes: Vec<RelPath>,
    /// Count of unchanged entries skipped from transfer.
    pub unchanged_entries: u64,
    /// Unchanged regular-file bytes skipped from transfer.
    pub unchanged_bytes: u64,
    /// Uncompressed file bytes packed into `archive`.
    pub transfer_bytes: u64,
}

/// Options controlling [`WorkspaceStore::sync_directory_incremental`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOptions {
    /// Limits verified on the target tree before applying changes.
    pub limits: CasLimits,
    /// Policy controlling whether `.git` paths are rejected.
    pub git_dir_policy: GitDirPolicy,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            limits: CasLimits::default(),
            git_dir_policy: GitDirPolicy::Protect,
        }
    }
}

/// Summary statistics returned after incrementally synchronizing a host directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// Files written or updated.
    pub files_written: u64,
    /// Directories created or updated.
    pub dirs_updated: u64,
    /// Symlinks created or updated.
    pub symlinks_updated: u64,
    /// Entries deleted.
    pub entries_deleted: u64,
    /// Unchanged entries untouched on disk.
    pub unchanged_entries: u64,
    /// Total bytes written across regular files.
    pub bytes_written: u64,
}

impl WorkspaceStore {
    /// Build a compact content-hash [`TreeManifest`] for `tree`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] if tree objects fail.
    pub fn build_manifest(&self, tree: Digest) -> Result<TreeManifest> {
        let entries = self.objects().flatten_tree(tree)?;
        Ok(TreeManifest { tree, entries })
    }

    /// Compute the minimal [`DeltaPlan`] transforming `base_tree` into `target_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] if tree objects fail.
    pub fn plan_delta(&self, base_tree: Digest, target_tree: Digest) -> Result<DeltaPlan> {
        let base_manifest = self.build_manifest(base_tree)?;
        self.plan_delta_against_manifest(&base_manifest, target_tree)
    }

    /// Compute a [`DeltaPlan`] from an arbitrary remote [`TreeManifest`] to `target_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] if `target_tree` fails.
    pub fn plan_delta_against_manifest(
        &self,
        remote_manifest: &TreeManifest,
        target_tree: Digest,
    ) -> Result<DeltaPlan> {
        let target_entries = self.objects().flatten_tree(target_tree)?;
        let base_blobs: BTreeSet<Digest> = remote_manifest
            .entries
            .values()
            .filter_map(FlatEntry::file_digest)
            .collect();

        let mut writes = Vec::new();
        let mut deletes = Vec::new();
        let mut missing_blobs = BTreeSet::new();
        let mut unchanged_entries: u64 = 0;
        let mut unchanged_bytes: u64 = 0;
        let mut transfer_bytes: u64 = 0;

        for (path, target_entry) in &target_entries {
            match remote_manifest.entries.get(path) {
                Some(base_entry) if base_entry == target_entry => {
                    unchanged_entries = unchanged_entries.saturating_add(1);
                    unchanged_bytes = unchanged_bytes.saturating_add(target_entry.file_size());
                }
                base_opt => {
                    if let Some(digest) = target_entry.file_digest()
                        && !base_blobs.contains(&digest)
                    {
                        missing_blobs.insert(digest);
                    }
                    transfer_bytes = transfer_bytes.saturating_add(target_entry.file_size());
                    writes.push(DeltaWrite {
                        path: path.clone(),
                        entry: target_entry.clone(),
                        previous: base_opt.cloned(),
                    });
                }
            }
        }

        for path in remote_manifest.entries.keys() {
            if !target_entries.contains_key(path) {
                deletes.push(path.clone());
            }
        }
        sort_deepest_first(&mut deletes);

        Ok(DeltaPlan {
            base_tree: remote_manifest.tree,
            target_tree,
            writes,
            deletes,
            missing_blobs,
            unchanged_entries,
            unchanged_bytes,
            transfer_bytes,
        })
    }

    /// Pack only the changed/added entries between `base_tree` and `target_tree` into a
    /// [`DeltaBundle`].
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or [`CasError::Io`].
    pub fn export_delta_bundle(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        compression: Compression,
    ) -> Result<DeltaBundle> {
        let plan = self.plan_delta(base_tree, target_tree)?;
        let write_map: BTreeMap<RelPath, FlatEntry> = plan
            .writes
            .iter()
            .map(|w| (w.path.clone(), w.entry.clone()))
            .collect();
        let archive = archive_io::pack_entries_to_tar(self.objects(), &write_map, compression)?;
        Ok(DeltaBundle {
            base_tree,
            target_tree,
            compression,
            archive,
            deletes: plan.deletes,
            unchanged_entries: plan.unchanged_entries,
            unchanged_bytes: plan.unchanged_bytes,
            transfer_bytes: plan.transfer_bytes,
        })
    }

    /// Apply a [`DeltaBundle`] onto `base_tree` inside CAS and verify the resulting tree digest
    /// matches `bundle.target_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::DeltaTargetMismatch`] if the resulting tree digest disagrees with
    /// `bundle.target_tree`, or security/validation errors if the bundle violates Invariant I7.
    pub fn apply_delta_bundle(
        &self,
        base_tree: Digest,
        bundle: &DeltaBundle,
        options: &IngestOptions,
    ) -> Result<Digest> {
        let _lock = self.objects().lock_shared()?;
        let resulting = self.apply_delta_tar_unlocked(
            base_tree,
            &bundle.archive,
            &bundle.deletes,
            bundle.compression,
            options,
        )?;
        if resulting != bundle.target_tree {
            return Err(CasError::DeltaTargetMismatch {
                expected: bundle.target_tree.to_hex(),
                actual: resulting.to_hex(),
            });
        }
        Ok(resulting)
    }

    /// Apply an incremental untrusted tar stream plus explicit `deletes` onto `base_tree` in CAS.
    ///
    /// # Errors
    ///
    /// Enforces full Invariant I7 validation on both the incoming delta archive and the resulting
    /// merged tree.
    pub fn apply_delta_tar(
        &self,
        base_tree: Digest,
        tar_bytes: &[u8],
        deletes: &[RelPath],
        compression: Compression,
        options: &IngestOptions,
    ) -> Result<Digest> {
        let _lock = self.objects().lock_shared()?;
        self.apply_delta_tar_unlocked(base_tree, tar_bytes, deletes, compression, options)
    }

    fn apply_delta_tar_unlocked(
        &self,
        base_tree: Digest,
        tar_bytes: &[u8],
        deletes: &[RelPath],
        compression: Compression,
        options: &IngestOptions,
    ) -> Result<Digest> {
        let mut entries = self.objects().flatten_tree(base_tree)?;
        for path in deletes {
            validate_rel_path_policy(path, &options.limits, options.git_dir_policy)?;
            entries.remove(path);
        }

        let (incoming, _stats) =
            archive_io::ingest_tar_entries(self.objects(), tar_bytes, compression, options)?;
        for (path, entry) in incoming {
            entries.insert(path, entry);
        }

        validate_complete_tree(&entries, &options.limits, options.git_dir_policy)?;
        self.objects().write_tree_from_flat_unlocked(&entries)
    }

    /// Incrementally update an existing host directory from `base_tree` to `target_tree`.
    ///
    /// Writes only changed/added entries (via `O_NOFOLLOW` atomic staging) and removes only
    /// deleted entries (deepest-first, without following symlinks), leaving unchanged files
    /// untouched.
    ///
    /// # Errors
    ///
    /// Enforces Invariant I7 and `.git` protection; rejects symlink escapes or unsafe paths.
    pub fn sync_directory_incremental(
        &self,
        base_tree: Digest,
        target_tree: Digest,
        dest_dir: impl AsRef<Path>,
        options: &SyncOptions,
    ) -> Result<SyncStats> {
        let target_entries = self.objects().flatten_tree(target_tree)?;
        validate_complete_tree(&target_entries, &options.limits, options.git_dir_policy)?;

        let dest = dest_dir.as_ref();
        fs::create_dir_all(dest)
            .map_err(|e| CasError::io(format!("create sync dir {}", dest.display()), e))?;
        let canonical_root = canonicalize_root(dest)?;

        let plan = self.plan_delta(base_tree, target_tree)?;
        self.apply_delta_plan_to_dir(&canonical_root, &plan, options, None)
    }

    pub(crate) fn apply_delta_plan_to_dir(
        &self,
        canonical_root: &Path,
        plan: &DeltaPlan,
        options: &SyncOptions,
        host_overrides: Option<&BTreeMap<RelPath, FlatEntry>>,
    ) -> Result<SyncStats> {
        let mut stats = SyncStats {
            unchanged_entries: plan.unchanged_entries,
            ..SyncStats::default()
        };

        for path in &plan.deletes {
            validate_rel_path_policy(path, &options.limits, options.git_dir_policy)?;
        }
        for write in &plan.writes {
            validate_rel_path_policy(&write.path, &options.limits, options.git_dir_policy)?;
        }

        let mut dirs_to_unlock: BTreeSet<RelPath> = BTreeSet::new();
        for path in plan
            .deletes
            .iter()
            .chain(plan.writes.iter().map(|w| &w.path))
        {
            let mut cur = path.parent();
            while let Some(anc) = cur {
                dirs_to_unlock.insert(anc.clone());
                cur = anc.parent();
            }
        }
        for write in &plan.writes {
            if matches!(write.entry, FlatEntry::Dir { .. }) {
                dirs_to_unlock.insert(write.path.clone());
            }
        }
        let mut unlock_order: Vec<RelPath> = dirs_to_unlock.into_iter().collect();
        unlock_order.sort_by(|a, b| a.depth().cmp(&b.depth()).then_with(|| a.cmp(b)));

        let mut unlocked_orig_modes: BTreeMap<RelPath, EntryMode> = BTreeMap::new();
        for dir_rel in &unlock_order {
            if let Some(orig) = ensure_dir_owner_writable(canonical_root, dir_rel)? {
                unlocked_orig_modes.insert(dir_rel.clone(), orig);
            }
        }

        let delete_set: BTreeSet<RelPath> = plan.deletes.iter().cloned().collect();
        let mut target_dir_modes: BTreeMap<RelPath, EntryMode> = BTreeMap::new();
        let apply_res = self.apply_delta_ops(
            canonical_root,
            plan,
            options,
            host_overrides,
            &mut target_dir_modes,
            &mut stats,
        );

        let mut final_dir_modes: BTreeMap<RelPath, EntryMode> = BTreeMap::new();
        for (dir_rel, orig_mode) in unlocked_orig_modes {
            let replaced_by_non_dir = plan
                .writes
                .iter()
                .any(|w| w.path == dir_rel && !matches!(w.entry, FlatEntry::Dir { .. }));
            if !delete_set.contains(&dir_rel) && !replaced_by_non_dir {
                final_dir_modes.insert(dir_rel, orig_mode);
            }
        }
        if apply_res.is_ok() {
            for (dir_rel, mode) in target_dir_modes {
                final_dir_modes.insert(dir_rel, mode);
            }
        }
        let mut chmod_paths: Vec<RelPath> = final_dir_modes.keys().cloned().collect();
        sort_deepest_first(&mut chmod_paths);
        for dir_rel in &chmod_paths {
            if let Some(&mode) = final_dir_modes.get(dir_rel) {
                if apply_res.is_ok() {
                    set_dir_mode_nofollow(canonical_root, dir_rel, mode)?;
                } else {
                    let _ = set_dir_mode_nofollow(canonical_root, dir_rel, mode);
                }
            }
        }

        apply_res?;
        Ok(stats)
    }

    fn apply_delta_ops(
        &self,
        canonical_root: &Path,
        plan: &DeltaPlan,
        options: &SyncOptions,
        host_overrides: Option<&BTreeMap<RelPath, FlatEntry>>,
        target_dir_modes: &mut BTreeMap<RelPath, EntryMode>,
        stats: &mut SyncStats,
    ) -> Result<()> {
        for path in &plan.deletes {
            remove_path_nofollow(canonical_root, path)?;
            stats.entries_deleted = stats.entries_deleted.saturating_add(1);
        }

        for write in &plan.writes {
            let effective_prev = host_overrides
                .and_then(|host| host.get(&write.path))
                .or(write.previous.as_ref());
            if let Some(prev) = effective_prev {
                remove_replaced_entry(canonical_root, &write.path, prev, &write.entry)?;
            }
        }

        for write in &plan.writes {
            if let FlatEntry::Dir { mode } = write.entry {
                let _ = create_dir_chain_no_symlinks(canonical_root, &write.path)?;
                target_dir_modes.insert(write.path.clone(), mode);
                stats.dirs_updated = stats.dirs_updated.saturating_add(1);
            }
        }

        for write in &plan.writes {
            if let FlatEntry::File { digest, mode, .. } = write.entry {
                let bytes = self.objects().get_blob(digest)?;
                write_file_atomic_nofollow(canonical_root, &write.path, &bytes, mode)?;
                stats.files_written = stats.files_written.saturating_add(1);
                stats.bytes_written = stats
                    .bytes_written
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            }
        }

        for write in &plan.writes {
            if let FlatEntry::Symlink { target } = &write.entry {
                create_symlink_nofollow(
                    canonical_root,
                    &write.path,
                    target,
                    options.limits.max_symlink_depth,
                    options.git_dir_policy,
                )?;
                stats.symlinks_updated = stats.symlinks_updated.saturating_add(1);
            }
        }

        Ok(())
    }
}

fn remove_replaced_entry(
    canonical_root: &Path,
    path: &RelPath,
    prev: &FlatEntry,
    next: &FlatEntry,
) -> Result<()> {
    let kind_changed = prev.kind_name() != next.kind_name();
    let symlink_updated = matches!(
        (prev, next),
        (FlatEntry::Symlink { .. }, FlatEntry::Symlink { .. })
    );
    if !kind_changed && !symlink_updated {
        return Ok(());
    }
    if kind_changed && matches!(prev, FlatEntry::Dir { .. }) {
        return remove_dir_tree_nofollow(canonical_root, path);
    }
    remove_path_nofollow(canonical_root, path)
}

pub(crate) fn sort_deepest_first(paths: &mut [RelPath]) {
    paths.sort_by(|a, b| b.depth().cmp(&a.depth()).then_with(|| b.cmp(a)));
}

/// Convert a [`crate::diff::TreeDiff`] into affected paths for overlap checks.
pub(crate) fn diff_affected_paths(entries: &[DiffEntry]) -> BTreeSet<RelPath> {
    entries.iter().map(|e| e.path().clone()).collect()
}

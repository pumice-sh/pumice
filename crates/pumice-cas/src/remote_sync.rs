//! Content-addressed remote delta synchronization primitives for [`WorkspaceStore`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::error::{CasError, Result};
use crate::host_fs::{canonicalize_root, walk_host_dir_safe};
use crate::object::FlatEntry;
use crate::path_guard::{VirtualTreeValidator, validate_complete_tree};
use crate::store::{CommitOptions, IngestOptions, SnapshotResult, WorkspaceStore};
use crate::types::{BranchName, CasLimits, Digest, GitDirPolicy, RelPath};

impl WorkspaceStore {
    /// Return the subset of `digests` not currently present in the local blob store.
    ///
    /// Preserves first-seen order while deduplicating repeated input digests.
    #[must_use]
    pub fn missing_blobs(&self, digests: &[Digest]) -> Vec<Digest> {
        let mut seen = BTreeSet::new();
        let mut missing = Vec::new();
        for &digest in digests {
            if seen.insert(digest) && !self.objects().has_blob(digest) {
                missing.push(digest);
            }
        }
        missing
    }

    /// Verify that `data` hashes to `expected` (SHA-256) and persist it into the object store.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::CorruptObject`] before writing to disk if the SHA-256 digest of `data`
    /// does not match `expected`, or [`CasError::Io`] on storage failure.
    pub fn put_verified_blob(&self, expected: Digest, data: &[u8]) -> Result<()> {
        let actual = Digest::from_bytes(data);
        if actual != expected {
            return Err(CasError::CorruptObject {
                kind: "blob",
                expected: expected.to_hex(),
                actual: actual.to_hex(),
            });
        }
        let _lock = self.objects().lock_shared()?;
        let _ = self.objects().put_blob_with_status_unlocked(data)?;
        Ok(())
    }

    /// Validate a flat workspace tree manifest, verify all referenced blobs exist in the store,
    /// persist the Merkle tree and commit, and atomically advance `branch`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] if any referenced blob is missing, Invariant I7 /
    /// [`CasError::ProtectedPath`] / [`CasError::LimitExceeded`] errors if `entries` fails
    /// validation, or [`CasError::Io`] on storage failure.
    pub fn commit_flat_tree(
        &self,
        branch: &BranchName,
        entries: BTreeMap<RelPath, FlatEntry>,
        options: &CommitOptions,
    ) -> Result<SnapshotResult> {
        let limits = CasLimits::default();
        let git_policy = GitDirPolicy::Protect;

        validate_complete_tree(&entries, &limits, git_policy)?;

        let _lock = self.objects().lock_shared()?;

        let mut validator = VirtualTreeValidator::new();
        let mut files: u64 = 0;
        let mut dirs: u64 = 0;
        let mut symlinks: u64 = 0;
        let mut total_bytes: u64 = 0;

        for (path, entry) in &entries {
            validator.check_entry_placement(path)?;
            match entry {
                FlatEntry::File { digest, size, .. } => {
                    let actual_size = self.objects().blob_size_unlocked(*digest)?;
                    if actual_size != *size {
                        return Err(CasError::CorruptObject {
                            kind: "blob",
                            expected: format!("{digest} ({size} bytes)"),
                            actual: format!("{digest} ({actual_size} bytes)"),
                        });
                    }
                    total_bytes = total_bytes.checked_add(actual_size).ok_or_else(|| {
                        CasError::LimitExceeded("tree total_bytes overflowed u64".to_owned())
                    })?;
                    if total_bytes > limits.max_bytes {
                        return Err(CasError::LimitExceeded(format!(
                            "tree total_bytes {total_bytes} exceeds max_bytes ({})",
                            limits.max_bytes
                        )));
                    }
                    validator.record_file(path.clone());
                    files = files.saturating_add(1);
                }
                FlatEntry::Symlink { target } => {
                    validator.validate_and_record_symlink(
                        path.clone(),
                        target,
                        &limits,
                        git_policy,
                    )?;
                    symlinks = symlinks.saturating_add(1);
                }
                FlatEntry::Dir { .. } => {
                    dirs = dirs.saturating_add(1);
                }
            }
        }

        let tree = self.objects().write_tree_from_flat_unlocked(&entries)?;
        let parents = self.optional_branch_parent(branch)?;
        let commit = self.create_commit_unlocked(tree, parents, options.clone())?;
        self.write_branch_ref(branch, commit)?;

        Ok(SnapshotResult {
            tree,
            files,
            dirs,
            symlinks,
            total_bytes,
            new_blobs: 0,
            deduplicated_blobs: files,
        })
    }

    /// Perform a read-only hardened walk of `host_dir`, returning its flat workspace manifest and
    /// a lookup map from each regular-file [`Digest`] to its canonical local file path.
    ///
    /// Does not write to or lock the CAS object store, enabling remote clients to compute a delta
    /// manifest locally, query `missing_blobs`, upload only missing blobs, and commit remotely.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::UnsafePath`], [`CasError::UnsupportedEntryType`],
    /// [`CasError::ProtectedPath`], [`CasError::LimitExceeded`], or [`CasError::Io`] if walking
    /// or validating `host_dir` violates Invariant I7.
    pub fn scan_directory_manifest(
        &self,
        host_dir: &Path,
        options: &IngestOptions,
    ) -> Result<(BTreeMap<RelPath, FlatEntry>, BTreeMap<Digest, PathBuf>)> {
        let canonical_root = canonicalize_root(host_dir)?;
        let (entries, _counters) = walk_host_dir_safe(
            &canonical_root,
            &options.limits,
            options.git_dir_policy,
            &options.ignore_names,
            &mut |bytes| Ok(Digest::from_bytes(bytes)),
        )?;
        validate_complete_tree(&entries, &options.limits, options.git_dir_policy)?;

        let mut blob_paths = BTreeMap::new();
        for (rel, entry) in &entries {
            if let Some(digest) = entry.file_digest() {
                blob_paths
                    .entry(digest)
                    .or_insert_with(|| canonical_root.join(rel.to_path_buf()));
            }
        }

        Ok((entries, blob_paths))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::types::EntryMode;

    use super::*;

    #[test]
    fn put_verified_blob_rejects_mismatch_without_persisting() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let good = b"hello world";
        let expected = Digest::from_bytes(good);
        let tampered = b"hello xorld";

        let err = store.put_verified_blob(expected, tampered).unwrap_err();
        assert!(matches!(err, CasError::CorruptObject { kind: "blob", .. }));
        assert!(!store.objects().has_blob(expected));
        assert_eq!(store.missing_blobs(&[expected, expected]), vec![expected]);

        store
            .put_verified_blob(expected, good)
            .expect("valid blob accepted");
        assert!(store.missing_blobs(&[expected]).is_empty());
    }

    #[test]
    fn commit_flat_tree_rejects_missing_blob_and_symlink_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let branch = BranchName::parse("main").expect("branch");

        let mut missing_entries = BTreeMap::new();
        let ghost = Digest::from_bytes(b"never uploaded");
        missing_entries.insert(
            RelPath::parse("a.txt").expect("rel"),
            FlatEntry::File {
                digest: ghost,
                size: 14,
                mode: EntryMode::regular_default(),
            },
        );
        let err = store
            .commit_flat_tree(&branch, missing_entries, &CommitOptions::new("missing"))
            .unwrap_err();
        assert!(matches!(err, CasError::ObjectNotFound { kind: "blob", .. }));
        assert!(matches!(
            store.branch_head(&branch).unwrap_err(),
            CasError::BranchNotFound(_)
        ));

        let mut escape_entries = BTreeMap::new();
        escape_entries.insert(
            RelPath::parse("escape").expect("rel"),
            FlatEntry::Symlink {
                target: "../outside".to_owned(),
            },
        );
        let err = store
            .commit_flat_tree(&branch, escape_entries, &CommitOptions::new("escape"))
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)));

        let payload = b"actual-16-bytes!";
        let digest = Digest::from_bytes(payload);
        store.put_verified_blob(digest, payload).expect("put blob");
        let mut forged_entries = BTreeMap::new();
        forged_entries.insert(
            RelPath::parse("forged.txt").expect("rel"),
            FlatEntry::File {
                digest,
                size: 1,
                mode: EntryMode::regular_default(),
            },
        );
        let err = store
            .commit_flat_tree(&branch, forged_entries, &CommitOptions::new("forged size"))
            .unwrap_err();
        assert!(matches!(err, CasError::CorruptObject { kind: "blob", .. }));
    }

    #[test]
    fn scan_directory_manifest_is_read_only_and_handles_dedup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let src = tmp.path().join("src");
        fs::create_dir_all(src.join("sub")).expect("mkdir");
        fs::write(src.join("a.txt"), b"shared-bytes").expect("write a");
        fs::write(src.join("sub/b.txt"), b"shared-bytes").expect("write b");

        let (entries, blob_paths) = store
            .scan_directory_manifest(&src, &IngestOptions::default())
            .expect("scan manifest");

        let d = Digest::from_bytes(b"shared-bytes");
        assert!(!store.objects().has_blob(d), "scan must not mutate store");
        assert_eq!(entries.len(), 3);
        assert_eq!(blob_paths.len(), 1);
        assert!(blob_paths.contains_key(&d));
    }
}

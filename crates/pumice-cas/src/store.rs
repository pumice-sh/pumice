//! High-level host-side workspace CAS store: zero-copy branches, snapshots, tar ingest, and checkout.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::archive_io;
use crate::delta::sort_deepest_first;
use crate::error::{CasError, Result};
use crate::host_fs::{
    canonicalize_root, create_dir_chain_no_symlinks, create_symlink_nofollow,
    set_dir_mode_nofollow, walk_host_dir_safe, write_file_atomic_nofollow,
};
use crate::object::{Commit, FlatEntry, GcStats, ObjectStore, WriteStatus};
use crate::path_guard::validate_complete_tree;
use crate::types::{BranchName, CasLimits, Compression, Digest, EntryMode, GitDirPolicy, RelPath};

static REF_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Metadata for a branch reference in [`WorkspaceStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchInfo {
    /// Validated branch name.
    pub name: BranchName,
    /// Commit digest currently at the tip of the branch.
    pub head: Digest,
}

/// Options controlling directory and archive ingestion into CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestOptions {
    /// Resource limits enforced on files, bytes, path depth, and symlink chains.
    pub limits: CasLimits,
    /// Policy controlling whether `.git` components are rejected.
    pub git_dir_policy: GitDirPolicy,
    /// Entry names to skip during host directory walks (for example `.git`).
    ///
    /// Ignored during untrusted tar ingestion so malicious archives cannot hide behind ignore lists.
    pub ignore_names: BTreeSet<String>,
}

impl Default for IngestOptions {
    fn default() -> Self {
        Self {
            limits: CasLimits::default(),
            git_dir_policy: GitDirPolicy::Protect,
            ignore_names: BTreeSet::new(),
        }
    }
}

impl IngestOptions {
    /// Convenience options for snapshotting a host Git worktree (skips `.git` cleanly).
    #[must_use]
    pub fn for_host_git_worktree() -> Self {
        let mut ignore_names = BTreeSet::new();
        ignore_names.insert(".git".to_owned());
        Self {
            limits: CasLimits::default(),
            git_dir_policy: GitDirPolicy::Protect,
            ignore_names,
        }
    }
}

/// Metadata attached when recording a new CAS commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitOptions {
    /// Commit message.
    pub message: String,
    /// Optional author identifier.
    pub author: Option<String>,
    /// Optional explicit timestamp in Unix milliseconds (defaults to current wall clock).
    pub created_at_unix_ms: Option<u64>,
    /// Arbitrary string metadata (for example `sandbox_id`, `checkpoint_id`, `git_head`).
    pub metadata: BTreeMap<String, String>,
}

impl CommitOptions {
    /// Create [`CommitOptions`] with a commit message and default metadata.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            ..Self::default()
        }
    }
}

/// Summary returned after snapshotting a directory or ingesting a tar archive into CAS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotResult {
    /// Digest of the resulting root [`crate::object::TreeNode`].
    pub tree: Digest,
    /// Regular files ingested.
    pub files: u64,
    /// Explicit directories ingested.
    pub dirs: u64,
    /// Symlinks ingested.
    pub symlinks: u64,
    /// Total uncompressed regular-file bytes ingested.
    pub total_bytes: u64,
    /// Number of brand-new blobs persisted (excluding deduplicated hits).
    pub new_blobs: u64,
    /// Number of regular files deduplicated against existing blobs.
    pub deduplicated_blobs: u64,
}

/// Summary returned after committing a snapshot onto a CAS branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitResult {
    /// New commit digest.
    pub commit: Digest,
    /// Snapshot statistics for the committed tree.
    pub snapshot: SnapshotResult,
}

/// Mode controlling how [`WorkspaceStore::checkout_tree`] handles the destination directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckoutMode {
    /// Require the destination directory to be non-existent or empty (safest default).
    #[default]
    CleanEmptyDir,
    /// Allow materializing into an existing non-empty directory without deleting extra files.
    OverlayExisting,
}

/// Options controlling [`WorkspaceStore::checkout_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutOptions {
    /// Destination handling policy.
    pub mode: CheckoutMode,
    /// Resource and symlink depth limits verified before materialization.
    pub limits: CasLimits,
    /// Policy controlling whether `.git` paths are rejected.
    pub git_dir_policy: GitDirPolicy,
}

impl Default for CheckoutOptions {
    fn default() -> Self {
        Self {
            mode: CheckoutMode::CleanEmptyDir,
            limits: CasLimits::default(),
            git_dir_policy: GitDirPolicy::Protect,
        }
    }
}

/// Statistics returned by [`WorkspaceStore::checkout_tree`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckoutStats {
    /// Regular files written.
    pub files_written: u64,
    /// Directories ensured.
    pub dirs_created: u64,
    /// Symlinks created.
    pub symlinks_created: u64,
    /// Total bytes written across regular files.
    pub bytes_written: u64,
}

/// Host-side content-addressed workspace store supporting zero-copy branching, incremental sync,
/// 3-way merges, and safe reviewable merge-back into host directories and Git repositories.
#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    objects: ObjectStore,
}

impl WorkspaceStore {
    /// Open or initialize a [`WorkspaceStore`] at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] if the store directory cannot be created.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let objects = ObjectStore::open(root)?;
        Ok(Self { objects })
    }

    /// Borrow the underlying [`ObjectStore`].
    #[must_use]
    pub const fn objects(&self) -> &ObjectStore {
        &self.objects
    }

    /// Create a new branch pointing to an existing commit digest (`O(1)` zero-copy).
    ///
    /// # Errors
    ///
    /// Returns [`CasError::BranchExists`] if the branch already exists, or
    /// [`CasError::ObjectNotFound`] if `commit_id` does not exist.
    pub fn create_branch(&self, name: &BranchName, commit_id: Digest) -> Result<()> {
        let _lock = self.objects.lock_shared()?;
        self.create_branch_unlocked(name, commit_id)
    }

    pub(crate) fn create_branch_unlocked(
        &self,
        name: &BranchName,
        commit_id: Digest,
    ) -> Result<()> {
        let _ = self.objects.get_commit(commit_id)?;
        self.create_branch_ref_exclusive(name, commit_id)
    }

    /// Zero-copy fork of `source` branch to `new_branch` (`O(1)` ref write, zero file copies).
    ///
    /// # Errors
    ///
    /// Returns [`CasError::BranchNotFound`] if `source` is missing, or [`CasError::BranchExists`]
    /// if `new_branch` already exists.
    pub fn fork_branch(&self, source: &BranchName, new_branch: &BranchName) -> Result<Digest> {
        let _lock = self.objects.lock_shared()?;
        let head = self.branch_head(source)?;
        self.create_branch_unlocked(new_branch, head)?;
        Ok(head)
    }

    /// Atomically move `name` to point at `commit_id`, creating the branch if absent.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] if `commit_id` is missing, or [`CasError::Io`] on
    /// write failure.
    pub fn update_branch(&self, name: &BranchName, commit_id: Digest) -> Result<()> {
        let _lock = self.objects.lock_shared()?;
        self.update_branch_unlocked(name, commit_id)
    }

    pub(crate) fn update_branch_unlocked(
        &self,
        name: &BranchName,
        commit_id: Digest,
    ) -> Result<()> {
        let _ = self.objects.get_commit(commit_id)?;
        self.write_branch_ref(name, commit_id)
    }

    /// Read the current commit digest at the tip of `name`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::BranchNotFound`] if the branch does not exist.
    pub fn branch_head(&self, name: &BranchName) -> Result<Digest> {
        let path = self.branch_path(name);
        let raw = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(CasError::BranchNotFound(name.as_str().to_owned()));
            }
            Err(e) => {
                return Err(CasError::io(
                    format!("read branch ref {}", path.display()),
                    e,
                ));
            }
        };
        Digest::from_hex(raw.trim())
    }

    /// List all branches in deterministic lexicographic order.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::Io`] or [`CasError::InvalidDigest`] if a ref file is unreadable.
    pub fn list_branches(&self) -> Result<Vec<BranchInfo>> {
        let dir = self.objects.root().join("refs/branches");
        let entries = fs::read_dir(&dir)
            .map_err(|e| CasError::io(format!("read_dir {}", dir.display()), e))?;
        let mut out = Vec::new();
        for entry_res in entries {
            let entry = entry_res
                .map_err(|e| CasError::io(format!("read branch entry {}", dir.display()), e))?;
            let Some(filename) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !filename.ends_with(".ref") {
                continue;
            }
            let name = BranchName::decode_ref_filename(&filename)?;
            let head = self.branch_head(&name)?;
            out.push(BranchInfo { name, head });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Delete a branch ref (does not delete objects until [`Self::gc`] is run).
    ///
    /// # Errors
    ///
    /// Returns [`CasError::BranchNotFound`] if the branch does not exist.
    pub fn delete_branch(&self, name: &BranchName) -> Result<()> {
        let _lock = self.objects.lock_shared()?;
        let path = self.branch_path(name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(CasError::BranchNotFound(name.as_str().to_owned()))
            }
            Err(e) => Err(CasError::io(
                format!("delete branch ref {}", path.display()),
                e,
            )),
        }
    }

    /// Create and persist an immutable [`Commit`] pointing at `tree` and `parents`.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] if `tree` or any parent commit is missing.
    pub fn create_commit(
        &self,
        tree: Digest,
        parents: Vec<Digest>,
        options: CommitOptions,
    ) -> Result<Digest> {
        let _lock = self.objects.lock_shared()?;
        self.create_commit_unlocked(tree, parents, options)
    }

    pub(crate) fn create_commit_unlocked(
        &self,
        tree: Digest,
        parents: Vec<Digest>,
        options: CommitOptions,
    ) -> Result<Digest> {
        let _ = self.objects.get_tree(tree)?;
        for &parent in &parents {
            let _ = self.objects.get_commit(parent)?;
        }
        let created_at_unix_ms = options.created_at_unix_ms.unwrap_or_else(now_unix_ms);
        let commit = Commit {
            tree,
            parents,
            message: options.message,
            author: options.author,
            created_at_unix_ms,
            metadata: options.metadata,
        };
        self.objects.put_commit_unlocked(&commit)
    }

    /// Load and verify a [`Commit`] by digest.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] on failure.
    pub fn get_commit(&self, commit_id: Digest) -> Result<Commit> {
        self.objects.get_commit(commit_id)
    }

    /// Walk commit ancestry starting from `start` in breadth-first order up to `limit` commits.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] if ancestry is broken.
    pub fn log(&self, start: Digest, limit: usize) -> Result<Vec<(Digest, Commit)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut out = Vec::new();
        queue.push_back(start);

        while let Some(cid) = queue.pop_front() {
            if !visited.insert(cid) {
                continue;
            }
            let commit = self.objects.get_commit(cid)?;
            for &parent in &commit.parents {
                if !visited.contains(&parent) {
                    queue.push_back(parent);
                }
            }
            out.push((cid, commit));
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    /// Find the lowest common ancestor (merge-base) of two commits in the DAG, if any exists.
    ///
    /// Computes the set of maximal common ancestors (common ancestors that are not proper
    /// ancestors of any other common ancestor) and selects deterministically among them.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::CorruptObject`] if ancestry is broken.
    pub fn common_ancestor(&self, a: Digest, b: Digest) -> Result<Option<Digest>> {
        if a == b {
            let _ = self.objects.get_commit(a)?;
            return Ok(Some(a));
        }

        let graph_a = self.ancestor_graph(a)?;
        let graph_b = self.ancestor_graph(b)?;

        let common: BTreeSet<Digest> = graph_a
            .dist
            .keys()
            .filter(|cid| graph_b.dist.contains_key(*cid))
            .copied()
            .collect();
        if common.is_empty() {
            return Ok(None);
        }

        let mut dominated: BTreeSet<Digest> = BTreeSet::new();
        for &cid in &common {
            if dominated.contains(&cid) {
                continue;
            }
            let mut queue: VecDeque<Digest> = VecDeque::new();
            if let Some(parents) = graph_a
                .parents
                .get(&cid)
                .or_else(|| graph_b.parents.get(&cid))
            {
                queue.extend(parents.iter().copied());
            }
            while let Some(anc) = queue.pop_front() {
                if !dominated.insert(anc) {
                    continue;
                }
                if let Some(parents) = graph_a
                    .parents
                    .get(&anc)
                    .or_else(|| graph_b.parents.get(&anc))
                {
                    for &p in parents {
                        if !dominated.contains(&p) {
                            queue.push_back(p);
                        }
                    }
                }
            }
        }

        let mut best: Option<(usize, Digest)> = None;
        for cid in common {
            if dominated.contains(&cid) {
                continue;
            }
            let total = graph_a.dist[&cid].saturating_add(graph_b.dist[&cid]);
            if best.is_none_or(|(best_d, best_id)| (total, cid) < (best_d, best_id)) {
                best = Some((total, cid));
            }
        }

        Ok(best.map(|(_, cid)| cid))
    }

    fn ancestor_graph(&self, start: Digest) -> Result<AncestorGraph> {
        let mut dist: HashMap<Digest, usize> = HashMap::new();
        let mut parents: HashMap<Digest, Vec<Digest>> = HashMap::new();
        let mut queue: VecDeque<(Digest, usize)> = VecDeque::new();
        queue.push_back((start, 0));

        while let Some((cid, d)) = queue.pop_front() {
            if dist.contains_key(&cid) {
                continue;
            }
            dist.insert(cid, d);
            let commit = self.objects.get_commit(cid)?;
            for &parent in &commit.parents {
                if !dist.contains_key(&parent) {
                    queue.push_back((parent, d.saturating_add(1)));
                }
            }
            parents.insert(cid, commit.parents);
        }
        Ok(AncestorGraph { dist, parents })
    }

    /// Snapshot a host directory into CAS without following symlinks outside the directory.
    ///
    /// Enforces Invariant I7: rejects FIFOs, sockets, device nodes, symlinks escaping `dir`,
    /// multi-hop symlink escapes, and resource limits.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::UnsafePath`], [`CasError::UnsupportedEntryType`],
    /// [`CasError::ProtectedPath`], [`CasError::LimitExceeded`], or [`CasError::Io`].
    pub fn snapshot_directory(
        &self,
        dir: impl AsRef<Path>,
        options: &IngestOptions,
    ) -> Result<SnapshotResult> {
        let _lock = self.objects.lock_shared()?;
        self.snapshot_directory_unlocked(dir.as_ref(), options)
    }

    fn snapshot_directory_unlocked(
        &self,
        dir: &Path,
        options: &IngestOptions,
    ) -> Result<SnapshotResult> {
        let canonical_root = canonicalize_root(dir)?;
        let mut new_blobs: u64 = 0;
        let mut deduplicated_blobs: u64 = 0;

        let (entries, counters) = walk_host_dir_safe(
            &canonical_root,
            &options.limits,
            options.git_dir_policy,
            &options.ignore_names,
            &mut |bytes| {
                let (digest, status) = self.objects.put_blob_with_status_unlocked(bytes)?;
                match status {
                    WriteStatus::Created => new_blobs = new_blobs.saturating_add(1),
                    WriteStatus::Existing => {
                        deduplicated_blobs = deduplicated_blobs.saturating_add(1);
                    }
                }
                Ok(digest)
            },
        )?;

        validate_complete_tree(&entries, &options.limits, options.git_dir_policy)?;
        let tree = self.objects.write_tree_from_flat_unlocked(&entries)?;

        Ok(SnapshotResult {
            tree,
            files: counters.files,
            dirs: counters.dirs,
            symlinks: counters.symlinks,
            total_bytes: counters.total_bytes,
            new_blobs,
            deduplicated_blobs,
        })
    }

    /// Snapshot a host directory and record a new commit advancing `branch`.
    ///
    /// # Errors
    ///
    /// Propagates snapshot, commit, or ref-update errors.
    pub fn commit_directory(
        &self,
        branch: &BranchName,
        dir: impl AsRef<Path>,
        ingest: &IngestOptions,
        commit_options: CommitOptions,
    ) -> Result<CommitResult> {
        let _lock = self.objects.lock_shared()?;
        let snapshot = self.snapshot_directory_unlocked(dir.as_ref(), ingest)?;
        let parents = self.optional_branch_parent(branch)?;
        let commit = self.create_commit_unlocked(snapshot.tree, parents, commit_options)?;
        self.write_branch_ref(branch, commit)?;
        Ok(CommitResult { commit, snapshot })
    }

    /// Validate and ingest an untrusted `.tar` or `.tar.gz` byte payload directly into CAS.
    ///
    /// # Errors
    ///
    /// Rejects traversal (`..`), absolute paths, hard links, special nodes, symlink escapes/chains,
    /// `.git` components (when protected), and byte/count limits.
    pub fn ingest_tar(
        &self,
        data: &[u8],
        compression: Compression,
        options: &IngestOptions,
    ) -> Result<SnapshotResult> {
        let _lock = self.objects.lock_shared()?;
        self.ingest_tar_unlocked(data, compression, options)
    }

    fn ingest_tar_unlocked(
        &self,
        data: &[u8],
        compression: Compression,
        options: &IngestOptions,
    ) -> Result<SnapshotResult> {
        let (entries, stats) =
            archive_io::ingest_tar_entries(&self.objects, data, compression, options)?;
        validate_complete_tree(&entries, &options.limits, options.git_dir_policy)?;
        let tree = self.objects.write_tree_from_flat_unlocked(&entries)?;
        Ok(SnapshotResult {
            tree,
            files: stats.files,
            dirs: stats.dirs,
            symlinks: stats.symlinks,
            total_bytes: stats.total_bytes,
            new_blobs: stats.new_blobs,
            deduplicated_blobs: stats.deduplicated_blobs,
        })
    }

    /// Ingest an untrusted `.tar` / `.tar.gz` stream and commit it onto `branch`.
    ///
    /// # Errors
    ///
    /// Propagates tar validation, commit, or ref-update errors.
    pub fn commit_tar(
        &self,
        branch: &BranchName,
        data: &[u8],
        compression: Compression,
        ingest: &IngestOptions,
        commit_options: CommitOptions,
    ) -> Result<CommitResult> {
        let _lock = self.objects.lock_shared()?;
        let snapshot = self.ingest_tar_unlocked(data, compression, ingest)?;
        let parents = self.optional_branch_parent(branch)?;
        let commit = self.create_commit_unlocked(snapshot.tree, parents, commit_options)?;
        self.write_branch_ref(branch, commit)?;
        Ok(CommitResult { commit, snapshot })
    }

    /// Safely materialize a CAS tree into `dest_dir` enforcing `O_NOFOLLOW` and root confinement.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::DestinationNotEmpty`] in [`CheckoutMode::CleanEmptyDir`] if `dest_dir`
    /// already contains entries, or security/I/O errors on invalid paths or symlinks.
    pub fn checkout_tree(
        &self,
        tree: Digest,
        dest_dir: impl AsRef<Path>,
        options: &CheckoutOptions,
    ) -> Result<CheckoutStats> {
        let entries = self.objects.flatten_tree(tree)?;
        validate_complete_tree(&entries, &options.limits, options.git_dir_policy)?;

        let dest = dest_dir.as_ref();
        fs::create_dir_all(dest)
            .map_err(|e| CasError::io(format!("create checkout dir {}", dest.display()), e))?;
        let canonical_root = canonicalize_root(dest)?;

        if options.mode == CheckoutMode::CleanEmptyDir {
            let mut rd = fs::read_dir(&canonical_root).map_err(|e| {
                CasError::io(format!("read checkout dir {}", canonical_root.display()), e)
            })?;
            if rd.next().is_some() {
                return Err(CasError::DestinationNotEmpty(
                    canonical_root.display().to_string(),
                ));
            }
        }

        let mut stats = CheckoutStats::default();
        let mut dir_modes: Vec<(RelPath, EntryMode)> = Vec::new();

        for (path, entry) in &entries {
            if let FlatEntry::Dir { mode } = entry {
                let _ = create_dir_chain_no_symlinks(&canonical_root, path)?;
                dir_modes.push((path.clone(), *mode));
                stats.dirs_created = stats.dirs_created.saturating_add(1);
            }
        }

        for (path, entry) in &entries {
            if let FlatEntry::File { digest, mode, .. } = entry {
                let bytes = self.objects.get_blob(*digest)?;
                write_file_atomic_nofollow(&canonical_root, path, &bytes, *mode)?;
                stats.files_written = stats.files_written.saturating_add(1);
                stats.bytes_written = stats
                    .bytes_written
                    .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
            }
        }

        for (path, entry) in &entries {
            if let FlatEntry::Symlink { target } = entry {
                create_symlink_nofollow(
                    &canonical_root,
                    path,
                    target,
                    options.limits.max_symlink_depth,
                    options.git_dir_policy,
                )?;
                stats.symlinks_created = stats.symlinks_created.saturating_add(1);
            }
        }

        let mut dir_paths: Vec<RelPath> = dir_modes.iter().map(|(p, _)| p.clone()).collect();
        sort_deepest_first(&mut dir_paths);
        let mode_lookup: BTreeMap<RelPath, EntryMode> = dir_modes.into_iter().collect();
        for dir_path in &dir_paths {
            if let Some(&mode) = mode_lookup.get(dir_path) {
                set_dir_mode_nofollow(&canonical_root, dir_path, mode)?;
            }
        }

        Ok(stats)
    }

    /// Export a complete CAS tree as a deterministic `.tar` or `.tar.gz` archive ready to stream
    /// into a microVM (`CopyToSandbox`).
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`], [`CasError::CorruptObject`], or [`CasError::Io`].
    pub fn export_tree_tar(&self, tree: Digest, compression: Compression) -> Result<Vec<u8>> {
        let entries = self.objects.flatten_tree(tree)?;
        archive_io::pack_entries_to_tar(&self.objects, &entries, compression)
    }

    /// Run mark-and-sweep garbage collection retaining all live branches plus optional extra roots.
    ///
    /// Acquires an exclusive advisory store lock so concurrent commits cannot be pruned mid-flight.
    ///
    /// # Errors
    ///
    /// Returns [`CasError::ObjectNotFound`] or [`CasError::Io`] on failure.
    pub fn gc(&self, extra_commits: &[Digest], extra_trees: &[Digest]) -> Result<GcStats> {
        let _lock = self.objects.lock_exclusive()?;
        let branches = self.list_branches()?;
        let mut commit_roots: Vec<Digest> = branches.into_iter().map(|b| b.head).collect();
        commit_roots.extend_from_slice(extra_commits);
        self.objects.gc_unlocked(&commit_roots, extra_trees)
    }

    pub(crate) fn optional_branch_parent(&self, branch: &BranchName) -> Result<Vec<Digest>> {
        match self.branch_head(branch) {
            Ok(head) => Ok(vec![head]),
            Err(CasError::BranchNotFound(_)) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    fn branch_path(&self, name: &BranchName) -> PathBuf {
        self.objects
            .root()
            .join("refs/branches")
            .join(name.encode_ref_filename())
    }

    fn create_branch_ref_exclusive(&self, name: &BranchName, commit_id: Digest) -> Result<()> {
        let dest = self.branch_path(name);
        let seq = REF_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .objects
            .root()
            .join("tmp")
            .join(format!("ref-{}-{seq}", std::process::id()));

        let res = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| CasError::io(format!("create temp ref {}", tmp.display()), e))?;
            writeln!(file, "{commit_id}")
                .map_err(|e| CasError::io(format!("write temp ref {}", tmp.display()), e))?;
            drop(file);

            match fs::hard_link(&tmp, &dest) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    Err(CasError::BranchExists(name.as_str().to_owned()))
                }
                Err(e) => Err(CasError::io(
                    format!("create branch ref {} -> {}", tmp.display(), dest.display()),
                    e,
                )),
            }
        })();

        let _ = fs::remove_file(&tmp);
        res
    }

    pub(crate) fn write_branch_ref(&self, name: &BranchName, commit_id: Digest) -> Result<()> {
        let dest = self.branch_path(name);
        let seq = REF_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .objects
            .root()
            .join("tmp")
            .join(format!("ref-{}-{seq}", std::process::id()));

        let res = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| CasError::io(format!("create temp ref {}", tmp.display()), e))?;
            writeln!(file, "{commit_id}")
                .map_err(|e| CasError::io(format!("write temp ref {}", tmp.display()), e))?;
            drop(file);

            fs::rename(&tmp, &dest).map_err(|e| {
                CasError::io(
                    format!(
                        "atomic branch update {} -> {}",
                        tmp.display(),
                        dest.display()
                    ),
                    e,
                )
            })?;
            Ok(())
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        res
    }
}

struct AncestorGraph {
    dist: HashMap<Digest, usize>,
    parents: HashMap<Digest, Vec<Digest>>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

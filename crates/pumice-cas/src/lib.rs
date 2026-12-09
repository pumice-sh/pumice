//! Host-side content-addressed storage (CAS) workspace engine for Pumice (Path B-2).
//!
//! Per ADR 0003, Pumice keeps FUSE out of the microVM guest execution hot path and runs
//! content-addressed workspace storage, zero-copy branching, incremental delta diff/sync,
//! and safe reviewable patch/merge-back strictly on the host control plane.
//!
//! All archive ingestion, directory walking, checkout, incremental sync, and host merge-back
//! enforce Invariant I7 hardening: `O_NOFOLLOW`, component-wise `symlink_metadata`, canonical
//! root confinement, multi-hop symlink escape detection, rejection of hardlinks/FIFOs/devices,
//! bounded stream limits, and `.git` directory protection.

mod archive_io;
mod delta;
mod diff;
mod error;
mod git;
mod host_fs;
mod image_store;
mod merge;
mod merge_guard;
mod object;
mod patch;
mod path_guard;
mod remote_sync;
mod safe_tar;
mod store;
mod types;

pub use delta::{DeltaBundle, DeltaPlan, DeltaWrite, SyncOptions, SyncStats, TreeManifest};
pub use diff::{DiffEntry, DiffStats, TreeDiff};
pub use error::{CasError, DriftReason, HostDriftConflict, Result};
pub use git::{
    AllowDirtyWorktree, GitMergeMode, GitMergeResult, GitRepoStatus, GitSnapshotResult,
    inspect_git_repo,
};
pub use image_store::{
    DAX_BLOCK_SIZE_BYTES, IMAGE_CHUNK_SIZE, ImageCasStore, ImageChunkRef, ImageEntryKind,
    ImageGcStats, ImageInputEntry, ImageManifest, ImageManifestEntry, ImageStoreStats,
    ImageTreeInput, PMEM_ALIGNMENT_BYTES, compute_sha256_hex, validate_erofs_dax_superblock,
    validate_image_name,
};
pub use merge::{
    BranchMergeOutcome, MergeBackOptions, MergeBackPlan, MergeBackResult, MergeConflict,
    MergeConflictKind, MergeOutcome, MergeStrategy,
};
pub use merge_guard::{MergeSecurityWarning, classify_high_risk_diff, classify_high_risk_path};
pub use object::{Commit, FlatEntry, GcStats, NodeEntry, ObjectStore, TreeNode};
pub use patch::UnifiedDiffOptions;
pub use safe_tar::{
    ArchiveStats, DEFAULT_MAX_COPY_BYTES, DEFAULT_MAX_COPY_FILES, ExtractLimits,
    extract_tar_file_no_symlinks, extract_tar_safe, validate_guest_path, validate_tar_bytes,
};
pub use store::{
    BranchInfo, CheckoutMode, CheckoutOptions, CheckoutStats, CommitOptions, CommitResult,
    IngestOptions, SnapshotResult, WorkspaceStore,
};
pub use types::{
    BranchName, CasLimits, Compression, DEFAULT_MAX_BYTES, DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES, DEFAULT_MAX_PATH_DEPTH, DEFAULT_MAX_SYMLINK_DEPTH, Digest, DriftPolicy,
    EntryMode, GitDirPolicy, RelPath,
};

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<CasError>();
    assert_send_sync::<Digest>();
    assert_send_sync::<RelPath>();
    assert_send_sync::<BranchName>();
    assert_send_sync::<ObjectStore>();
    assert_send_sync::<WorkspaceStore>();
    assert_send_sync::<ImageCasStore>();
    assert_send_sync::<ImageManifest>();
    assert_send_sync::<ImageGcStats>();
    assert_send_sync::<ImageStoreStats>();
    assert_send_sync::<TreeDiff>();
    assert_send_sync::<DeltaPlan>();
    assert_send_sync::<DeltaBundle>();
    assert_send_sync::<MergeOutcome>();
    assert_send_sync::<MergeBackPlan>();
    assert_send_sync::<MergeBackResult>();
    assert_send_sync::<MergeSecurityWarning>();
    assert_send_sync::<GitMergeResult>();
};

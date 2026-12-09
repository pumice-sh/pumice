use pumice_cas::{
    CasError, Commit, DiffEntry, Digest, DriftReason, FlatEntry, HostDriftConflict, TreeDiff,
};
use pumice_proto::v1::{
    WorkspaceBranchInfo, WorkspaceCommitInfo, WorkspaceDiffEntry, WorkspaceDiffKind,
    WorkspaceDiffStats, WorkspaceDriftEntry,
};

use crate::sandbox_state::SandboxError;

pub(super) fn commit_to_proto(commit_id: Digest, commit: &Commit) -> WorkspaceCommitInfo {
    WorkspaceCommitInfo {
        commit_id: commit_id.to_hex(),
        tree_id: commit.tree.to_hex(),
        parents: commit.parents.iter().map(Digest::to_hex).collect(),
        message: commit.message.clone(),
        author: commit.author.clone().unwrap_or_default(),
        created_at_unix_ms: commit.created_at_unix_ms,
        metadata: commit
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

pub(super) fn branch_to_proto(name: &str, head: Digest, commit: &Commit) -> WorkspaceBranchInfo {
    WorkspaceBranchInfo {
        name: name.to_string(),
        head_commit_id: head.to_hex(),
        tree_id: commit.tree.to_hex(),
        message: commit.message.clone(),
        created_at_unix_ms: commit.created_at_unix_ms,
        metadata: commit
            .metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

fn flat_entry_kind_and_size(entry: &FlatEntry) -> (&'static str, u64) {
    match entry {
        FlatEntry::File { size, .. } => ("file", *size),
        FlatEntry::Symlink { .. } => ("symlink", 0),
        FlatEntry::Dir { .. } => ("dir", 0),
    }
}

pub(super) fn diff_entry_digests(entry: &DiffEntry) -> (Option<String>, Option<String>) {
    match entry {
        DiffEntry::Added { entry, .. } => (None, entry.file_digest().map(|d| d.to_hex())),
        DiffEntry::Deleted { previous, .. } => (previous.file_digest().map(|d| d.to_hex()), None),
        DiffEntry::Modified {
            previous, current, ..
        }
        | DiffEntry::TypeChanged {
            previous, current, ..
        } => (
            previous.file_digest().map(|d| d.to_hex()),
            current.file_digest().map(|d| d.to_hex()),
        ),
    }
}

pub(super) fn diff_entry_to_proto(entry: &DiffEntry) -> WorkspaceDiffEntry {
    match entry {
        DiffEntry::Added { path, entry } => {
            let (kind, size) = flat_entry_kind_and_size(entry);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Added as i32,
                old_kind: String::new(),
                new_kind: kind.to_string(),
                old_size: 0,
                new_size: size,
            }
        }
        DiffEntry::Deleted { path, previous } => {
            let (kind, size) = flat_entry_kind_and_size(previous);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Deleted as i32,
                old_kind: kind.to_string(),
                new_kind: String::new(),
                old_size: size,
                new_size: 0,
            }
        }
        DiffEntry::Modified {
            path,
            previous,
            current,
        }
        | DiffEntry::TypeChanged {
            path,
            previous,
            current,
        } => {
            let (old_kind, old_size) = flat_entry_kind_and_size(previous);
            let (new_kind, new_size) = flat_entry_kind_and_size(current);
            WorkspaceDiffEntry {
                path: path.as_str().to_string(),
                kind: WorkspaceDiffKind::Modified as i32,
                old_kind: old_kind.to_string(),
                new_kind: new_kind.to_string(),
                old_size,
                new_size,
            }
        }
    }
}

pub(super) fn tree_diff_stats_to_proto(diff: &TreeDiff) -> WorkspaceDiffStats {
    let mut bytes_added = 0u64;
    let mut bytes_deleted = 0u64;
    for entry in &diff.entries {
        match entry {
            DiffEntry::Added { entry, .. } => {
                bytes_added = bytes_added.saturating_add(flat_entry_kind_and_size(entry).1);
            }
            DiffEntry::Deleted { previous, .. } => {
                bytes_deleted = bytes_deleted.saturating_add(flat_entry_kind_and_size(previous).1);
            }
            DiffEntry::Modified {
                previous, current, ..
            }
            | DiffEntry::TypeChanged {
                previous, current, ..
            } => {
                bytes_deleted = bytes_deleted.saturating_add(flat_entry_kind_and_size(previous).1);
                bytes_added = bytes_added.saturating_add(flat_entry_kind_and_size(current).1);
            }
        }
    }
    WorkspaceDiffStats {
        added: diff.stats.added,
        deleted: diff.stats.deleted,
        modified: diff.stats.modified + diff.stats.type_changed,
        bytes_added,
        bytes_deleted,
    }
}

pub(super) fn drift_to_proto(conflict: &HostDriftConflict) -> WorkspaceDriftEntry {
    let reason = match conflict.reason {
        DriftReason::ModifiedOnHost => "modified_on_host",
        DriftReason::DeletedOnHost => "deleted_on_host",
        DriftReason::AddedOnHost => "added_on_host",
        DriftReason::TypeChangedOnHost => "type_changed_on_host",
        _ => "host_drift",
    };
    WorkspaceDriftEntry {
        path: conflict.path.as_str().to_string(),
        reason: reason.to_string(),
    }
}

/// Map a [`CasError`] to the corresponding gRPC-friendly [`SandboxError`].
#[must_use]
pub fn map_cas_error(err: CasError) -> SandboxError {
    match err {
        CasError::InvalidDigest(_)
        | CasError::InvalidPath(_)
        | CasError::InvalidBranchName(_)
        | CasError::UnsafePath(_)
        | CasError::UnsafeMergePath { .. }
        | CasError::UnsupportedEntryType { .. }
        | CasError::ProtectedPath(_) => SandboxError::InvalidArgument(err.to_string()),
        CasError::LimitExceeded(_) => SandboxError::ResourceExhausted(err.to_string()),
        CasError::BranchNotFound(_) | CasError::ObjectNotFound { .. } => {
            SandboxError::NotFound(err.to_string())
        }
        CasError::BranchExists(_)
        | CasError::DestinationNotEmpty(_)
        | CasError::HostDrift { .. }
        | CasError::HighRiskMergeBlocked { .. }
        | CasError::DeltaTargetMismatch { .. }
        | CasError::Git { .. } => SandboxError::FailedPrecondition(err.to_string()),
        CasError::CorruptObject { .. } | CasError::Serialization(_) | CasError::Io { .. } => {
            SandboxError::Internal(err.to_string())
        }
        other => SandboxError::Internal(other.to_string()),
    }
}

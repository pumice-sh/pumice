//! Checkpoint storage, multi-level DAG/tree lineage (`C0 -> C1 -> C2 -> ...`),
//! ancestor/descendant refcount tracking, and cached warm baseline (`C0`) registry.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use pumice_proto::v1::CheckpointInfo;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::ensure_private_dir;

/// Label key automatically promoted into [`CheckpointRecord::warm_spec_hash`] on insert.
pub const LABEL_WARM_SPEC_HASH: &str = "pumice.warm_spec_hash";

/// Key uniquely identifying a cached default warm baseline (`C0`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaselineKey {
    pub manifest_digest: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
}

/// Options controlling [`CheckpointStore::remove_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemoveOptions {
    /// Allow removing an active cached default baseline (`C0`) when it has zero live sandboxes.
    pub force: bool,
    /// Atomically remove the target checkpoint and all descendant checkpoints in its subtree,
    /// provided zero checkpoints in the subtree are referenced by live sandboxes.
    pub recursive: bool,
}

/// On-disk metadata persisted inside `<checkpoints_dir>/<checkpoint_id>/meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub id: String,
    pub name: String,
    pub source_sandbox_id: String,
    /// Parent checkpoint ID in the checkpoint tree (`""` for root checkpoints such as `C0`).
    #[serde(default)]
    pub parent_checkpoint_id: String,
    /// Tree depth (`0` for root checkpoints, `parent.depth + 1` for derived checkpoints).
    #[serde(default)]
    pub depth: u32,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub memory_file_bytes: u64,
    pub created_at_unix_ms: u64,
    pub labels: HashMap<String, String>,
    pub asset_version: String,
    pub manifest_digest: String,
    #[serde(default)]
    pub epoch_id: u64,
    #[serde(default)]
    pub default_env: HashMap<String, String>,
    #[serde(default)]
    pub default_cwd: String,
    pub is_default_baseline: bool,
    #[serde(default)]
    pub has_data_drive: bool,
    #[serde(default)]
    pub data_drive_read_only: bool,
    /// Optional deterministic `WarmSpec` hash used for fleet affinity placement.
    #[serde(default)]
    pub warm_spec_hash: Option<String>,
    pub snapshot_path: PathBuf,
    pub mem_file_path: PathBuf,
    /// Direct live sandboxes currently forked from this checkpoint.
    #[serde(skip)]
    pub ref_count: u32,
    /// Direct child checkpoints whose `parent_checkpoint_id == self.id`.
    #[serde(skip)]
    pub child_count: u32,
    /// Total live sandboxes referencing any strict descendant checkpoint in this subtree.
    #[serde(skip)]
    pub descendant_ref_count: u32,
}

impl CheckpointRecord {
    /// Convert this checkpoint record into the gRPC wire [`CheckpointInfo`].
    #[must_use]
    pub fn to_proto(&self) -> CheckpointInfo {
        CheckpointInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            source_sandbox_id: self.source_sandbox_id.clone(),
            vcpu_count: self.vcpu_count,
            mem_size_mib: self.mem_size_mib,
            memory_file_bytes: self.memory_file_bytes,
            created_at_unix_ms: self.created_at_unix_ms,
            ref_count: self.ref_count,
            labels: self.labels.clone(),
            asset_version: self.asset_version.clone(),
            parent_checkpoint_id: self.parent_checkpoint_id.clone(),
            depth: self.depth,
            child_count: self.child_count,
            descendant_ref_count: self.descendant_ref_count,
        }
    }

    /// Directory containing this checkpoint's files (`state.snap`, `mem.bin`, `meta.json`).
    #[must_use]
    pub fn dir(&self) -> Option<&Path> {
        self.snapshot_path.parent()
    }
}

/// Errors returned by [`CheckpointStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("checkpoint '{0}' not found")]
    NotFound(String),
    #[error("checkpoint '{id}' is still referenced by {ref_count} live sandbox(es)")]
    InUse { id: String, ref_count: u32 },
    #[error(
        "checkpoint '{id}' has {child_count} child checkpoint(s) (remove children first or pass \
         recursive=true)"
    )]
    HasChildren { id: String, child_count: u32 },
    #[error(
        "checkpoint '{id}' has {descendant_ref_count} live sandbox(es) referencing descendant \
         checkpoint(s)"
    )]
    SubtreeInUse {
        id: String,
        descendant_ref_count: u32,
    },
    #[error("checkpoint '{0}' is the active warm baseline C0 (pass force=true to remove)")]
    ActiveBaseline(String),
    #[error("internal checkpoint store error: {0}")]
    Internal(String),
}

#[derive(Debug, Default)]
struct StoreInner {
    records: HashMap<String, CheckpointRecord>,
    active_baselines: HashMap<BaselineKey, String>,
}

impl StoreInner {
    fn rebuild_tree_metadata(&mut self) {
        for rec in self.records.values_mut() {
            rec.ref_count = 0;
            rec.child_count = 0;
            rec.descendant_ref_count = 0;
        }

        let parent_links: Vec<(String, String)> = self
            .records
            .values()
            .filter(|r| !r.parent_checkpoint_id.is_empty())
            .map(|r| (r.id.clone(), r.parent_checkpoint_id.clone()))
            .collect();

        for (child_id, parent_id) in &parent_links {
            if child_id == parent_id {
                warn!(
                    checkpoint_id = %child_id,
                    "clearing self-referential parent_checkpoint_id loaded from disk"
                );
                if let Some(rec) = self.records.get_mut(child_id) {
                    rec.parent_checkpoint_id.clear();
                }
                continue;
            }
            if let Some(parent) = self.records.get_mut(parent_id) {
                parent.child_count = parent.child_count.saturating_add(1);
            } else {
                warn!(
                    checkpoint_id = %child_id,
                    parent_checkpoint_id = %parent_id,
                    "checkpoint references missing parent on disk; treating as root depth 0"
                );
            }
        }

        let ids: Vec<String> = self.records.keys().cloned().collect();
        for id in ids {
            let mut depth: u32 = 0;
            let mut visited = HashSet::new();
            visited.insert(id.clone());
            let mut cursor = self
                .records
                .get(&id)
                .map(|r| r.parent_checkpoint_id.clone())
                .unwrap_or_default();

            while !cursor.is_empty() {
                if !visited.insert(cursor.clone()) {
                    warn!(
                        checkpoint_id = %id,
                        cycle_at = %cursor,
                        "detected parent cycle in persisted checkpoints; stopping depth traversal"
                    );
                    break;
                }
                if let Some(parent) = self.records.get(&cursor) {
                    depth = depth.saturating_add(1);
                    cursor = parent.parent_checkpoint_id.clone();
                } else {
                    break;
                }
            }

            if let Some(rec) = self.records.get_mut(&id) {
                rec.depth = depth;
            }
        }
    }

    fn collect_subtree_postorder(&self, root_id: &str) -> Vec<String> {
        if !self.records.contains_key(root_id) {
            return Vec::new();
        }

        let mut children_by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
        for rec in self.records.values() {
            if !rec.parent_checkpoint_id.is_empty() {
                children_by_parent
                    .entry(rec.parent_checkpoint_id.as_str())
                    .or_default()
                    .push(rec.id.as_str());
            }
        }
        for kids in children_by_parent.values_mut() {
            kids.sort_unstable();
        }

        let mut visited: HashSet<String> = HashSet::new();
        let mut order: Vec<String> = Vec::new();
        let mut stack: Vec<(String, bool)> = vec![(root_id.to_string(), false)];
        while let Some((node, expanded)) = stack.pop() {
            if expanded {
                order.push(node);
                continue;
            }
            if !visited.insert(node.clone()) {
                continue;
            }
            stack.push((node.clone(), true));
            if let Some(kids) = children_by_parent.get(node.as_str()) {
                for &kid in kids.iter().rev() {
                    if !visited.contains(kid) {
                        stack.push((kid.to_string(), false));
                    }
                }
            }
        }
        order
    }

    fn collect_subtree_set(&self, root_id: &str) -> HashSet<String> {
        if !self.records.contains_key(root_id) {
            return HashSet::new();
        }
        let mut children_by_parent: HashMap<&str, Vec<&str>> = HashMap::new();
        for rec in self.records.values() {
            if !rec.parent_checkpoint_id.is_empty() {
                children_by_parent
                    .entry(rec.parent_checkpoint_id.as_str())
                    .or_default()
                    .push(rec.id.as_str());
            }
        }
        let mut set = HashSet::new();
        let mut queue = VecDeque::new();
        set.insert(root_id.to_string());
        queue.push_back(root_id.to_string());
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = children_by_parent.get(cur.as_str()) {
                for &kid in kids {
                    if set.insert(kid.to_string()) {
                        queue.push_back(kid.to_string());
                    }
                }
            }
        }
        set
    }
}

/// Thread-safe checkpoint registry with disk persistence, DAG/tree lineage, and ancestor/descendant
/// sandbox refcount enforcement.
#[derive(Debug)]
pub struct CheckpointStore {
    root_dir: PathBuf,
    inner: RwLock<StoreInner>,
}

impl CheckpointStore {
    /// Open (or create) the checkpoint store under `root_dir` and reload any valid persisted
    /// checkpoints from disk.
    pub fn open(root_dir: PathBuf) -> Result<Self> {
        ensure_private_dir(&root_dir)?;
        let mut inner = StoreInner::default();

        if let Ok(entries) = fs::read_dir(&root_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let meta_path = path.join("meta.json");
                let Ok(raw) = fs::read(&meta_path) else {
                    continue;
                };
                match serde_json::from_slice::<CheckpointRecord>(&raw) {
                    Ok(rec) => {
                        if rec.snapshot_path.is_file() && rec.mem_file_path.is_file() {
                            if rec.is_default_baseline && !rec.manifest_digest.is_empty() {
                                let key = BaselineKey {
                                    manifest_digest: rec.manifest_digest.clone(),
                                    vcpu_count: rec.vcpu_count,
                                    mem_size_mib: rec.mem_size_mib,
                                };
                                inner.active_baselines.insert(key, rec.id.clone());
                            }
                            inner.records.insert(rec.id.clone(), rec);
                        } else {
                            warn!(
                                checkpoint_id = %rec.id,
                                "ignoring incomplete checkpoint missing snapshot/mem files"
                            );
                        }
                    }
                    Err(err) => {
                        warn!(
                            path = %meta_path.display(),
                            error = %err,
                            "ignoring unreadable checkpoint metadata"
                        );
                    }
                }
            }
        }

        inner.rebuild_tree_metadata();

        Ok(Self {
            root_dir,
            inner: RwLock::new(inner),
        })
    }

    /// Allocate a directory and canonical `(snapshot_path, mem_file_path)` for a new checkpoint.
    pub fn prepare_checkpoint_paths(&self, checkpoint_id: &str) -> Result<(PathBuf, PathBuf)> {
        validate_checkpoint_id(checkpoint_id)?;
        let dir = self.root_dir.join(checkpoint_id);
        ensure_private_dir(&dir)?;
        Ok((dir.join("state.snap"), dir.join("mem.bin")))
    }

    /// Persist `record` to disk (`meta.json`) and register it in memory, validating any
    /// `parent_checkpoint_id` link atomically and computing authoritative tree `depth`.
    pub fn insert(&self, mut record: CheckpointRecord) -> Result<CheckpointRecord> {
        validate_checkpoint_id(&record.id)?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| anyhow::anyhow!("checkpoint store lock poisoned"))?;

        if guard.records.contains_key(&record.id) {
            bail!("checkpoint '{}' already exists", record.id);
        }
        if !record.parent_checkpoint_id.is_empty() {
            if record.parent_checkpoint_id == record.id {
                bail!("checkpoint '{}' cannot be its own parent", record.id);
            }
            let parent = guard
                .records
                .get(&record.parent_checkpoint_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "parent checkpoint '{}' not found",
                        record.parent_checkpoint_id
                    )
                })?;
            record.depth = parent.depth.saturating_add(1);
        } else {
            record.depth = 0;
        }
        record.ref_count = 0;
        record.child_count = 0;
        record.descendant_ref_count = 0;
        if record.warm_spec_hash.is_none()
            && let Some(hash) = record.labels.get(LABEL_WARM_SPEC_HASH)
            && !hash.trim().is_empty()
        {
            record.warm_spec_hash = Some(hash.trim().to_owned());
        }

        let dir = self.root_dir.join(&record.id);
        ensure_private_dir(&dir)?;

        let meta_path = dir.join("meta.json");
        let tmp_meta_path = dir.join("meta.json.tmp");
        let serialized = serde_json::to_vec_pretty(&record)
            .context("failed to serialize checkpoint metadata")?;
        fs::write(&tmp_meta_path, serialized)
            .with_context(|| format!("failed to write {}", tmp_meta_path.display()))?;
        fs::rename(&tmp_meta_path, &meta_path).with_context(|| {
            format!(
                "failed to persist {} -> {}",
                tmp_meta_path.display(),
                meta_path.display()
            )
        })?;

        if !record.parent_checkpoint_id.is_empty()
            && let Some(parent) = guard.records.get_mut(&record.parent_checkpoint_id)
        {
            parent.child_count = parent.child_count.saturating_add(1);
        }
        if record.is_default_baseline && !record.manifest_digest.is_empty() {
            let key = BaselineKey {
                manifest_digest: record.manifest_digest.clone(),
                vcpu_count: record.vcpu_count,
                mem_size_mib: record.mem_size_mib,
            };
            guard.active_baselines.insert(key, record.id.clone());
        }
        guard.records.insert(record.id.clone(), record.clone());
        Ok(record)
    }

    /// Look up a checkpoint by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<CheckpointRecord> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.records.get(id).cloned())
    }

    /// Look up the cached default warm baseline (`C0`) matching `key`.
    #[must_use]
    pub fn get_baseline(&self, key: &BaselineKey) -> Option<CheckpointRecord> {
        let guard = self.inner.read().ok()?;
        let id = guard.active_baselines.get(key)?;
        guard.records.get(id).cloned()
    }

    /// List checkpoints optionally filtered by `label_selector`.
    #[must_use]
    pub fn list(&self, label_selector: &HashMap<String, String>) -> Vec<CheckpointRecord> {
        self.list_filtered(label_selector, "", "")
    }

    /// List checkpoints filtered by `label_selector`, optional direct `parent_checkpoint_id`,
    /// and optional `ancestor_checkpoint_id` (entire subtree rooted at and including that ID).
    ///
    /// Results are sorted deterministically by `(depth, created_at_unix_ms, id)` so parents
    /// always precede their descendants.
    #[must_use]
    pub fn list_filtered(
        &self,
        label_selector: &HashMap<String, String>,
        parent_checkpoint_id: &str,
        ancestor_checkpoint_id: &str,
    ) -> Vec<CheckpointRecord> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let subtree = (!ancestor_checkpoint_id.is_empty())
            .then(|| guard.collect_subtree_set(ancestor_checkpoint_id));

        let mut items: Vec<CheckpointRecord> = guard
            .records
            .values()
            .filter(|rec| {
                let labels_ok = label_selector
                    .iter()
                    .all(|(k, v)| rec.labels.get(k).is_some_and(|rv| rv == v));
                let parent_ok = parent_checkpoint_id.is_empty()
                    || rec.parent_checkpoint_id == parent_checkpoint_id;
                let ancestor_ok = subtree.as_ref().is_none_or(|s| s.contains(&rec.id));
                labels_ok && parent_ok && ancestor_ok
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            a.depth
                .cmp(&b.depth)
                .then_with(|| a.created_at_unix_ms.cmp(&b.created_at_unix_ms))
                .then_with(|| a.id.cmp(&b.id))
        });
        items
    }

    /// Atomically increment the live sandbox reference count for `checkpoint_id` (and
    /// `descendant_ref_count` on every ancestor up to the tree root) and return a snapshot of its
    /// metadata.
    pub fn acquire_ref(&self, checkpoint_id: &str) -> Result<CheckpointRecord, CheckpointError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| CheckpointError::Internal("lock poisoned".to_string()))?;
        let (snapshot, mut ancestor_id) = {
            let rec = guard
                .records
                .get_mut(checkpoint_id)
                .ok_or_else(|| CheckpointError::NotFound(checkpoint_id.to_string()))?;
            rec.ref_count = rec.ref_count.saturating_add(1);
            (rec.clone(), rec.parent_checkpoint_id.clone())
        };

        let mut visited = HashSet::new();
        visited.insert(checkpoint_id.to_string());
        while !ancestor_id.is_empty() && visited.insert(ancestor_id.clone()) {
            let Some(parent) = guard.records.get_mut(&ancestor_id) else {
                break;
            };
            parent.descendant_ref_count = parent.descendant_ref_count.saturating_add(1);
            ancestor_id = parent.parent_checkpoint_id.clone();
        }

        Ok(snapshot)
    }

    /// Decrement the live sandbox reference count for `checkpoint_id` and propagate the decrement
    /// to `descendant_ref_count` on every ancestor up to the tree root.
    pub fn release_ref(&self, checkpoint_id: &str) {
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        let mut ancestor_id = {
            let Some(rec) = guard.records.get_mut(checkpoint_id) else {
                return;
            };
            if rec.ref_count == 0 {
                return;
            }
            rec.ref_count -= 1;
            rec.parent_checkpoint_id.clone()
        };

        let mut visited = HashSet::new();
        visited.insert(checkpoint_id.to_string());
        while !ancestor_id.is_empty() && visited.insert(ancestor_id.clone()) {
            let Some(parent) = guard.records.get_mut(&ancestor_id) else {
                break;
            };
            parent.descendant_ref_count = parent.descendant_ref_count.saturating_sub(1);
            ancestor_id = parent.parent_checkpoint_id.clone();
        }
    }

    /// Remove a single leaf checkpoint if it has zero live sandbox references, zero child
    /// checkpoints, and is not an active `C0` baseline unless `force == true`.
    pub fn remove(&self, checkpoint_id: &str, force: bool) -> Result<(), CheckpointError> {
        let _ = self.remove_with_options(
            checkpoint_id,
            RemoveOptions {
                force,
                recursive: false,
            },
        )?;
        Ok(())
    }

    /// Remove `checkpoint_id` (and optionally its entire descendant subtree when
    /// `opts.recursive == true`), returning all removed checkpoint IDs in post-order
    /// (descendants first, target last).
    ///
    /// Safety invariants enforced atomically under the store write lock:
    /// - Removal ALWAYS fails if the target or any node in a recursive subtree has live sandboxes
    ///   (`ref_count > 0`), even when `opts.force == true`.
    /// - Non-recursive removal ALWAYS fails if `child_count > 0`, even when `opts.force == true`.
    /// - Removing an active default baseline `C0` (directly or inside a recursive subtree) requires
    ///   `opts.force == true`.
    pub fn remove_with_options(
        &self,
        checkpoint_id: &str,
        opts: RemoveOptions,
    ) -> Result<Vec<String>, CheckpointError> {
        let removed_records: Vec<CheckpointRecord> = {
            let mut guard = self
                .inner
                .write()
                .map_err(|_| CheckpointError::Internal("lock poisoned".to_string()))?;
            let target = guard
                .records
                .get(checkpoint_id)
                .ok_or_else(|| CheckpointError::NotFound(checkpoint_id.to_string()))?;

            if target.ref_count > 0 {
                return Err(CheckpointError::InUse {
                    id: checkpoint_id.to_string(),
                    ref_count: target.ref_count,
                });
            }

            let target_parent_id = target.parent_checkpoint_id.clone();

            let ids_to_remove: Vec<String> = if opts.recursive {
                let postorder = guard.collect_subtree_postorder(checkpoint_id);
                let mut descendant_busy: u32 = 0;
                for id in &postorder {
                    if let Some(rec) = guard.records.get(id)
                        && id != checkpoint_id
                    {
                        descendant_busy = descendant_busy.saturating_add(rec.ref_count);
                    }
                }
                if descendant_busy > 0 {
                    return Err(CheckpointError::SubtreeInUse {
                        id: checkpoint_id.to_string(),
                        descendant_ref_count: descendant_busy,
                    });
                }
                if !opts.force {
                    for id in &postorder {
                        if guard.active_baselines.values().any(|v| v == id) {
                            return Err(CheckpointError::ActiveBaseline(id.clone()));
                        }
                    }
                }
                postorder
            } else {
                if target.child_count > 0 {
                    return Err(CheckpointError::HasChildren {
                        id: checkpoint_id.to_string(),
                        child_count: target.child_count,
                    });
                }
                if target.descendant_ref_count > 0 {
                    return Err(CheckpointError::SubtreeInUse {
                        id: checkpoint_id.to_string(),
                        descendant_ref_count: target.descendant_ref_count,
                    });
                }
                let is_active_baseline =
                    guard.active_baselines.values().any(|v| v == checkpoint_id);
                if is_active_baseline && !opts.force {
                    return Err(CheckpointError::ActiveBaseline(checkpoint_id.to_string()));
                }
                vec![checkpoint_id.to_string()]
            };

            if !target_parent_id.is_empty()
                && let Some(parent) = guard.records.get_mut(&target_parent_id)
            {
                parent.child_count = parent.child_count.saturating_sub(1);
            }

            let remove_set: HashSet<&str> = ids_to_remove.iter().map(String::as_str).collect();
            guard
                .active_baselines
                .retain(|_, v| !remove_set.contains(v.as_str()));

            let mut removed = Vec::with_capacity(ids_to_remove.len());
            for id in ids_to_remove {
                if let Some(rec) = guard.records.remove(&id) {
                    removed.push(rec);
                }
            }
            removed
        };

        let mut removed_ids = Vec::with_capacity(removed_records.len());
        for rec in removed_records {
            if let Some(dir) = rec.dir() {
                let _ = fs::remove_dir_all(dir);
            }
            removed_ids.push(rec.id);
        }
        Ok(removed_ids)
    }
}

fn validate_checkpoint_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.contains('/')
        || id.contains('\\')
        || id.contains('\0')
    {
        bail!("invalid checkpoint id '{id}'");
    }
    Ok(())
}

/// Current Unix timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_dummy_checkpoint_with_parent(
        store: &CheckpointStore,
        id: &str,
        parent_id: &str,
        is_baseline: bool,
    ) -> CheckpointRecord {
        let (snap, mem) = store.prepare_checkpoint_paths(id).unwrap();
        fs::write(&snap, b"snap").unwrap();
        fs::write(&mem, b"memory-bytes").unwrap();
        let rec = CheckpointRecord {
            id: id.to_string(),
            name: id.to_string(),
            source_sandbox_id: "sb-src".to_string(),
            parent_checkpoint_id: parent_id.to_string(),
            depth: 0,
            vcpu_count: 2,
            mem_size_mib: 512,
            memory_file_bytes: 12,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::from([("env".to_string(), "test".to_string())]),
            asset_version: "v1".to_string(),
            manifest_digest: "abc123".to_string(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: is_baseline,
            has_data_drive: false,
            data_drive_read_only: false,
            warm_spec_hash: None,
            snapshot_path: snap,
            mem_file_path: mem,
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        };
        store.insert(rec).unwrap()
    }

    fn write_dummy_checkpoint(
        store: &CheckpointStore,
        id: &str,
        is_baseline: bool,
    ) -> CheckpointRecord {
        write_dummy_checkpoint_with_parent(store, id, "", is_baseline)
    }

    #[test]
    fn refcount_blocks_checkpoint_removal_even_with_force() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();
        write_dummy_checkpoint(&store, "cp-1", false);

        let acquired = store.acquire_ref("cp-1").unwrap();
        assert_eq!(acquired.ref_count, 1);

        assert!(matches!(
            store.remove("cp-1", false),
            Err(CheckpointError::InUse { ref_count: 1, .. })
        ));
        assert!(matches!(
            store.remove("cp-1", true),
            Err(CheckpointError::InUse { ref_count: 1, .. })
        ));

        store.release_ref("cp-1");
        store.remove("cp-1", false).unwrap();
        assert!(store.get("cp-1").is_none());
    }

    #[test]
    fn active_baseline_requires_force_and_persists_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("checkpoints");
        let store = CheckpointStore::open(dir.clone()).unwrap();
        write_dummy_checkpoint(&store, "cp-c0", true);

        let key = BaselineKey {
            manifest_digest: "abc123".to_string(),
            vcpu_count: 2,
            mem_size_mib: 512,
        };
        assert_eq!(store.get_baseline(&key).unwrap().id, "cp-c0");

        let reopened = CheckpointStore::open(dir).unwrap();
        assert_eq!(reopened.get_baseline(&key).unwrap().id, "cp-c0");

        assert!(matches!(
            reopened.remove("cp-c0", false),
            Err(CheckpointError::ActiveBaseline(_))
        ));

        reopened.remove("cp-c0", true).unwrap();
        assert!(reopened.get_baseline(&key).is_none());
    }

    #[test]
    fn tree_lineage_refcounts_gc_guards_and_recursive_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("checkpoints");
        let store = CheckpointStore::open(dir.clone()).unwrap();

        let c0 = write_dummy_checkpoint_with_parent(&store, "cp-c0", "", true);
        let c1 = write_dummy_checkpoint_with_parent(&store, "cp-c1", "cp-c0", false);
        let c1b = write_dummy_checkpoint_with_parent(&store, "cp-c1b", "cp-c0", false);
        let c2 = write_dummy_checkpoint_with_parent(&store, "cp-c2", "cp-c1", false);

        assert_eq!(c0.depth, 0);
        assert_eq!(c1.depth, 1);
        assert_eq!(c1b.depth, 1);
        assert_eq!(c2.depth, 2);

        assert_eq!(store.get("cp-c0").unwrap().child_count, 2);
        assert_eq!(store.get("cp-c1").unwrap().child_count, 1);
        assert_eq!(store.get("cp-c2").unwrap().child_count, 0);

        let c2_ref = store.acquire_ref("cp-c2").unwrap();
        assert_eq!(c2_ref.ref_count, 1);
        assert_eq!(store.get("cp-c1").unwrap().ref_count, 0);
        assert_eq!(store.get("cp-c1").unwrap().descendant_ref_count, 1);
        assert_eq!(store.get("cp-c0").unwrap().ref_count, 0);
        assert_eq!(store.get("cp-c0").unwrap().descendant_ref_count, 1);

        assert!(matches!(
            store.remove("cp-c1", true),
            Err(CheckpointError::HasChildren { child_count: 1, .. })
        ));

        assert!(matches!(
            store.remove_with_options(
                "cp-c1",
                RemoveOptions {
                    force: true,
                    recursive: true,
                }
            ),
            Err(CheckpointError::SubtreeInUse {
                descendant_ref_count: 1,
                ..
            })
        ));
        assert!(matches!(
            store.remove_with_options(
                "cp-c0",
                RemoveOptions {
                    force: true,
                    recursive: true,
                }
            ),
            Err(CheckpointError::SubtreeInUse {
                descendant_ref_count: 1,
                ..
            })
        ));
        assert!(store.get("cp-c0").is_some());
        assert!(store.get("cp-c1").is_some());
        assert!(store.get("cp-c1b").is_some());
        assert!(store.get("cp-c2").is_some());

        let direct_c0_children = store.list_filtered(&HashMap::new(), "cp-c0", "");
        let direct_ids: Vec<&str> = direct_c0_children.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(direct_ids, vec!["cp-c1", "cp-c1b"]);

        let c1_subtree = store.list_filtered(&HashMap::new(), "", "cp-c1");
        let c1_sub_ids: Vec<&str> = c1_subtree.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(c1_sub_ids, vec!["cp-c1", "cp-c2"]);

        store.release_ref("cp-c2");
        store.release_ref("cp-c2");
        assert_eq!(store.get("cp-c2").unwrap().ref_count, 0);
        assert_eq!(store.get("cp-c1").unwrap().descendant_ref_count, 0);
        assert_eq!(store.get("cp-c0").unwrap().descendant_ref_count, 0);

        let reopened = CheckpointStore::open(dir).unwrap();
        assert_eq!(reopened.get("cp-c0").unwrap().child_count, 2);
        assert_eq!(reopened.get("cp-c1").unwrap().parent_checkpoint_id, "cp-c0");
        assert_eq!(reopened.get("cp-c1").unwrap().depth, 1);
        assert_eq!(reopened.get("cp-c2").unwrap().parent_checkpoint_id, "cp-c1");
        assert_eq!(reopened.get("cp-c2").unwrap().depth, 2);

        let removed_c1 = reopened
            .remove_with_options(
                "cp-c1",
                RemoveOptions {
                    force: false,
                    recursive: true,
                },
            )
            .unwrap();
        assert_eq!(removed_c1, vec!["cp-c2", "cp-c1"]);
        assert_eq!(reopened.get("cp-c0").unwrap().child_count, 1);

        assert!(matches!(
            reopened.remove_with_options(
                "cp-c0",
                RemoveOptions {
                    force: false,
                    recursive: true,
                }
            ),
            Err(CheckpointError::ActiveBaseline(ref id)) if id == "cp-c0"
        ));
        assert!(reopened.get("cp-c1b").is_some());

        let removed_c0 = reopened
            .remove_with_options(
                "cp-c0",
                RemoveOptions {
                    force: true,
                    recursive: true,
                },
            )
            .unwrap();
        assert_eq!(removed_c0, vec!["cp-c1b", "cp-c0"]);
        assert!(reopened.list(&HashMap::new()).is_empty());
    }

    #[test]
    fn insert_rejects_missing_parent_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();
        let (snap, mem) = store.prepare_checkpoint_paths("cp-orphan").unwrap();
        fs::write(&snap, b"s").unwrap();
        fs::write(&mem, b"m").unwrap();
        let rec = CheckpointRecord {
            id: "cp-orphan".to_string(),
            name: "orphan".to_string(),
            source_sandbox_id: "sb-1".to_string(),
            parent_checkpoint_id: "cp-does-not-exist".to_string(),
            depth: 1,
            vcpu_count: 1,
            mem_size_mib: 256,
            memory_file_bytes: 1,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::new(),
            asset_version: "v1".to_string(),
            manifest_digest: "d".to_string(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: String::new(),
            is_default_baseline: false,
            has_data_drive: false,
            data_drive_read_only: false,
            warm_spec_hash: None,
            snapshot_path: snap,
            mem_file_path: mem,
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        };
        let _ = store.insert(rec).unwrap_err();
    }

    #[test]
    fn insert_rejections_do_not_create_orphan_dirs_and_reject_bad_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("checkpoints");
        let store = CheckpointStore::open(root.clone()).unwrap();

        let make_rec = |id: &str, parent: &str| CheckpointRecord {
            id: id.to_string(),
            name: id.to_string(),
            source_sandbox_id: "sb-1".to_string(),
            parent_checkpoint_id: parent.to_string(),
            depth: 0,
            vcpu_count: 1,
            mem_size_mib: 128,
            memory_file_bytes: 1,
            created_at_unix_ms: now_unix_ms(),
            labels: HashMap::new(),
            asset_version: "v1".to_string(),
            manifest_digest: "d".to_string(),
            epoch_id: 0,
            default_env: HashMap::new(),
            default_cwd: "/".to_string(),
            is_default_baseline: false,
            has_data_drive: false,
            data_drive_read_only: false,
            warm_spec_hash: None,
            snapshot_path: root.join(id).join("state.snap"),
            mem_file_path: root.join(id).join("mem.bin"),
            ref_count: 0,
            child_count: 0,
            descendant_ref_count: 0,
        };

        let _ = store
            .insert(make_rec("cp-missing-parent", "cp-nope"))
            .unwrap_err();
        assert!(!root.join("cp-missing-parent").exists());

        let _ = store.insert(make_rec("cp-self", "cp-self")).unwrap_err();
        assert!(!root.join("cp-self").exists());

        for bad_id in ["", ".", "..", "../escape", "a/b", "a\\b"] {
            let _ = store.prepare_checkpoint_paths(bad_id).unwrap_err();
            let _ = store.insert(make_rec(bad_id, "")).unwrap_err();
        }
    }

    #[test]
    fn reopen_handles_corrupted_parent_cycle_and_missing_parent_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("checkpoints");
        fs::create_dir_all(root.join("cp-a")).unwrap();
        fs::create_dir_all(root.join("cp-b")).unwrap();
        fs::create_dir_all(root.join("cp-orphan")).unwrap();

        let write_raw = |id: &str, parent: &str| {
            let dir = root.join(id);
            let snap = dir.join("state.snap");
            let mem = dir.join("mem.bin");
            fs::write(&snap, b"s").unwrap();
            fs::write(&mem, b"m").unwrap();
            let rec = CheckpointRecord {
                id: id.to_string(),
                name: id.to_string(),
                source_sandbox_id: "sb-1".to_string(),
                parent_checkpoint_id: parent.to_string(),
                depth: 99,
                vcpu_count: 1,
                mem_size_mib: 128,
                memory_file_bytes: 1,
                created_at_unix_ms: 100,
                labels: HashMap::new(),
                asset_version: "v1".to_string(),
                manifest_digest: "d".to_string(),
                epoch_id: 0,
                default_env: HashMap::new(),
                default_cwd: "/".to_string(),
                is_default_baseline: false,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: snap,
                mem_file_path: mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            };
            fs::write(dir.join("meta.json"), serde_json::to_vec(&rec).unwrap()).unwrap();
        };

        write_raw("cp-a", "cp-b");
        write_raw("cp-b", "cp-a");
        write_raw("cp-orphan", "cp-gone");

        let store = CheckpointStore::open(root).unwrap();
        assert_eq!(store.get("cp-orphan").unwrap().depth, 0);
        assert_eq!(store.get("cp-a").unwrap().child_count, 1);
        assert_eq!(store.get("cp-b").unwrap().child_count, 1);

        let _ = store.acquire_ref("cp-a").unwrap();
        assert_eq!(store.get("cp-a").unwrap().ref_count, 1);
        assert_eq!(store.get("cp-b").unwrap().descendant_ref_count, 1);
        assert!(matches!(
            store.remove_with_options(
                "cp-b",
                RemoveOptions {
                    force: true,
                    recursive: true,
                }
            ),
            Err(CheckpointError::SubtreeInUse { .. })
        ));
        store.release_ref("cp-a");
        assert_eq!(store.get("cp-a").unwrap().ref_count, 0);
        assert_eq!(store.get("cp-b").unwrap().descendant_ref_count, 0);

        let removed = store
            .remove_with_options(
                "cp-a",
                RemoveOptions {
                    force: false,
                    recursive: true,
                },
            )
            .unwrap();
        assert_eq!(removed, vec!["cp-b", "cp-a"]);
        assert!(store.get("cp-a").is_none());
        assert!(store.get("cp-b").is_none());
    }

    #[test]
    fn concurrent_dag_insert_refcount_and_recursive_gc_preserves_invariants() {
        use std::sync::Arc;
        use std::thread;

        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(CheckpointStore::open(tmp.path().join("checkpoints")).unwrap());
        write_dummy_checkpoint_with_parent(&store, "cp-root", "", false);

        let mut handles = Vec::new();
        for t in 0..6usize {
            let st = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                for i in 0..8usize {
                    let c1 = format!("cp-t{t}-i{i}");
                    let c2 = format!("cp-t{t}-i{i}-leaf");
                    write_dummy_checkpoint_with_parent(&st, &c1, "cp-root", false);
                    write_dummy_checkpoint_with_parent(&st, &c2, &c1, false);

                    let _ = st.acquire_ref(&c2).unwrap();
                    assert!(matches!(
                        st.remove_with_options(
                            &c1,
                            RemoveOptions {
                                force: true,
                                recursive: true,
                            }
                        ),
                        Err(CheckpointError::SubtreeInUse { .. })
                    ));
                    let _ = st.list_filtered(&HashMap::new(), "", "cp-root");
                    st.release_ref(&c2);

                    let removed = st
                        .remove_with_options(
                            &c1,
                            RemoveOptions {
                                force: false,
                                recursive: true,
                            },
                        )
                        .unwrap();
                    assert_eq!(removed, vec![c2, c1]);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        let root = store.get("cp-root").unwrap();
        assert_eq!(root.ref_count, 0);
        assert_eq!(root.child_count, 0);
        assert_eq!(root.descendant_ref_count, 0);
        store.remove("cp-root", false).unwrap();
        assert!(store.list(&HashMap::new()).is_empty());
    }

    #[test]
    fn baseline_store_separates_ext4_and_erofs_c0_keys_across_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();

        let ext4_digest = "a".repeat(64);
        let erofs_digest = "b".repeat(64);

        let (ext4_snap, ext4_mem) = store.prepare_checkpoint_paths("ckpt-ext4-c0").unwrap();
        fs::write(&ext4_snap, b"snap-ext4").unwrap();
        fs::write(&ext4_mem, b"mem-ext4").unwrap();
        store
            .insert(CheckpointRecord {
                id: "ckpt-ext4-c0".to_string(),
                name: "ext4-c0".to_string(),
                source_sandbox_id: "sb-ext4".to_string(),
                parent_checkpoint_id: String::new(),
                depth: 0,
                vcpu_count: 1,
                mem_size_mib: 256,
                memory_file_bytes: 8,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::new(),
                asset_version: "dual-v1".to_string(),
                manifest_digest: ext4_digest.clone(),
                epoch_id: 1,
                default_env: HashMap::new(),
                default_cwd: String::new(),
                is_default_baseline: true,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: ext4_snap,
                mem_file_path: ext4_mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            })
            .unwrap();

        let (erofs_snap, erofs_mem) = store.prepare_checkpoint_paths("ckpt-erofs-c0").unwrap();
        fs::write(&erofs_snap, b"snap-erofs").unwrap();
        fs::write(&erofs_mem, b"mem-erofs").unwrap();
        store
            .insert(CheckpointRecord {
                id: "ckpt-erofs-c0".to_string(),
                name: "erofs-c0".to_string(),
                source_sandbox_id: "sb-erofs".to_string(),
                parent_checkpoint_id: String::new(),
                depth: 0,
                vcpu_count: 1,
                mem_size_mib: 256,
                memory_file_bytes: 9,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::new(),
                asset_version: "dual-v1".to_string(),
                manifest_digest: erofs_digest.clone(),
                epoch_id: 1,
                default_env: HashMap::new(),
                default_cwd: String::new(),
                is_default_baseline: true,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: erofs_snap,
                mem_file_path: erofs_mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            })
            .unwrap();

        let reopened = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();
        let ext4_hit = reopened
            .get_baseline(&BaselineKey {
                manifest_digest: ext4_digest,
                vcpu_count: 1,
                mem_size_mib: 256,
            })
            .expect("ext4 C0 baseline hit");
        let erofs_hit = reopened
            .get_baseline(&BaselineKey {
                manifest_digest: erofs_digest,
                vcpu_count: 1,
                mem_size_mib: 256,
            })
            .expect("erofs C0 baseline hit");
        assert_eq!(ext4_hit.id, "ckpt-ext4-c0");
        assert_eq!(erofs_hit.id, "ckpt-erofs-c0");
    }

    #[test]
    fn warm_spec_hash_promotes_from_label_and_defaults_none_on_legacy_json() {
        let tmp = tempfile::tempdir().unwrap();
        let store = CheckpointStore::open(tmp.path().join("checkpoints")).unwrap();
        let (snap, mem) = store.prepare_checkpoint_paths("cp-warm").unwrap();
        fs::write(&snap, b"s").unwrap();
        fs::write(&mem, b"m").unwrap();
        let inserted = store
            .insert(CheckpointRecord {
                id: "cp-warm".to_string(),
                name: "warm".to_string(),
                source_sandbox_id: "sb-1".to_string(),
                parent_checkpoint_id: String::new(),
                depth: 0,
                vcpu_count: 2,
                mem_size_mib: 512,
                memory_file_bytes: 1,
                created_at_unix_ms: now_unix_ms(),
                labels: HashMap::from([(
                    LABEL_WARM_SPEC_HASH.to_string(),
                    "sha256:warmabc".to_string(),
                )]),
                asset_version: "v1".to_string(),
                manifest_digest: "d".to_string(),
                epoch_id: 0,
                default_env: HashMap::new(),
                default_cwd: String::new(),
                is_default_baseline: true,
                has_data_drive: false,
                data_drive_read_only: false,
                warm_spec_hash: None,
                snapshot_path: snap,
                mem_file_path: mem,
                ref_count: 0,
                child_count: 0,
                descendant_ref_count: 0,
            })
            .unwrap();
        assert_eq!(inserted.warm_spec_hash.as_deref(), Some("sha256:warmabc"));

        let legacy_json = r#"{
            "id": "cp-legacy",
            "name": "legacy",
            "source_sandbox_id": "sb-0",
            "vcpu_count": 2,
            "mem_size_mib": 512,
            "memory_file_bytes": 1,
            "created_at_unix_ms": 1,
            "labels": {},
            "asset_version": "v1",
            "manifest_digest": "d",
            "is_default_baseline": false,
            "snapshot_path": "/tmp/s",
            "mem_file_path": "/tmp/m"
        }"#;
        let parsed: CheckpointRecord = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.warm_spec_hash, None);
    }
}

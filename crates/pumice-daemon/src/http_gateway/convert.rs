use std::collections::{BTreeMap, HashMap};

use pumice_proto::v1::{
    CacheBaseInfo, CapabilityFlags, CheckpointInfo, CommandExit, CommandExitStatus,
    CreateSandboxRequest, DiffWorkspaceRequest, DiffWorkspaceResponse, DiskCloneMethod, DiskInfo,
    ForkSandboxRequest, ForkWorkspaceBranchRequest, MergeBackWorkspaceRequest,
    MergeBackWorkspaceResponse, NetworkConfig, PersistentDiskConfig, ProxyUpstreamTlsMode,
    PtySessionInfo, PtySessionState, SandboxDiskInfo, SandboxInfo, SandboxNetworkInfo,
    SandboxState, SandboxWorkspaceInfo, SecretPlaceholderConfig, SnapshotWorkspaceRequest,
    SnapshotWorkspaceResponse, SyncWorkspaceFromSandboxRequest, SyncWorkspaceFromSandboxResponse,
    SyncWorkspaceToSandboxRequest, SyncWorkspaceToSandboxResponse, WorkspaceBranchInfo,
    WorkspaceCommitInfo, WorkspaceConfig, WorkspaceDiffEntry, WorkspaceDiffKind,
    WorkspaceDiffStats, WorkspaceDriftEntry, WorkspaceDriftPolicy, WorkspaceGitMergeMode,
};

use super::types::{
    CacheBaseInfoJson, CapabilityFlagsJson, CheckpointInfoJson, CommandExitJson,
    CommandExitStatusJson, CreateSandboxRequestJson, DiffWorkspaceRequestJson,
    DiffWorkspaceResponseJson, DiskCloneMethodJson, DiskInfoJson, ForkSandboxRequestJson,
    ForkWorkspaceBranchRequestJson, MergeBackWorkspaceRequestJson, MergeBackWorkspaceResponseJson,
    NetworkConfigJson, PersistentDiskConfigJson, ProxyUpstreamTlsModeJson, PtySessionInfoJson,
    PtySessionStateJson, SandboxDiskInfoJson, SandboxInfoJson, SandboxNetworkInfoJson,
    SandboxStateJson, SandboxWorkspaceInfoJson, SecretPlaceholderConfigJson,
    SnapshotWorkspaceRequestJson, SnapshotWorkspaceResponseJson, SyncWorkspaceFromRequestJson,
    SyncWorkspaceFromResponseJson, SyncWorkspaceToRequestJson, SyncWorkspaceToResponseJson,
    WorkspaceBranchInfoJson, WorkspaceCommitInfoJson, WorkspaceConfigJson, WorkspaceDiffEntryJson,
    WorkspaceDiffKindJson, WorkspaceDiffStatsJson, WorkspaceDriftEntryJson,
    WorkspaceDriftPolicyJson, WorkspaceGitMergeModeJson,
};

fn btree_to_hash(map: BTreeMap<String, String>) -> HashMap<String, String> {
    map.into_iter().collect()
}

fn hash_to_btree(map: HashMap<String, String>) -> BTreeMap<String, String> {
    map.into_iter().collect()
}

impl From<CapabilityFlags> for CapabilityFlagsJson {
    fn from(flags: CapabilityFlags) -> Self {
        Self {
            warm_base_fork: flags.warm_base_fork,
            in_place_rollback: flags.in_place_rollback,
            virtio_console_shm: flags.virtio_console_shm,
            pure_ram_overlay: flags.pure_ram_overlay,
            file_copy: flags.file_copy,
            mcp_server: flags.mcp_server,
            user_space_network: flags.user_space_network,
            interactive_pty: flags.interactive_pty,
            workspace_cow: flags.workspace_cow,
        }
    }
}

pub(crate) fn sandbox_state_from_i32(raw: i32) -> SandboxStateJson {
    match SandboxState::try_from(raw).unwrap_or(SandboxState::Unspecified) {
        SandboxState::Unspecified => SandboxStateJson::Unspecified,
        SandboxState::Starting => SandboxStateJson::Starting,
        SandboxState::Ready => SandboxStateJson::Ready,
        SandboxState::Running => SandboxStateJson::Running,
        SandboxState::Checkpointing => SandboxStateJson::Checkpointing,
        SandboxState::RollingBack => SandboxStateJson::RollingBack,
        SandboxState::Stopping => SandboxStateJson::Stopping,
        SandboxState::Stopped => SandboxStateJson::Stopped,
        SandboxState::Failed => SandboxStateJson::Failed,
    }
}

pub(crate) fn command_exit_status_from_i32(raw: i32) -> CommandExitStatusJson {
    match CommandExitStatus::try_from(raw).unwrap_or(CommandExitStatus::Unspecified) {
        CommandExitStatus::Unspecified => CommandExitStatusJson::Unspecified,
        CommandExitStatus::Exited => CommandExitStatusJson::Exited,
        CommandExitStatus::Signaled => CommandExitStatusJson::Signaled,
        CommandExitStatus::Cancelled => CommandExitStatusJson::Cancelled,
        CommandExitStatus::TimedOut => CommandExitStatusJson::TimedOut,
        CommandExitStatus::SpawnError => CommandExitStatusJson::SpawnError,
    }
}

fn tls_mode_from_i32(raw: i32) -> ProxyUpstreamTlsModeJson {
    match ProxyUpstreamTlsMode::try_from(raw).unwrap_or(ProxyUpstreamTlsMode::Unspecified) {
        ProxyUpstreamTlsMode::Unspecified => ProxyUpstreamTlsModeJson::Unspecified,
        ProxyUpstreamTlsMode::AllAllowlisted => ProxyUpstreamTlsModeJson::AllAllowlisted,
        ProxyUpstreamTlsMode::MatchedHosts => ProxyUpstreamTlsModeJson::MatchedHosts,
    }
}

const fn tls_mode_to_i32(mode: ProxyUpstreamTlsModeJson) -> i32 {
    match mode {
        ProxyUpstreamTlsModeJson::Unspecified => ProxyUpstreamTlsMode::Unspecified as i32,
        ProxyUpstreamTlsModeJson::AllAllowlisted => ProxyUpstreamTlsMode::AllAllowlisted as i32,
        ProxyUpstreamTlsModeJson::MatchedHosts => ProxyUpstreamTlsMode::MatchedHosts as i32,
    }
}

fn pty_state_from_i32(raw: i32) -> PtySessionStateJson {
    match PtySessionState::try_from(raw).unwrap_or(PtySessionState::Unspecified) {
        PtySessionState::Unspecified => PtySessionStateJson::Unspecified,
        PtySessionState::Attached => PtySessionStateJson::Attached,
        PtySessionState::Detached => PtySessionStateJson::Detached,
        PtySessionState::Exited => PtySessionStateJson::Exited,
    }
}

pub(crate) fn disk_clone_method_from_i32(raw: i32) -> DiskCloneMethodJson {
    match DiskCloneMethod::try_from(raw).unwrap_or(DiskCloneMethod::Unspecified) {
        DiskCloneMethod::Unspecified => DiskCloneMethodJson::Unspecified,
        DiskCloneMethod::Reflink => DiskCloneMethodJson::Reflink,
        DiskCloneMethod::SparseCopy => DiskCloneMethodJson::SparseCopy,
    }
}

fn diff_kind_from_i32(raw: i32) -> WorkspaceDiffKindJson {
    match WorkspaceDiffKind::try_from(raw).unwrap_or(WorkspaceDiffKind::Unspecified) {
        WorkspaceDiffKind::Unspecified => WorkspaceDiffKindJson::Unspecified,
        WorkspaceDiffKind::Added => WorkspaceDiffKindJson::Added,
        WorkspaceDiffKind::Deleted => WorkspaceDiffKindJson::Deleted,
        WorkspaceDiffKind::Modified => WorkspaceDiffKindJson::Modified,
    }
}

const fn drift_policy_to_i32(policy: WorkspaceDriftPolicyJson) -> i32 {
    match policy {
        WorkspaceDriftPolicyJson::Unspecified => WorkspaceDriftPolicy::Unspecified as i32,
        WorkspaceDriftPolicyJson::FailOnConflict => WorkspaceDriftPolicy::FailOnConflict as i32,
        WorkspaceDriftPolicyJson::FailOnAnyDrift => WorkspaceDriftPolicy::FailOnAnyDrift as i32,
        WorkspaceDriftPolicyJson::ForceOverwrite => WorkspaceDriftPolicy::ForceOverwrite as i32,
    }
}

const fn git_merge_mode_to_i32(mode: WorkspaceGitMergeModeJson) -> i32 {
    match mode {
        WorkspaceGitMergeModeJson::Unspecified => WorkspaceGitMergeMode::Unspecified as i32,
        WorkspaceGitMergeModeJson::None => WorkspaceGitMergeMode::None as i32,
        WorkspaceGitMergeModeJson::WorkingTree => WorkspaceGitMergeMode::WorkingTree as i32,
        WorkspaceGitMergeModeJson::NewBranch => WorkspaceGitMergeMode::NewBranch as i32,
    }
}

impl From<SecretPlaceholderConfigJson> for SecretPlaceholderConfig {
    fn from(s: SecretPlaceholderConfigJson) -> Self {
        Self {
            name: s.name,
            allowed_hosts: s.allowed_hosts,
            host_env_var: s.host_env_var,
            host_file_path: s.host_file_path,
            placeholder: s.placeholder,
            inject_query: s.inject_query,
            inject_body: s.inject_body,
        }
    }
}

impl From<NetworkConfigJson> for NetworkConfig {
    fn from(n: NetworkConfigJson) -> Self {
        Self {
            enabled: n.enabled,
            allowed_hosts: n.allowed_hosts,
            secrets: n.secrets.into_iter().map(Into::into).collect(),
            deny_connect: n.deny_connect,
            upstream_tls_mode: tls_mode_to_i32(n.upstream_tls_mode),
            upstream_tls_hosts: n.upstream_tls_hosts,
            enable_mitm: n.enable_mitm,
            mitm_hosts: n.mitm_hosts,
            mitm_ca_guest_path: n.mitm_ca_guest_path,
        }
    }
}

impl From<WorkspaceConfigJson> for WorkspaceConfig {
    fn from(w: WorkspaceConfigJson) -> Self {
        Self {
            host_repo_path: w.host_repo_path,
            mount_path: w.mount_path,
            read_only_anchor: w.read_only_anchor,
            branch: w.branch,
            git_repo: w.git_repo,
        }
    }
}

impl From<PersistentDiskConfigJson> for PersistentDiskConfig {
    fn from(d: PersistentDiskConfigJson) -> Self {
        Self {
            disk_id: d.disk_id,
            mount_path: d.mount_path,
            read_only: d.read_only,
            cache_key: d.cache_key,
        }
    }
}

impl From<CacheBaseInfo> for CacheBaseInfoJson {
    fn from(c: CacheBaseInfo) -> Self {
        Self {
            key: c.key,
            digest_sha256: c.digest_sha256,
            logical_bytes: c.logical_bytes,
            allocated_bytes: c.allocated_bytes,
            block_size: c.block_size,
        }
    }
}

impl From<CreateSandboxRequestJson> for CreateSandboxRequest {
    fn from(r: CreateSandboxRequestJson) -> Self {
        Self {
            name: r.name,
            vcpu_count: r.vcpu_count,
            mem_size_mib: r.mem_size_mib,
            env: btree_to_hash(r.env),
            labels: btree_to_hash(r.labels),
            assets_dir: r.assets_dir,
            boot_timeout_ms: r.boot_timeout_ms,
            network: r.network.map(Into::into),
            workspace: r.workspace.map(Into::into),
            disk: r.disk.map(Into::into),
        }
    }
}

impl From<SandboxNetworkInfo> for SandboxNetworkInfoJson {
    fn from(n: SandboxNetworkInfo) -> Self {
        Self {
            enabled: n.enabled,
            proxy_url: n.proxy_url,
            allowed_hosts: n.allowed_hosts,
            secret_names: n.secret_names,
            secret_placeholders: hash_to_btree(n.secret_placeholders),
            deny_connect: n.deny_connect,
            upstream_tls_mode: tls_mode_from_i32(n.upstream_tls_mode),
            mitm_enabled: n.mitm_enabled,
            mitm_ca_cert_pem: n.mitm_ca_cert_pem,
            mitm_ca_guest_path: n.mitm_ca_guest_path,
            mitm_hosts: n.mitm_hosts,
        }
    }
}

impl From<SandboxWorkspaceInfo> for SandboxWorkspaceInfoJson {
    fn from(w: SandboxWorkspaceInfo) -> Self {
        Self {
            branch: w.branch,
            mount_path: w.mount_path,
            base_commit: w.base_commit,
            head_commit: w.head_commit,
            tree_id: w.tree_id,
            host_repo_path: w.host_repo_path,
        }
    }
}

impl From<SandboxDiskInfo> for SandboxDiskInfoJson {
    fn from(d: SandboxDiskInfo) -> Self {
        Self {
            disk_id: d.disk_id,
            mount_path: d.mount_path,
            read_only: d.read_only,
            device_path: d.device_path,
            cache_key: d.cache_key,
            ephemeral: d.ephemeral,
        }
    }
}

impl From<SandboxInfo> for SandboxInfoJson {
    fn from(s: SandboxInfo) -> Self {
        Self {
            id: s.id,
            name: s.name,
            state: sandbox_state_from_i32(s.state),
            parent_checkpoint_id: s.parent_checkpoint_id,
            epoch_id: s.epoch_id,
            vcpu_count: s.vcpu_count,
            mem_size_mib: s.mem_size_mib,
            created_at_unix_ms: s.created_at_unix_ms,
            labels: hash_to_btree(s.labels),
            vmm_pid: s.vmm_pid,
            exit_reason: s.exit_reason,
            serial_log_tail: s.serial_log_tail,
            rollback_count: s.rollback_count,
            last_rollback_us: s.last_rollback_us,
            network: s.network.map(Into::into),
            workspace: s.workspace.map(Into::into),
            disk: s.disk.map(Into::into),
        }
    }
}

impl From<CheckpointInfo> for CheckpointInfoJson {
    fn from(c: CheckpointInfo) -> Self {
        Self {
            id: c.id,
            name: c.name,
            source_sandbox_id: c.source_sandbox_id,
            vcpu_count: c.vcpu_count,
            mem_size_mib: c.mem_size_mib,
            memory_file_bytes: c.memory_file_bytes,
            created_at_unix_ms: c.created_at_unix_ms,
            ref_count: c.ref_count,
            labels: hash_to_btree(c.labels),
            asset_version: c.asset_version,
            parent_checkpoint_id: c.parent_checkpoint_id,
            depth: c.depth,
            child_count: c.child_count,
            descendant_ref_count: c.descendant_ref_count,
        }
    }
}

impl ForkSandboxRequestJson {
    pub(crate) fn into_proto(self, checkpoint_id: String) -> ForkSandboxRequest {
        ForkSandboxRequest {
            checkpoint_id,
            name: self.name,
            labels: btree_to_hash(self.labels),
            prewarm_hot_pages: self.prewarm_hot_pages,
            network: self.network.map(Into::into),
            workspace: self.workspace.map(Into::into),
            disk: self.disk.map(Into::into),
        }
    }
}

impl From<CommandExit> for CommandExitJson {
    fn from(e: CommandExit) -> Self {
        Self {
            exit_code: e.exit_code,
            signal: e.signal,
            status: command_exit_status_from_i32(e.status),
            duration_ms: e.duration_ms,
            error_message: e.error_message,
        }
    }
}

impl From<PtySessionInfo> for PtySessionInfoJson {
    fn from(p: PtySessionInfo) -> Self {
        Self {
            session_id: p.session_id,
            sandbox_id: p.sandbox_id,
            state: pty_state_from_i32(p.state),
            argv: p.argv,
            cols: p.cols,
            rows: p.rows,
            term: p.term,
            created_at_unix_ms: p.created_at_unix_ms,
            last_attached_unix_ms: p.last_attached_unix_ms,
            buffered_bytes: p.buffered_bytes,
            exit: p.exit.map(Into::into),
            detach_on_disconnect: p.detach_on_disconnect,
        }
    }
}

impl From<DiskInfo> for DiskInfoJson {
    fn from(d: DiskInfo) -> Self {
        Self {
            id: d.id,
            logical_bytes: d.logical_bytes,
            allocated_bytes: d.allocated_bytes,
            created_at_unix_ms: d.created_at_unix_ms,
            label: d.label,
            attached_sandbox_id: d.attached_sandbox_id,
            snapshots: d.snapshots,
        }
    }
}

impl From<WorkspaceCommitInfo> for WorkspaceCommitInfoJson {
    fn from(c: WorkspaceCommitInfo) -> Self {
        Self {
            commit_id: c.commit_id,
            tree_id: c.tree_id,
            parents: c.parents,
            message: c.message,
            author: c.author,
            created_at_unix_ms: c.created_at_unix_ms,
            metadata: hash_to_btree(c.metadata),
        }
    }
}

impl From<WorkspaceBranchInfo> for WorkspaceBranchInfoJson {
    fn from(b: WorkspaceBranchInfo) -> Self {
        Self {
            name: b.name,
            head_commit_id: b.head_commit_id,
            tree_id: b.tree_id,
            message: b.message,
            created_at_unix_ms: b.created_at_unix_ms,
            metadata: hash_to_btree(b.metadata),
        }
    }
}

impl From<WorkspaceDiffEntry> for WorkspaceDiffEntryJson {
    fn from(e: WorkspaceDiffEntry) -> Self {
        Self {
            path: e.path,
            kind: diff_kind_from_i32(e.kind),
            old_kind: e.old_kind,
            new_kind: e.new_kind,
            old_size: e.old_size,
            new_size: e.new_size,
            old_digest: None,
            new_digest: None,
        }
    }
}

pub(super) fn diff_detailed_to_json(
    detailed: crate::workspace_cas::DiffWorkspaceDetailedResult,
) -> DiffWorkspaceResponseJson {
    let mut json_resp: DiffWorkspaceResponseJson = detailed.response.into();
    for (entry, (old_digest, new_digest)) in
        json_resp.entries.iter_mut().zip(detailed.entry_digests)
    {
        entry.old_digest = old_digest;
        entry.new_digest = new_digest;
    }
    json_resp
}

impl From<WorkspaceDiffStats> for WorkspaceDiffStatsJson {
    fn from(s: WorkspaceDiffStats) -> Self {
        Self {
            added: s.added,
            deleted: s.deleted,
            modified: s.modified,
            bytes_added: s.bytes_added,
            bytes_deleted: s.bytes_deleted,
        }
    }
}

impl From<WorkspaceDriftEntry> for WorkspaceDriftEntryJson {
    fn from(d: WorkspaceDriftEntry) -> Self {
        Self {
            path: d.path,
            reason: d.reason,
        }
    }
}

impl From<SnapshotWorkspaceRequestJson> for SnapshotWorkspaceRequest {
    fn from(r: SnapshotWorkspaceRequestJson) -> Self {
        Self {
            host_path: r.host_path,
            branch: r.branch,
            message: r.message,
            author: r.author,
            git_repo: r.git_repo,
        }
    }
}

impl From<SnapshotWorkspaceResponse> for SnapshotWorkspaceResponseJson {
    fn from(r: SnapshotWorkspaceResponse) -> Self {
        Self {
            branch: r.branch,
            commit: r.commit.map(Into::into),
            file_count: r.file_count,
            total_bytes: r.total_bytes,
            new_blobs: r.new_blobs,
            reused_blobs: r.reused_blobs,
            git_head_oid: r.git_head_oid,
            git_branch: r.git_branch,
            git_is_clean: r.git_is_clean,
        }
    }
}

impl From<ForkWorkspaceBranchRequestJson> for ForkWorkspaceBranchRequest {
    fn from(r: ForkWorkspaceBranchRequestJson) -> Self {
        Self {
            source_branch: r.source_branch,
            new_branch: r.new_branch,
        }
    }
}

impl From<DiffWorkspaceRequestJson> for DiffWorkspaceRequest {
    fn from(r: DiffWorkspaceRequestJson) -> Self {
        Self {
            base_ref: r.base_ref,
            target_ref: r.target_ref,
            include_patch: r.include_patch,
            context_lines: r.context_lines,
        }
    }
}

impl From<DiffWorkspaceResponse> for DiffWorkspaceResponseJson {
    fn from(r: DiffWorkspaceResponse) -> Self {
        Self {
            base_tree: r.base_tree,
            target_tree: r.target_tree,
            entries: r.entries.into_iter().map(Into::into).collect(),
            stats: r.stats.map(Into::into).unwrap_or_default(),
            unified_patch: r.unified_patch,
        }
    }
}

impl From<SyncWorkspaceToRequestJson> for SyncWorkspaceToSandboxRequest {
    fn from(r: SyncWorkspaceToRequestJson) -> Self {
        Self {
            sandbox_id: r.sandbox_id,
            branch: r.branch,
            guest_path: r.guest_path,
            full_sync: r.full_sync,
        }
    }
}

impl From<SyncWorkspaceToSandboxResponse> for SyncWorkspaceToResponseJson {
    fn from(r: SyncWorkspaceToSandboxResponse) -> Self {
        Self {
            branch: r.branch,
            commit_id: r.commit_id,
            tree_id: r.tree_id,
            guest_path: r.guest_path,
            incremental: r.incremental,
            written_entries: r.written_entries,
            deleted_entries: r.deleted_entries,
            unchanged_entries: r.unchanged_entries,
            bytes_transferred: r.bytes_transferred,
        }
    }
}

impl From<SyncWorkspaceFromRequestJson> for SyncWorkspaceFromSandboxRequest {
    fn from(r: SyncWorkspaceFromRequestJson) -> Self {
        Self {
            sandbox_id: r.sandbox_id,
            branch: r.branch,
            guest_path: r.guest_path,
            message: r.message,
            author: r.author,
        }
    }
}

impl From<SyncWorkspaceFromSandboxResponse> for SyncWorkspaceFromResponseJson {
    fn from(r: SyncWorkspaceFromSandboxResponse) -> Self {
        Self {
            branch: r.branch,
            commit: r.commit.map(Into::into),
            parent_commit_id: r.parent_commit_id,
            file_count: r.file_count,
            total_bytes: r.total_bytes,
            new_blobs: r.new_blobs,
            reused_blobs: r.reused_blobs,
            diff_from_parent: r.diff_from_parent.map(Into::into),
        }
    }
}

impl From<MergeBackWorkspaceRequestJson> for MergeBackWorkspaceRequest {
    fn from(r: MergeBackWorkspaceRequestJson) -> Self {
        Self {
            base_ref: r.base_ref,
            target_ref: r.target_ref,
            host_dir: r.host_dir,
            dry_run: r.dry_run,
            drift_policy: drift_policy_to_i32(r.drift_policy),
            git_mode: git_merge_mode_to_i32(r.git_mode),
            git_branch: r.git_branch,
            git_base_rev: r.git_base_rev,
            git_allow_dirty: r.git_allow_dirty,
            commit_message: r.commit_message,
            author_name: r.author_name,
            author_email: r.author_email,
        }
    }
}

impl From<MergeBackWorkspaceResponse> for MergeBackWorkspaceResponseJson {
    fn from(r: MergeBackWorkspaceResponse) -> Self {
        Self {
            applied: r.applied,
            dry_run: r.dry_run,
            base_tree: r.base_tree,
            target_tree: r.target_tree,
            stats: r.stats.map(Into::into).unwrap_or_default(),
            unified_patch: r.unified_patch,
            conflicting_drift: r.conflicting_drift.into_iter().map(Into::into).collect(),
            non_conflicting_drift: r
                .non_conflicting_drift
                .into_iter()
                .map(Into::into)
                .collect(),
            git_branch: r.git_branch,
            git_commit_oid: r.git_commit_oid,
            security_warnings: Vec::new(),
        }
    }
}

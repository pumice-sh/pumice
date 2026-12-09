use serde_json::{Map, Value, json};

use super::openapi::{
    bool_s, enum_s, int_s, nullable_ref, obj_schema, ref_s, str_arr_s, str_map_s, str_s,
};

pub(super) fn insert_core_schemas(s: &mut Map<String, Value>) {
    s.insert(
        "ErrorBody".into(),
        obj_schema(
            vec![("code", str_s()), ("message", str_s())],
            &["code", "message"],
        ),
    );
    s.insert(
        "ErrorEnvelope".into(),
        obj_schema(vec![("error", ref_s("ErrorBody"))], &["error"]),
    );
    s.insert(
        "HealthzResponse".into(),
        obj_schema(vec![("status", str_s())], &["status"]),
    );
    s.insert(
        "RemovedResponse".into(),
        obj_schema(vec![("removed", bool_s())], &["removed"]),
    );
    s.insert(
        "DeletedResponse".into(),
        obj_schema(vec![("deleted", bool_s())], &["deleted"]),
    );

    s.insert(
        "SandboxState".into(),
        enum_s(&[
            "UNSPECIFIED",
            "STARTING",
            "READY",
            "RUNNING",
            "CHECKPOINTING",
            "ROLLING_BACK",
            "STOPPING",
            "STOPPED",
            "FAILED",
        ]),
    );
    s.insert(
        "CommandExitStatus".into(),
        enum_s(&[
            "UNSPECIFIED",
            "EXITED",
            "SIGNALED",
            "CANCELLED",
            "TIMED_OUT",
            "SPAWN_ERROR",
        ]),
    );
    s.insert(
        "ProxyUpstreamTlsMode".into(),
        enum_s(&["UNSPECIFIED", "ALL_ALLOWLISTED", "MATCHED_HOSTS"]),
    );
    s.insert(
        "PtySessionState".into(),
        enum_s(&["UNSPECIFIED", "ATTACHED", "DETACHED", "EXITED"]),
    );
    s.insert(
        "DiskCloneMethod".into(),
        enum_s(&["UNSPECIFIED", "REFLINK", "SPARSE_COPY"]),
    );
    s.insert(
        "WorkspaceDiffKind".into(),
        enum_s(&["UNSPECIFIED", "ADDED", "DELETED", "MODIFIED"]),
    );
    s.insert(
        "WorkspaceDriftPolicy".into(),
        enum_s(&[
            "UNSPECIFIED",
            "FAIL_ON_CONFLICT",
            "FAIL_ON_ANY_DRIFT",
            "FORCE_OVERWRITE",
        ]),
    );
    s.insert(
        "WorkspaceGitMergeMode".into(),
        enum_s(&["UNSPECIFIED", "NONE", "WORKING_TREE", "NEW_BRANCH"]),
    );

    s.insert(
        "CapabilityFlags".into(),
        obj_schema(
            vec![
                ("warm_base_fork", bool_s()),
                ("in_place_rollback", bool_s()),
                ("virtio_console_shm", bool_s()),
                ("pure_ram_overlay", bool_s()),
                ("file_copy", bool_s()),
                ("mcp_server", bool_s()),
                ("user_space_network", bool_s()),
                ("interactive_pty", bool_s()),
                ("workspace_cow", bool_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "CgroupDiagnostics".into(),
        obj_schema(
            vec![
                (
                    "state",
                    enum_s(&[
                        "writable",
                        "degraded_read_only_or_restricted",
                        "unavailable",
                    ]),
                ),
                ("cgroup_mount", str_s()),
                ("self_cgroup_path", json!({"type": ["string", "null"]})),
                ("delegation_root", json!({"type": ["string", "null"]})),
                ("available_controllers", str_arr_s()),
                ("delegated_controllers", str_arr_s()),
                ("cpu_enforced", bool_s()),
                ("memory_enforced", bool_s()),
                ("io_enforced", bool_s()),
                ("in_lxc_container", bool_s()),
                ("reason", json!({"type": ["string", "null"]})),
            ],
            &[],
        ),
    );
    s.insert(
        "HostDiagnostics".into(),
        obj_schema(
            vec![
                ("host_arch", str_s()),
                ("wire_protocol_version", int_s()),
                ("asset_version", str_s()),
                ("assets_ready", bool_s()),
                ("kvm_error", json!({"type": ["string", "null"]})),
                ("assets_error", json!({"type": ["string", "null"]})),
                ("default_vcpu_count", int_s()),
                ("default_mem_size_mib", int_s()),
                ("default_command_timeout_ms", int_s()),
                ("cgroup", ref_s("CgroupDiagnostics")),
            ],
            &[],
        ),
    );
    s.insert(
        "CapabilitiesResponse".into(),
        obj_schema(
            vec![
                ("kvm_available", bool_s()),
                ("kvm_device_path", str_s()),
                ("vmm_bin", json!({"type": ["string", "null"]})),
                ("assets_dir", str_s()),
                ("assets_valid", bool_s()),
                ("daemon_version", str_s()),
                ("api_version", str_s()),
                ("capability_flags", ref_s("CapabilityFlags")),
                ("active_sandboxes", int_s()),
                ("stored_checkpoints", int_s()),
                ("spare_pool_warm", int_s()),
                ("rootfs_fs_mode", str_s()),
                ("host", ref_s("HostDiagnostics")),
            ],
            &[
                "kvm_available",
                "kvm_device_path",
                "assets_dir",
                "assets_valid",
                "daemon_version",
                "api_version",
                "capability_flags",
                "active_sandboxes",
                "stored_checkpoints",
                "spare_pool_warm",
                "rootfs_fs_mode",
                "host",
            ],
        ),
    );

    s.insert(
        "SecretPlaceholderConfig".into(),
        obj_schema(
            vec![
                ("name", str_s()),
                ("allowed_hosts", str_arr_s()),
                ("host_env_var", str_s()),
                ("host_file_path", str_s()),
                ("placeholder", str_s()),
                ("inject_query", bool_s()),
                ("inject_body", bool_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "NetworkConfig".into(),
        obj_schema(
            vec![
                ("enabled", bool_s()),
                ("allowed_hosts", str_arr_s()),
                (
                    "secrets",
                    json!({"type": "array", "items": ref_s("SecretPlaceholderConfig")}),
                ),
                ("deny_connect", bool_s()),
                ("upstream_tls_mode", ref_s("ProxyUpstreamTlsMode")),
                ("upstream_tls_hosts", str_arr_s()),
                ("enable_mitm", bool_s()),
                ("mitm_hosts", str_arr_s()),
                ("mitm_ca_guest_path", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "WorkspaceConfig".into(),
        obj_schema(
            vec![
                ("host_repo_path", str_s()),
                ("mount_path", str_s()),
                ("read_only_anchor", bool_s()),
                ("branch", str_s()),
                ("git_repo", bool_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "PersistentDiskConfig".into(),
        obj_schema(
            vec![
                ("disk_id", str_s()),
                ("mount_path", str_s()),
                ("read_only", bool_s()),
                ("cache_key", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SandboxNetworkInfo".into(),
        obj_schema(
            vec![
                ("enabled", bool_s()),
                ("proxy_url", str_s()),
                ("allowed_hosts", str_arr_s()),
                ("secret_names", str_arr_s()),
                ("secret_placeholders", str_map_s()),
                ("deny_connect", bool_s()),
                ("upstream_tls_mode", ref_s("ProxyUpstreamTlsMode")),
                ("mitm_enabled", bool_s()),
                ("mitm_ca_cert_pem", str_s()),
                ("mitm_ca_guest_path", str_s()),
                ("mitm_hosts", str_arr_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SandboxWorkspaceInfo".into(),
        obj_schema(
            vec![
                ("branch", str_s()),
                ("mount_path", str_s()),
                ("base_commit", str_s()),
                ("head_commit", str_s()),
                ("tree_id", str_s()),
                ("host_repo_path", str_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SandboxDiskInfo".into(),
        obj_schema(
            vec![
                ("disk_id", str_s()),
                ("mount_path", str_s()),
                ("read_only", bool_s()),
                ("device_path", str_s()),
                ("cache_key", str_s()),
                ("ephemeral", bool_s()),
            ],
            &[],
        ),
    );
    s.insert(
        "SandboxInfo".into(),
        obj_schema(
            vec![
                ("id", str_s()),
                ("name", str_s()),
                ("state", ref_s("SandboxState")),
                ("parent_checkpoint_id", str_s()),
                ("epoch_id", int_s()),
                ("vcpu_count", int_s()),
                ("mem_size_mib", int_s()),
                ("created_at_unix_ms", int_s()),
                ("labels", str_map_s()),
                ("vmm_pid", int_s()),
                ("exit_reason", str_s()),
                ("serial_log_tail", str_s()),
                ("rollback_count", int_s()),
                ("last_rollback_us", int_s()),
                ("network", nullable_ref("SandboxNetworkInfo")),
                ("workspace", nullable_ref("SandboxWorkspaceInfo")),
                ("disk", nullable_ref("SandboxDiskInfo")),
            ],
            &["id", "state"],
        ),
    );
}

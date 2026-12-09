"""Typed Python domain models converted from `pumice.v1` protobuf messages."""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from typing import cast

from pumice._proto.pumice.v1 import sandbox_pb2 as pb


class SandboxState(IntEnum):
    UNSPECIFIED = pb.SANDBOX_STATE_UNSPECIFIED
    STARTING = pb.SANDBOX_STATE_STARTING
    READY = pb.SANDBOX_STATE_READY
    RUNNING = pb.SANDBOX_STATE_RUNNING
    CHECKPOINTING = pb.SANDBOX_STATE_CHECKPOINTING
    ROLLING_BACK = pb.SANDBOX_STATE_ROLLING_BACK
    STOPPING = pb.SANDBOX_STATE_STOPPING
    STOPPED = pb.SANDBOX_STATE_STOPPED
    FAILED = pb.SANDBOX_STATE_FAILED


class CommandExitStatus(IntEnum):
    UNSPECIFIED = pb.COMMAND_EXIT_STATUS_UNSPECIFIED
    EXITED = pb.COMMAND_EXIT_STATUS_EXITED
    SIGNALED = pb.COMMAND_EXIT_STATUS_SIGNALED
    CANCELLED = pb.COMMAND_EXIT_STATUS_CANCELLED
    TIMED_OUT = pb.COMMAND_EXIT_STATUS_TIMED_OUT
    SPAWN_ERROR = pb.COMMAND_EXIT_STATUS_SPAWN_ERROR


class WorkspaceDiffKind(IntEnum):
    UNSPECIFIED = pb.WORKSPACE_DIFF_KIND_UNSPECIFIED
    ADDED = pb.WORKSPACE_DIFF_KIND_ADDED
    DELETED = pb.WORKSPACE_DIFF_KIND_DELETED
    MODIFIED = pb.WORKSPACE_DIFF_KIND_MODIFIED


class WorkspaceDriftPolicy(IntEnum):
    UNSPECIFIED = pb.WORKSPACE_DRIFT_POLICY_UNSPECIFIED
    FAIL_ON_CONFLICT = pb.WORKSPACE_DRIFT_POLICY_FAIL_ON_CONFLICT
    FAIL_ON_ANY_DRIFT = pb.WORKSPACE_DRIFT_POLICY_FAIL_ON_ANY_DRIFT
    FORCE_OVERWRITE = pb.WORKSPACE_DRIFT_POLICY_FORCE_OVERWRITE


class WorkspaceGitMergeMode(IntEnum):
    UNSPECIFIED = pb.WORKSPACE_GIT_MERGE_MODE_UNSPECIFIED
    NONE = pb.WORKSPACE_GIT_MERGE_MODE_NONE
    WORKING_TREE = pb.WORKSPACE_GIT_MERGE_MODE_WORKING_TREE
    NEW_BRANCH = pb.WORKSPACE_GIT_MERGE_MODE_NEW_BRANCH


class ProxyUpstreamTlsMode(IntEnum):
    UNSPECIFIED = pb.PROXY_UPSTREAM_TLS_MODE_UNSPECIFIED
    ALL_ALLOWLISTED = pb.PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED
    MATCHED_HOSTS = pb.PROXY_UPSTREAM_TLS_MODE_MATCHED_HOSTS


class DiskCloneMethod(IntEnum):
    UNSPECIFIED = pb.DISK_CLONE_METHOD_UNSPECIFIED
    REFLINK = pb.DISK_CLONE_METHOD_REFLINK
    SPARSE_COPY = pb.DISK_CLONE_METHOD_SPARSE_COPY


_RESERVED_PROXY_ENV_NAMES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"})


@dataclass(frozen=True, slots=True)
class SecretPlaceholderConfig:
    """Host-side zero-trust secret placeholder declaration (ADR-0001).

    Real credentials are loaded strictly on the host from `host_env_var` or `host_file_path`
    and never enter guest RAM, guest env, snapshots, or gRPC payloads.
    """

    name: str
    allowed_hosts: Sequence[str] = ()
    host_env_var: str = ""
    host_file_path: str = ""
    placeholder: str = ""
    inject_query: bool = False
    inject_body: bool = False

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ValueError("SecretPlaceholderConfig.name must not be empty")
        if self.name.upper() in _RESERVED_PROXY_ENV_NAMES:
            raise ValueError(
                f"SecretPlaceholderConfig.name {self.name!r} conflicts with reserved proxy env var"
            )
        if isinstance(self.allowed_hosts, (str, bytes)):
            raise ValueError(
                "SecretPlaceholderConfig.allowed_hosts must be a sequence of host strings, "
                "not a bare string"
            )
        if not self.allowed_hosts or any(not h or not h.strip() for h in self.allowed_hosts):
            raise ValueError(
                f"SecretPlaceholderConfig {self.name!r} must declare at least one "
                "non-empty allowed_hosts entry"
            )
        has_env = bool(self.host_env_var and self.host_env_var.strip())
        has_file = bool(self.host_file_path and self.host_file_path.strip())
        if (self.host_env_var and not has_env) or (self.host_file_path and not has_file):
            raise ValueError(
                f"SecretPlaceholderConfig {self.name!r} host_env_var / host_file_path "
                "must not be whitespace"
            )
        if has_env == has_file:
            raise ValueError(
                f"SecretPlaceholderConfig {self.name!r} must specify exactly one of "
                "host_env_var or host_file_path"
            )

    def to_proto(self) -> pb.SecretPlaceholderConfig:
        resolved_file = os.path.abspath(self.host_file_path) if self.host_file_path else ""
        return pb.SecretPlaceholderConfig(
            name=self.name,
            allowed_hosts=list(self.allowed_hosts),
            host_env_var=self.host_env_var,
            host_file_path=resolved_file,
            placeholder=self.placeholder,
            inject_query=self.inject_query,
            inject_body=self.inject_body,
        )


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    """Host-side default-deny egress proxy and secret placeholder configuration (ADR-0001)."""

    enabled: bool = True
    allowed_hosts: Sequence[str] = ()
    secrets: Sequence[SecretPlaceholderConfig] = ()
    deny_connect: bool = False
    upstream_tls_mode: ProxyUpstreamTlsMode = ProxyUpstreamTlsMode.UNSPECIFIED
    upstream_tls_hosts: Sequence[str] = ()
    enable_mitm: bool = False
    mitm_hosts: Sequence[str] = ()
    mitm_ca_guest_path: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.upstream_tls_mode, bool):
            raise ValueError("NetworkConfig.upstream_tls_mode must be a ProxyUpstreamTlsMode")
        ProxyUpstreamTlsMode(self.upstream_tls_mode)
        if isinstance(self.allowed_hosts, (str, bytes)):
            raise ValueError(
                "NetworkConfig.allowed_hosts must be a sequence of host strings, not a bare string"
            )
        if any(not h or not h.strip() for h in self.allowed_hosts):
            raise ValueError("NetworkConfig.allowed_hosts must not contain empty entries")
        if isinstance(self.upstream_tls_hosts, (str, bytes)):
            raise ValueError(
                "NetworkConfig.upstream_tls_hosts must be a sequence of host strings, "
                "not a bare string"
            )
        if any(not h or not h.strip() for h in self.upstream_tls_hosts):
            raise ValueError("NetworkConfig.upstream_tls_hosts must not contain empty entries")
        if isinstance(self.mitm_hosts, (str, bytes)):
            raise ValueError(
                "NetworkConfig.mitm_hosts must be a sequence of host strings, not a bare string"
            )
        if any(not h or not h.strip() for h in self.mitm_hosts):
            raise ValueError("NetworkConfig.mitm_hosts must not contain empty entries")
        if self.mitm_ca_guest_path and not self.mitm_ca_guest_path.strip():
            raise ValueError("NetworkConfig.mitm_ca_guest_path must not be whitespace")
        if not self.enabled and (
            self.allowed_hosts
            or self.secrets
            or self.deny_connect
            or self.upstream_tls_mode != ProxyUpstreamTlsMode.UNSPECIFIED
            or self.upstream_tls_hosts
            or self.enable_mitm
            or self.mitm_hosts
            or self.mitm_ca_guest_path
        ):
            raise ValueError(
                "NetworkConfig.enabled must be True when proxy rules, secrets, TLS, "
                "or MITM options are set"
            )
        seen: set[str] = set()
        for secret in self.secrets:
            if secret.name in seen:
                raise ValueError(f"duplicate secret placeholder name {secret.name!r}")
            seen.add(secret.name)

    def to_proto(self) -> pb.NetworkConfig:
        return pb.NetworkConfig(
            enabled=self.enabled,
            allowed_hosts=list(self.allowed_hosts),
            secrets=[secret.to_proto() for secret in self.secrets],
            deny_connect=self.deny_connect,
            upstream_tls_mode=cast(pb.ProxyUpstreamTlsMode, int(self.upstream_tls_mode)),
            upstream_tls_hosts=list(self.upstream_tls_hosts),
            enable_mitm=self.enable_mitm,
            mitm_hosts=list(self.mitm_hosts),
            mitm_ca_guest_path=self.mitm_ca_guest_path,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceConfig:
    """Host-side CAS workspace attachment configuration (ADR-0003)."""

    host_repo_path: str = ""
    mount_path: str = ""
    read_only_anchor: bool = False
    branch: str = ""
    git_repo: bool = False

    def __post_init__(self) -> None:
        has_branch = bool(self.branch and self.branch.strip())
        has_repo = bool(self.host_repo_path and self.host_repo_path.strip())
        if (self.branch and not has_branch) or (self.host_repo_path and not has_repo):
            raise ValueError("WorkspaceConfig.branch and host_repo_path must not be whitespace")
        if not has_branch and not has_repo:
            raise ValueError("WorkspaceConfig requires at least one of branch or host_repo_path")

    def to_proto(self) -> pb.WorkspaceConfig:
        resolved_repo = os.path.abspath(self.host_repo_path) if self.host_repo_path else ""
        return pb.WorkspaceConfig(
            host_repo_path=resolved_repo,
            mount_path=self.mount_path,
            read_only_anchor=self.read_only_anchor,
            branch=self.branch,
            git_repo=self.git_repo,
        )


@dataclass(frozen=True, slots=True)
class PersistentDiskConfig:
    """Persistent CoW disk or immutable cache base attachment configuration (`pumice-disk`)."""

    disk_id: str = ""
    mount_path: str = ""
    read_only: bool = False
    cache_key: str = ""

    def __post_init__(self) -> None:
        has_disk = bool(self.disk_id and self.disk_id.strip())
        has_cache = bool(self.cache_key and self.cache_key.strip())
        if not has_disk and not has_cache:
            raise ValueError("PersistentDiskConfig requires either disk_id or cache_key")
        if has_disk and has_cache:
            raise ValueError("PersistentDiskConfig cannot set both disk_id and cache_key")
        if self.mount_path and not self.mount_path.strip():
            raise ValueError("PersistentDiskConfig.mount_path must not be whitespace")

    def to_proto(self) -> pb.PersistentDiskConfig:
        return pb.PersistentDiskConfig(
            disk_id=self.disk_id,
            mount_path=self.mount_path,
            read_only=self.read_only,
            cache_key=self.cache_key,
        )


@dataclass(frozen=True, slots=True)
class PtyConfig:
    """Interactive PTY configuration for `RunInteractive` / `RunCommandRequest`."""

    enabled: bool = True
    rows: int = 24
    cols: int = 80
    term: str = "xterm-256color"
    session_id: str = ""
    detach_on_disconnect: bool = False
    replay_bytes: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.rows, bool) or isinstance(self.cols, bool):
            raise ValueError("PtyConfig rows and cols must be integers, not bool")
        if self.rows < 0 or self.cols < 0:
            raise ValueError("PtyConfig rows and cols must be non-negative")
        if isinstance(self.replay_bytes, bool):
            raise ValueError("PtyConfig replay_bytes must be an integer, not bool")
        if self.replay_bytes < 0:
            raise ValueError("PtyConfig replay_bytes must be non-negative")
        if self.session_id and not self.session_id.strip():
            raise ValueError("PtyConfig session_id must not be whitespace")
        if not self.enabled and (
            self.session_id or self.detach_on_disconnect or self.replay_bytes > 0
        ):
            raise ValueError(
                "PtyConfig session_id, detach_on_disconnect, and replay_bytes require enabled=True"
            )
        if not self.session_id and (self.detach_on_disconnect or self.replay_bytes > 0):
            raise ValueError(
                "PtyConfig detach_on_disconnect and replay_bytes require a non-empty session_id"
            )
        if self.enabled and not self.session_id and (self.rows == 0 or self.cols == 0):
            raise ValueError("PtyConfig rows and cols must be > 0 when enabled")

    def to_proto(self) -> pb.PtyConfig:
        return pb.PtyConfig(
            enabled=self.enabled,
            rows=self.rows,
            cols=self.cols,
            term=self.term,
            session_id=self.session_id,
            detach_on_disconnect=self.detach_on_disconnect,
            replay_bytes=self.replay_bytes,
        )


@dataclass(frozen=True, slots=True)
class PtySessionInfo:
    """Metadata for a named persistent PTY session returned by `ListPtySessions`."""

    session_id: str
    sandbox_id: str
    alive: bool
    attached: bool
    cols: int = 0
    rows: int = 0
    buffered_bytes: int = 0
    exit_code: int | None = None
    created_at_unix_ms: int = 0

    @classmethod
    def from_proto(cls, msg: pb.PtySessionInfo) -> PtySessionInfo:
        return cls(
            session_id=msg.session_id,
            sandbox_id=msg.sandbox_id,
            alive=msg.state in (pb.PTY_SESSION_STATE_ATTACHED, pb.PTY_SESSION_STATE_DETACHED),
            attached=msg.state == pb.PTY_SESSION_STATE_ATTACHED,
            cols=msg.cols,
            rows=msg.rows,
            buffered_bytes=msg.buffered_bytes,
            exit_code=msg.exit.exit_code if msg.HasField("exit") else None,
            created_at_unix_ms=msg.created_at_unix_ms,
        )


def resolve_non_empty_host_path(
    path: str | os.PathLike[str], *, field_name: str = "host_path"
) -> str:
    """Convert a host path-like argument to an absolute path, rejecting empty/whitespace strings."""
    raw = os.fspath(path)
    if not raw or not raw.strip():
        raise ValueError(f"{field_name} must not be empty")
    return os.path.abspath(raw)


def resolve_network_config(
    network: NetworkConfig | None,
    secret_placeholders: Sequence[SecretPlaceholderConfig] | None,
    *,
    env: Mapping[str, str] | None = None,
) -> pb.NetworkConfig | None:
    """Merge `network` and `secret_placeholders`, validating zero-trust env separation."""
    extra_secrets = tuple(secret_placeholders) if secret_placeholders else ()
    if network is None and not extra_secrets:
        return None
    if network is None:
        effective = NetworkConfig(enabled=True, secrets=extra_secrets)
    elif extra_secrets:
        if not network.enabled:
            raise ValueError(
                "NetworkConfig.enabled must be True when secret_placeholders are provided"
            )
        effective = NetworkConfig(
            enabled=network.enabled,
            allowed_hosts=network.allowed_hosts,
            secrets=(*network.secrets, *extra_secrets),
            deny_connect=network.deny_connect,
            upstream_tls_mode=network.upstream_tls_mode,
            upstream_tls_hosts=network.upstream_tls_hosts,
            enable_mitm=network.enable_mitm,
            mitm_hosts=network.mitm_hosts,
            mitm_ca_guest_path=network.mitm_ca_guest_path,
        )
    else:
        effective = network

    if env:
        for secret in effective.secrets:
            if secret.name in env:
                raise ValueError(
                    f"env var {secret.name!r} conflicts with declared secret placeholder; "
                    "remove it from sandbox env so real credentials never enter the guest"
                )
    return effective.to_proto()


@dataclass(frozen=True, slots=True)
class SandboxNetworkInfo:
    enabled: bool
    proxy_url: str = ""
    allowed_hosts: tuple[str, ...] = ()
    secret_names: tuple[str, ...] = ()
    secret_placeholders: dict[str, str] = field(default_factory=dict)
    deny_connect: bool = False
    upstream_tls_mode: ProxyUpstreamTlsMode = ProxyUpstreamTlsMode.UNSPECIFIED
    mitm_enabled: bool = False
    mitm_ca_cert_pem: str = ""
    mitm_ca_guest_path: str = ""
    mitm_hosts: tuple[str, ...] = ()

    @classmethod
    def from_proto(cls, msg: pb.SandboxNetworkInfo) -> SandboxNetworkInfo:
        return cls(
            enabled=msg.enabled,
            proxy_url=msg.proxy_url,
            allowed_hosts=tuple(msg.allowed_hosts),
            secret_names=tuple(msg.secret_names),
            secret_placeholders=dict(msg.secret_placeholders),
            deny_connect=msg.deny_connect,
            upstream_tls_mode=ProxyUpstreamTlsMode(msg.upstream_tls_mode),
            mitm_enabled=msg.mitm_enabled,
            mitm_ca_cert_pem=msg.mitm_ca_cert_pem,
            mitm_ca_guest_path=msg.mitm_ca_guest_path,
            mitm_hosts=tuple(msg.mitm_hosts),
        )


@dataclass(frozen=True, slots=True)
class SandboxDiskInfo:
    disk_id: str = ""
    mount_path: str = ""
    read_only: bool = False
    device_path: str = ""
    cache_key: str = ""
    ephemeral: bool = False

    @classmethod
    def from_proto(cls, msg: pb.SandboxDiskInfo) -> SandboxDiskInfo:
        return cls(
            disk_id=msg.disk_id,
            mount_path=msg.mount_path,
            read_only=msg.read_only,
            device_path=msg.device_path,
            cache_key=msg.cache_key,
            ephemeral=msg.ephemeral,
        )


@dataclass(frozen=True, slots=True)
class SandboxWorkspaceInfo:
    branch: str = ""
    mount_path: str = ""
    base_commit: str = ""
    head_commit: str = ""
    tree_id: str = ""
    host_repo_path: str = ""

    @classmethod
    def from_proto(cls, msg: pb.SandboxWorkspaceInfo) -> SandboxWorkspaceInfo:
        return cls(
            branch=msg.branch,
            mount_path=msg.mount_path,
            base_commit=msg.base_commit,
            head_commit=msg.head_commit,
            tree_id=msg.tree_id,
            host_repo_path=msg.host_repo_path,
        )


@dataclass(frozen=True, slots=True)
class CapabilityFlags:
    warm_base_fork: bool
    in_place_rollback: bool
    virtio_console_shm: bool
    pure_ram_overlay: bool
    file_copy: bool
    mcp_server: bool
    user_space_network: bool
    interactive_pty: bool
    workspace_cow: bool

    @classmethod
    def from_proto(cls, msg: pb.CapabilityFlags) -> CapabilityFlags:
        return cls(
            warm_base_fork=msg.warm_base_fork,
            in_place_rollback=msg.in_place_rollback,
            virtio_console_shm=msg.virtio_console_shm,
            pure_ram_overlay=msg.pure_ram_overlay,
            file_copy=msg.file_copy,
            mcp_server=msg.mcp_server,
            user_space_network=msg.user_space_network,
            interactive_pty=msg.interactive_pty,
            workspace_cow=msg.workspace_cow,
        )


@dataclass(frozen=True, slots=True)
class Capabilities:
    daemon_version: str
    wire_protocol_version: int
    api_version: str
    host_arch: str
    kvm_available: bool
    asset_version: str
    assets_ready: bool
    default_vcpu_count: int
    default_mem_size_mib: int
    default_command_timeout_ms: int
    capabilities: CapabilityFlags

    @classmethod
    def from_proto(cls, msg: pb.GetCapabilitiesResponse) -> Capabilities:
        return cls(
            daemon_version=msg.daemon_version,
            wire_protocol_version=msg.wire_protocol_version,
            api_version=msg.api_version,
            host_arch=msg.host_arch,
            kvm_available=msg.kvm_available,
            asset_version=msg.asset_version,
            assets_ready=msg.assets_ready,
            default_vcpu_count=msg.default_vcpu_count,
            default_mem_size_mib=msg.default_mem_size_mib,
            default_command_timeout_ms=msg.default_command_timeout_ms,
            capabilities=CapabilityFlags.from_proto(msg.capabilities),
        )


@dataclass(frozen=True, slots=True)
class SandboxInfo:
    id: str
    name: str
    state: SandboxState
    parent_checkpoint_id: str
    epoch_id: int
    vcpu_count: int
    mem_size_mib: int
    created_at_unix_ms: int
    labels: dict[str, str] = field(default_factory=dict)
    vmm_pid: int = 0
    exit_reason: str = ""
    serial_log_tail: str = ""
    rollback_count: int = 0
    last_rollback_us: int = 0
    network: SandboxNetworkInfo | None = None
    workspace: SandboxWorkspaceInfo | None = None
    disk: SandboxDiskInfo | None = None

    @classmethod
    def from_proto(cls, msg: pb.SandboxInfo) -> SandboxInfo:
        return cls(
            id=msg.id,
            name=msg.name,
            state=SandboxState(msg.state),
            parent_checkpoint_id=msg.parent_checkpoint_id,
            epoch_id=msg.epoch_id,
            vcpu_count=msg.vcpu_count,
            mem_size_mib=msg.mem_size_mib,
            created_at_unix_ms=msg.created_at_unix_ms,
            labels=dict(msg.labels),
            vmm_pid=msg.vmm_pid,
            exit_reason=msg.exit_reason,
            serial_log_tail=msg.serial_log_tail,
            rollback_count=msg.rollback_count,
            last_rollback_us=msg.last_rollback_us,
            network=(
                SandboxNetworkInfo.from_proto(msg.network) if msg.HasField("network") else None
            ),
            workspace=(
                SandboxWorkspaceInfo.from_proto(msg.workspace)
                if msg.HasField("workspace")
                else None
            ),
            disk=SandboxDiskInfo.from_proto(msg.disk) if msg.HasField("disk") else None,
        )


@dataclass(frozen=True, slots=True)
class CheckpointInfo:
    id: str
    name: str
    source_sandbox_id: str
    vcpu_count: int
    mem_size_mib: int
    memory_file_bytes: int
    created_at_unix_ms: int
    ref_count: int
    labels: dict[str, str] = field(default_factory=dict)
    asset_version: str = ""
    checkpoint_us: int = 0
    parent_checkpoint_id: str = ""
    depth: int = 0
    child_count: int = 0
    descendant_ref_count: int = 0

    @classmethod
    def from_proto(
        cls, msg: pb.CheckpointInfo, *, checkpoint_us: int = 0
    ) -> CheckpointInfo:
        return cls(
            id=msg.id,
            name=msg.name,
            source_sandbox_id=msg.source_sandbox_id,
            vcpu_count=msg.vcpu_count,
            mem_size_mib=msg.mem_size_mib,
            memory_file_bytes=msg.memory_file_bytes,
            created_at_unix_ms=msg.created_at_unix_ms,
            ref_count=msg.ref_count,
            labels=dict(msg.labels),
            asset_version=msg.asset_version,
            checkpoint_us=checkpoint_us,
            parent_checkpoint_id=msg.parent_checkpoint_id,
            depth=msg.depth,
            child_count=msg.child_count,
            descendant_ref_count=msg.descendant_ref_count,
        )


@dataclass(frozen=True, slots=True)
class CheckpointNode:
    """Tree node representing a checkpoint and its ordered direct child checkpoints."""

    checkpoint: CheckpointInfo
    children: tuple[CheckpointNode, ...] = ()

    @property
    def id(self) -> str:
        return self.checkpoint.id


def build_checkpoint_tree(checkpoints: Sequence[CheckpointInfo]) -> list[CheckpointNode]:
    """Assemble a deterministic forest of [`CheckpointNode`]s from a flat checkpoint list."""
    by_id: dict[str, CheckpointInfo] = {cp.id: cp for cp in checkpoints}
    children_map: dict[str, list[CheckpointInfo]] = {}
    roots: list[CheckpointInfo] = []

    for cp in checkpoints:
        if (
            cp.parent_checkpoint_id
            and cp.parent_checkpoint_id != cp.id
            and cp.parent_checkpoint_id in by_id
        ):
            children_map.setdefault(cp.parent_checkpoint_id, []).append(cp)
        else:
            roots.append(cp)

    def _sort_key(cp: CheckpointInfo) -> tuple[int, str]:
        return (cp.created_at_unix_ms, cp.id)

    roots.sort(key=_sort_key)
    for kids in children_map.values():
        kids.sort(key=_sort_key)

    visited: set[str] = set()

    def _build(cp: CheckpointInfo) -> CheckpointNode:
        visited.add(cp.id)
        built_children = tuple(
            _build(kid) for kid in children_map.get(cp.id, ()) if kid.id not in visited
        )
        return CheckpointNode(checkpoint=cp, children=built_children)

    forest = [_build(root) for root in roots if root.id not in visited]

    remaining = sorted(
        (cp for cp in checkpoints if cp.id not in visited),
        key=_sort_key,
    )
    for cp in remaining:
        if cp.id not in visited:
            forest.append(_build(cp))

    return forest


@dataclass(frozen=True, slots=True)
class CommandExit:
    exit_code: int
    signal: int
    status: CommandExitStatus
    duration_ms: int
    error_message: str = ""

    @classmethod
    def from_proto(cls, msg: pb.CommandExit) -> CommandExit:
        return cls(
            exit_code=msg.exit_code,
            signal=msg.signal,
            status=CommandExitStatus(msg.status),
            duration_ms=msg.duration_ms,
            error_message=msg.error_message,
        )


@dataclass(frozen=True, slots=True)
class RunEvent:
    seq: int
    stdout: bytes | None = None
    stderr: bytes | None = None
    exit: CommandExit | None = None

    @classmethod
    def from_proto(cls, msg: pb.RunCommandEvent) -> RunEvent:
        which = msg.WhichOneof("event")
        if which == "stdout":
            return cls(seq=msg.seq, stdout=bytes(msg.stdout))
        if which == "stderr":
            return cls(seq=msg.seq, stderr=bytes(msg.stderr))
        if which == "exit":
            return cls(seq=msg.seq, exit=CommandExit.from_proto(msg.exit))
        return cls(seq=msg.seq)


@dataclass(frozen=True, slots=True)
class RunResult:
    stdout_bytes: bytes
    stderr_bytes: bytes
    exit_code: int
    signal: int
    status: CommandExitStatus
    duration_ms: int
    error_message: str = ""

    @property
    def stdout(self) -> str:
        return self.stdout_bytes.decode("utf-8", errors="replace")

    @property
    def stderr(self) -> str:
        return self.stderr_bytes.decode("utf-8", errors="replace")

    @property
    def ok(self) -> bool:
        return self.status == CommandExitStatus.EXITED and self.exit_code == 0


@dataclass(frozen=True, slots=True)
class RollbackResult:
    sandbox: SandboxInfo
    epoch_id: int
    dirty_pages_discarded: int
    rollback_us: int

    @classmethod
    def from_proto(cls, msg: pb.RollbackSandboxResponse) -> RollbackResult:
        return cls(
            sandbox=SandboxInfo.from_proto(msg.sandbox),
            epoch_id=msg.epoch_id,
            dirty_pages_discarded=msg.dirty_pages_discarded,
            rollback_us=msg.rollback_us,
        )


@dataclass(frozen=True, slots=True)
class CopyResult:
    bytes_transferred: int
    files_transferred: int


@dataclass(frozen=True, slots=True)
class WorkspaceCommitInfo:
    commit_id: str
    tree_id: str
    parents: tuple[str, ...] = ()
    message: str = ""
    author: str = ""
    created_at_unix_ms: int = 0
    metadata: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_proto(cls, msg: pb.WorkspaceCommitInfo) -> WorkspaceCommitInfo:
        return cls(
            commit_id=msg.commit_id,
            tree_id=msg.tree_id,
            parents=tuple(msg.parents),
            message=msg.message,
            author=msg.author,
            created_at_unix_ms=msg.created_at_unix_ms,
            metadata=dict(msg.metadata),
        )


@dataclass(frozen=True, slots=True)
class WorkspaceBranchInfo:
    name: str
    head_commit_id: str
    tree_id: str
    message: str = ""
    created_at_unix_ms: int = 0
    metadata: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_proto(cls, msg: pb.WorkspaceBranchInfo) -> WorkspaceBranchInfo:
        return cls(
            name=msg.name,
            head_commit_id=msg.head_commit_id,
            tree_id=msg.tree_id,
            message=msg.message,
            created_at_unix_ms=msg.created_at_unix_ms,
            metadata=dict(msg.metadata),
        )


@dataclass(frozen=True, slots=True)
class WorkspaceSnapshotResult:
    branch: str
    commit: WorkspaceCommitInfo | None
    file_count: int
    total_bytes: int
    new_blobs: int
    reused_blobs: int
    git_head_oid: str = ""
    git_branch: str = ""
    git_is_clean: bool = False

    @classmethod
    def from_proto(cls, msg: pb.SnapshotWorkspaceResponse) -> WorkspaceSnapshotResult:
        return cls(
            branch=msg.branch,
            commit=WorkspaceCommitInfo.from_proto(msg.commit) if msg.HasField("commit") else None,
            file_count=msg.file_count,
            total_bytes=msg.total_bytes,
            new_blobs=msg.new_blobs,
            reused_blobs=msg.reused_blobs,
            git_head_oid=msg.git_head_oid,
            git_branch=msg.git_branch,
            git_is_clean=msg.git_is_clean,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceDiffEntry:
    path: str
    kind: WorkspaceDiffKind
    old_kind: str = ""
    new_kind: str = ""
    old_size: int = 0
    new_size: int = 0

    @classmethod
    def from_proto(cls, msg: pb.WorkspaceDiffEntry) -> WorkspaceDiffEntry:
        return cls(
            path=msg.path,
            kind=WorkspaceDiffKind(msg.kind),
            old_kind=msg.old_kind,
            new_kind=msg.new_kind,
            old_size=msg.old_size,
            new_size=msg.new_size,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceDiffStats:
    added: int = 0
    deleted: int = 0
    modified: int = 0
    bytes_added: int = 0
    bytes_deleted: int = 0

    @classmethod
    def from_proto(cls, msg: pb.WorkspaceDiffStats) -> WorkspaceDiffStats:
        return cls(
            added=msg.added,
            deleted=msg.deleted,
            modified=msg.modified,
            bytes_added=msg.bytes_added,
            bytes_deleted=msg.bytes_deleted,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceDiffResult:
    base_tree: str
    target_tree: str
    entries: tuple[WorkspaceDiffEntry, ...]
    stats: WorkspaceDiffStats
    unified_patch: str = ""

    @classmethod
    def from_proto(cls, msg: pb.DiffWorkspaceResponse) -> WorkspaceDiffResult:
        return cls(
            base_tree=msg.base_tree,
            target_tree=msg.target_tree,
            entries=tuple(WorkspaceDiffEntry.from_proto(e) for e in msg.entries),
            stats=(
                WorkspaceDiffStats.from_proto(msg.stats)
                if msg.HasField("stats")
                else WorkspaceDiffStats()
            ),
            unified_patch=msg.unified_patch,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceSyncToResult:
    branch: str
    commit_id: str
    tree_id: str
    guest_path: str
    incremental: bool
    written_entries: int
    deleted_entries: int
    unchanged_entries: int
    bytes_transferred: int

    @classmethod
    def from_proto(cls, msg: pb.SyncWorkspaceToSandboxResponse) -> WorkspaceSyncToResult:
        return cls(
            branch=msg.branch,
            commit_id=msg.commit_id,
            tree_id=msg.tree_id,
            guest_path=msg.guest_path,
            incremental=msg.incremental,
            written_entries=msg.written_entries,
            deleted_entries=msg.deleted_entries,
            unchanged_entries=msg.unchanged_entries,
            bytes_transferred=msg.bytes_transferred,
        )


@dataclass(frozen=True, slots=True)
class WorkspaceSyncFromResult:
    branch: str
    commit: WorkspaceCommitInfo | None
    parent_commit_id: str
    file_count: int
    total_bytes: int
    new_blobs: int
    reused_blobs: int
    diff_from_parent: WorkspaceDiffStats | None

    @classmethod
    def from_proto(cls, msg: pb.SyncWorkspaceFromSandboxResponse) -> WorkspaceSyncFromResult:
        return cls(
            branch=msg.branch,
            commit=WorkspaceCommitInfo.from_proto(msg.commit) if msg.HasField("commit") else None,
            parent_commit_id=msg.parent_commit_id,
            file_count=msg.file_count,
            total_bytes=msg.total_bytes,
            new_blobs=msg.new_blobs,
            reused_blobs=msg.reused_blobs,
            diff_from_parent=(
                WorkspaceDiffStats.from_proto(msg.diff_from_parent)
                if msg.HasField("diff_from_parent")
                else None
            ),
        )


@dataclass(frozen=True, slots=True)
class WorkspaceDriftEntry:
    path: str
    reason: str

    @classmethod
    def from_proto(cls, msg: pb.WorkspaceDriftEntry) -> WorkspaceDriftEntry:
        return cls(path=msg.path, reason=msg.reason)


@dataclass(frozen=True, slots=True)
class WorkspaceMergeBackResult:
    applied: bool
    dry_run: bool
    base_tree: str
    target_tree: str
    stats: WorkspaceDiffStats
    unified_patch: str = ""
    conflicting_drift: tuple[WorkspaceDriftEntry, ...] = ()
    non_conflicting_drift: tuple[WorkspaceDriftEntry, ...] = ()
    git_branch: str = ""
    git_commit_oid: str = ""

    @classmethod
    def from_proto(cls, msg: pb.MergeBackWorkspaceResponse) -> WorkspaceMergeBackResult:
        return cls(
            applied=msg.applied,
            dry_run=msg.dry_run,
            base_tree=msg.base_tree,
            target_tree=msg.target_tree,
            stats=(
                WorkspaceDiffStats.from_proto(msg.stats)
                if msg.HasField("stats")
                else WorkspaceDiffStats()
            ),
            unified_patch=msg.unified_patch,
            conflicting_drift=tuple(
                WorkspaceDriftEntry.from_proto(e) for e in msg.conflicting_drift
            ),
            non_conflicting_drift=tuple(
                WorkspaceDriftEntry.from_proto(e) for e in msg.non_conflicting_drift
            ),
            git_branch=msg.git_branch,
            git_commit_oid=msg.git_commit_oid,
        )


@dataclass(frozen=True, slots=True)
class DiskInfo:
    id: str
    logical_bytes: int
    allocated_bytes: int
    created_at_unix_ms: int = 0
    label: str = ""
    attached_sandbox_id: str = ""
    snapshots: tuple[str, ...] = ()

    @classmethod
    def from_proto(cls, msg: pb.DiskInfo) -> DiskInfo:
        return cls(
            id=msg.id,
            logical_bytes=msg.logical_bytes,
            allocated_bytes=msg.allocated_bytes,
            created_at_unix_ms=msg.created_at_unix_ms,
            label=msg.label,
            attached_sandbox_id=msg.attached_sandbox_id,
            snapshots=tuple(msg.snapshots),
        )


@dataclass(frozen=True, slots=True)
class DiskSnapshotResult:
    disk_id: str
    snapshot_id: str
    clone_method: DiskCloneMethod
    logical_bytes: int
    allocated_bytes: int

    @classmethod
    def from_proto(cls, msg: pb.SnapshotDiskResponse) -> DiskSnapshotResult:
        return cls(
            disk_id=msg.disk_id,
            snapshot_id=msg.snapshot_id,
            clone_method=DiskCloneMethod(msg.clone_method),
            logical_bytes=msg.logical_bytes,
            allocated_bytes=msg.allocated_bytes,
        )


@dataclass(frozen=True, slots=True)
class DiskCloneResult:
    disk: DiskInfo
    clone_method: DiskCloneMethod

    @classmethod
    def from_proto(cls, msg: pb.CloneDiskResponse) -> DiskCloneResult:
        return cls(
            disk=DiskInfo.from_proto(msg.disk),
            clone_method=DiskCloneMethod(msg.clone_method),
        )


@dataclass(frozen=True, slots=True)
class DiskRollbackResult:
    disk: DiskInfo
    clone_method: DiskCloneMethod

    @classmethod
    def from_proto(cls, msg: pb.RollbackDiskResponse) -> DiskRollbackResult:
        return cls(
            disk=DiskInfo.from_proto(msg.disk),
            clone_method=DiskCloneMethod(msg.clone_method),
        )


@dataclass(frozen=True, slots=True)
class CacheBaseInfo:
    """Immutable `0o444` anti-poisoning CoW cache base metadata."""

    key: str
    digest_sha256: str
    logical_bytes: int
    allocated_bytes: int
    block_size: int

    @classmethod
    def from_proto(cls, msg: pb.CacheBaseInfo) -> CacheBaseInfo:
        return cls(
            key=msg.key,
            digest_sha256=msg.digest_sha256,
            logical_bytes=msg.logical_bytes,
            allocated_bytes=msg.allocated_bytes,
            block_size=msg.block_size,
        )


@dataclass(frozen=True, slots=True)
class ReloadSecretsResult:
    sandbox: SandboxInfo
    network: SandboxNetworkInfo | None
    reloaded_secret_names: tuple[str, ...] = ()

    @classmethod
    def from_proto(cls, msg: pb.ReloadSecretsResponse) -> ReloadSecretsResult:
        return cls(
            sandbox=SandboxInfo.from_proto(msg.sandbox),
            network=(
                SandboxNetworkInfo.from_proto(msg.network)
                if msg.HasField("network")
                else None
            ),
            reloaded_secret_names=tuple(msg.reloaded_secret_names),
        )

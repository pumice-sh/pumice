from __future__ import annotations

import io
import tarfile
import threading
import time
from collections.abc import Iterator, Sequence
from concurrent import futures
from pathlib import Path
from typing import Any, NoReturn, cast

import grpc
import pytest

from pumice import (
    AsyncPumiceClient,
    AsyncSandbox,
    CacheBaseInfo,
    CheckpointInfo,
    CheckpointNode,
    CommandExitStatus,
    DiskCloneMethod,
    InvalidArgumentError,
    NetworkConfig,
    PersistentDiskConfig,
    PreconditionError,
    ProxyUpstreamTlsMode,
    PtyConfig,
    PtySessionInfo,
    PumiceClient,
    PumiceError,
    ReloadSecretsResult,
    Sandbox,
    SandboxNotFoundError,
    SecretPlaceholderConfig,
    WorkspaceConfig,
    WorkspaceDiffKind,
    WorkspaceDriftPolicy,
    WorkspaceGitMergeMode,
    resolve_image_assets_dir,
    resolve_socket_path,
)
from pumice._proto.pumice.v1 import sandbox_pb2 as pb
from pumice._proto.pumice.v1 import sandbox_pb2_grpc as pb_grpc
from pumice.archive import extract_tar_safely


def _abort(context: grpc.ServicerContext, code: grpc.StatusCode, details: str) -> NoReturn:
    context.abort(code, details)
    raise AssertionError("grpc context.abort did not raise")


class _MockPtySession:
    def __init__(
        self,
        *,
        sandbox_id: str,
        session_id: str,
        argv: list[str],
        cols: int,
        rows: int,
        term: str,
        detach_on_disconnect: bool,
        created_at_unix_ms: int,
    ) -> None:
        self.sandbox_id = sandbox_id
        self.session_id = session_id
        self.argv = argv
        self.cols = cols
        self.rows = rows
        self.term = term
        self.detach_on_disconnect = detach_on_disconnect
        self.created_at_unix_ms = created_at_unix_ms
        self.last_attached_unix_ms = created_at_unix_ms
        self.alive = True
        self.attached = True
        self.scrollback = bytearray()
        self.exit: pb.CommandExit | None = None

    def to_proto(self) -> pb.PtySessionInfo:
        if not self.alive:
            state = pb.PTY_SESSION_STATE_EXITED
        elif self.attached:
            state = pb.PTY_SESSION_STATE_ATTACHED
        else:
            state = pb.PTY_SESSION_STATE_DETACHED
        return pb.PtySessionInfo(
            session_id=self.session_id,
            sandbox_id=self.sandbox_id,
            state=state,
            argv=self.argv,
            cols=self.cols,
            rows=self.rows,
            term=self.term,
            created_at_unix_ms=self.created_at_unix_ms,
            last_attached_unix_ms=self.last_attached_unix_ms,
            buffered_bytes=len(self.scrollback),
            exit=self.exit,
            detach_on_disconnect=self.detach_on_disconnect,
        )


class MockSandboxServicer(pb_grpc.SandboxServiceServicer):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_sb = 0
        self._next_cp = 0
        self.sandboxes: dict[str, pb.SandboxInfo] = {}
        self.checkpoints: dict[str, pb.CheckpointInfo] = {}
        self.files: dict[str, dict[str, tuple[int, int, bytes]]] = {}
        self.rollback_calls: dict[str, int] = {}
        self.last_assets_dir: str = ""
        self.last_create_request: pb.CreateSandboxRequest | None = None
        self.last_fork_request: pb.ForkSandboxRequest | None = None
        self.fail_fork_after: int | None = None
        self.fork_count = 0
        self._next_ws_seq = 0
        self.branches: dict[str, pb.WorkspaceBranchInfo] = {}
        self.branch_files: dict[str, dict[str, bytes]] = {}
        self.synced_commits: dict[tuple[str, str], str] = {}
        self._next_disk_seq = 0
        self.disks: dict[str, pb.DiskInfo] = {}
        self.disk_snapshots: dict[str, dict[str, int]] = {}
        self.caches: dict[str, pb.CacheBaseInfo] = {}
        self.last_interactive_start: pb.RunCommandRequest | None = None
        self.interactive_inputs: list[bytes] = []
        self.interactive_resizes: list[tuple[int, int]] = []
        self.interactive_eof: bool = False
        self._next_pty_seq = 0
        self.pty_sessions: dict[str, dict[str, _MockPtySession]] = {}

    @staticmethod
    def _build_network_info(net: pb.NetworkConfig, idx: int) -> pb.SandboxNetworkInfo | None:
        if not net.enabled:
            return None
        return pb.SandboxNetworkInfo(
            enabled=True,
            proxy_url=f"http://127.0.0.1:{30000 + idx}",
            allowed_hosts=list(net.allowed_hosts),
            secret_names=[s.name for s in net.secrets],
            secret_placeholders={
                s.name: (s.placeholder or f"pumice_secret_mock_{s.name}")
                for s in net.secrets
            },
            deny_connect=net.deny_connect,
            upstream_tls_mode=net.upstream_tls_mode,
            mitm_enabled=net.enable_mitm,
            mitm_ca_cert_pem=(
                "-----BEGIN CERTIFICATE-----\nMOCK-CA\n-----END CERTIFICATE-----\n"
                if net.enable_mitm
                else ""
            ),
            mitm_ca_guest_path=(
                net.mitm_ca_guest_path
                or ("/etc/ssl/pumice-mitm-ca.pem" if net.enable_mitm else "")
            ),
            mitm_hosts=list(net.mitm_hosts),
        )

    def _attach_disk_locked(
        self, disk_cfg: pb.PersistentDiskConfig, sb_id: str, context: grpc.ServicerContext
    ) -> pb.SandboxDiskInfo:
        if disk_cfg.cache_key:
            cache = self.caches.get(disk_cfg.cache_key)
            if cache is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown cache {disk_cfg.cache_key}")
            return pb.SandboxDiskInfo(
                disk_id=f"cache-{sb_id}",
                mount_path=disk_cfg.mount_path or "/mnt/disk",
                read_only=disk_cfg.read_only,
                device_path="/dev/vdb",
                cache_key=cache.key,
                ephemeral=True,
            )
        disk = self.disks.get(disk_cfg.disk_id)
        if disk is None:
            _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown disk {disk_cfg.disk_id}")
        if disk.attached_sandbox_id and not disk_cfg.read_only:
            _abort(
                context,
                grpc.StatusCode.FAILED_PRECONDITION,
                f"disk {disk_cfg.disk_id} already attached to {disk.attached_sandbox_id}",
            )
        if not disk.attached_sandbox_id:
            disk.attached_sandbox_id = sb_id
        return pb.SandboxDiskInfo(
            disk_id=disk.id,
            mount_path=disk_cfg.mount_path or "/mnt/disk",
            read_only=disk_cfg.read_only,
            device_path="/dev/vdb",
        )

    @staticmethod
    def _build_workspace_info(ws: pb.WorkspaceConfig, sb_id: str) -> pb.SandboxWorkspaceInfo | None:
        if not ws.branch and not ws.host_repo_path:
            return None
        return pb.SandboxWorkspaceInfo(
            branch=ws.branch or f"ws-{sb_id}",
            mount_path=ws.mount_path or "/workspace",
            base_commit="1" * 64,
            head_commit="1" * 64,
            tree_id="2" * 64,
            host_repo_path=ws.host_repo_path,
        )

    def GetCapabilities(
        self, request: pb.GetCapabilitiesRequest, context: grpc.ServicerContext
    ) -> pb.GetCapabilitiesResponse:
        return pb.GetCapabilitiesResponse(
            daemon_version="0.1.0-mock",
            wire_protocol_version=1,
            api_version="pumice.v1",
            host_arch="x86_64",
            kvm_available=True,
            asset_version="mock-v1",
            assets_ready=True,
            default_vcpu_count=2,
            default_mem_size_mib=512,
            default_command_timeout_ms=60_000,
            capabilities=pb.CapabilityFlags(
                warm_base_fork=True,
                in_place_rollback=True,
                virtio_console_shm=True,
                pure_ram_overlay=True,
                file_copy=True,
                mcp_server=True,
                user_space_network=True,
                interactive_pty=True,
                workspace_cow=True,
            ),
        )

    def CreateSandbox(
        self, request: pb.CreateSandboxRequest, context: grpc.ServicerContext
    ) -> pb.CreateSandboxResponse:
        with self._lock:
            self._next_sb += 1
            sb_id = f"sb-{self._next_sb}"
            self.last_assets_dir = request.assets_dir
            self.last_create_request = request
            disk_info = (
                self._attach_disk_locked(request.disk, sb_id, context)
                if request.HasField("disk")
                else None
            )
            info = pb.SandboxInfo(
                id=sb_id,
                name=request.name or sb_id,
                state=pb.SANDBOX_STATE_READY,
                vcpu_count=request.vcpu_count or 2,
                mem_size_mib=request.mem_size_mib or 512,
                labels=dict(request.labels),
                network=self._build_network_info(request.network, self._next_sb)
                if request.HasField("network")
                else None,
                workspace=self._build_workspace_info(request.workspace, sb_id)
                if request.HasField("workspace")
                else None,
                disk=disk_info,
            )
            self.sandboxes[sb_id] = info
            self.files[sb_id] = {}
            return pb.CreateSandboxResponse(sandbox=info, boot_us=12_345)

    def GetSandbox(
        self, request: pb.GetSandboxRequest, context: grpc.ServicerContext
    ) -> pb.GetSandboxResponse:
        with self._lock:
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            return pb.GetSandboxResponse(sandbox=info)

    def ListSandboxes(
        self, request: pb.ListSandboxesRequest, context: grpc.ServicerContext
    ) -> pb.ListSandboxesResponse:
        with self._lock:
            out = []
            for info in self.sandboxes.values():
                if request.states and info.state not in request.states:
                    continue
                if (
                    request.parent_checkpoint_id
                    and info.parent_checkpoint_id != request.parent_checkpoint_id
                ):
                    continue
                if any(info.labels.get(k) != v for k, v in request.label_selector.items()):
                    continue
                out.append(info)
            return pb.ListSandboxesResponse(sandboxes=out)

    def RemoveSandbox(
        self, request: pb.RemoveSandboxRequest, context: grpc.ServicerContext
    ) -> pb.RemoveSandboxResponse:
        with self._lock:
            sb = self.sandboxes.get(request.sandbox_id)
            if sb is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            del self.sandboxes[request.sandbox_id]
            self.files.pop(request.sandbox_id, None)
            self.pty_sessions.pop(request.sandbox_id, None)
            if sb.HasField("disk") and sb.disk.disk_id in self.disks:
                disk = self.disks[sb.disk.disk_id]
                if disk.attached_sandbox_id == request.sandbox_id:
                    disk.attached_sandbox_id = ""
            if sb.parent_checkpoint_id and sb.parent_checkpoint_id in self.checkpoints:
                cp = self.checkpoints[sb.parent_checkpoint_id]
                if cp.ref_count > 0:
                    cp.ref_count -= 1
                    anc = cp.parent_checkpoint_id
                    while anc and anc in self.checkpoints:
                        parent = self.checkpoints[anc]
                        if parent.descendant_ref_count > 0:
                            parent.descendant_ref_count -= 1
                        anc = parent.parent_checkpoint_id
            return pb.RemoveSandboxResponse(sandbox_id=request.sandbox_id)

    def CreateCheckpoint(
        self, request: pb.CreateCheckpointRequest, context: grpc.ServicerContext
    ) -> pb.CreateCheckpointResponse:
        with self._lock:
            sb = self.sandboxes.get(request.sandbox_id)
            if sb is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            self._next_cp += 1
            cp_id = f"cp-{self._next_cp}"
            parent_id = sb.parent_checkpoint_id
            depth = 0
            if parent_id and parent_id in self.checkpoints:
                parent = self.checkpoints[parent_id]
                parent.child_count += 1
                depth = parent.depth + 1
            cp = pb.CheckpointInfo(
                id=cp_id,
                name=request.name or cp_id,
                source_sandbox_id=sb.id,
                vcpu_count=sb.vcpu_count,
                mem_size_mib=sb.mem_size_mib,
                memory_file_bytes=64 * 1024 * 1024,
                created_at_unix_ms=1_700_000_000_000 + self._next_cp,
                labels=dict(request.labels),
                asset_version="mock-v1",
                parent_checkpoint_id=parent_id,
                depth=depth,
            )
            self.checkpoints[cp_id] = cp
            return pb.CreateCheckpointResponse(checkpoint=cp, checkpoint_us=9_000)

    def ListCheckpoints(
        self, request: pb.ListCheckpointsRequest, context: grpc.ServicerContext
    ) -> pb.ListCheckpointsResponse:
        with self._lock:
            subtree = None
            if request.ancestor_checkpoint_id:
                subtree = set()
                if request.ancestor_checkpoint_id in self.checkpoints:
                    subtree.add(request.ancestor_checkpoint_id)
                    changed = True
                    while changed:
                        changed = False
                        for cp in self.checkpoints.values():
                            if cp.parent_checkpoint_id in subtree and cp.id not in subtree:
                                subtree.add(cp.id)
                                changed = True
            cps = [
                cp
                for cp in self.checkpoints.values()
                if all(cp.labels.get(k) == v for k, v in request.label_selector.items())
                and (
                    not request.parent_checkpoint_id
                    or cp.parent_checkpoint_id == request.parent_checkpoint_id
                )
                and (subtree is None or cp.id in subtree)
            ]
            cps.sort(key=lambda c: (c.depth, c.created_at_unix_ms, c.id))
            return pb.ListCheckpointsResponse(checkpoints=cps)

    def RemoveCheckpoint(
        self, request: pb.RemoveCheckpointRequest, context: grpc.ServicerContext
    ) -> pb.RemoveCheckpointResponse:
        with self._lock:
            target = self.checkpoints.get(request.checkpoint_id)
            if target is None:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown checkpoint {request.checkpoint_id}",
                )
            if target.ref_count > 0:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"checkpoint {request.checkpoint_id} is still in use",
                )
            parent_id = target.parent_checkpoint_id
            if request.recursive:
                order: list[str] = []
                queue = [request.checkpoint_id]
                seen = {request.checkpoint_id}
                while queue:
                    cur = queue.pop(0)
                    order.append(cur)
                    kids = sorted(
                        cp.id for cp in self.checkpoints.values() if cp.parent_checkpoint_id == cur
                    )
                    for kid in kids:
                        if kid not in seen:
                            seen.add(kid)
                            queue.append(kid)
                order.reverse()
                for cid in order:
                    if self.checkpoints[cid].ref_count > 0:
                        _abort(
                            context,
                            grpc.StatusCode.FAILED_PRECONDITION,
                            f"checkpoint {request.checkpoint_id} subtree is still in use",
                        )
                for cid in order:
                    del self.checkpoints[cid]
                removed = order
            else:
                if target.child_count > 0:
                    _abort(
                        context,
                        grpc.StatusCode.FAILED_PRECONDITION,
                        f"checkpoint {request.checkpoint_id} has child checkpoints",
                    )
                del self.checkpoints[request.checkpoint_id]
                removed = [request.checkpoint_id]
            if parent_id and parent_id in self.checkpoints:
                self.checkpoints[parent_id].child_count = max(
                    0, self.checkpoints[parent_id].child_count - 1
                )
            return pb.RemoveCheckpointResponse(
                checkpoint_id=request.checkpoint_id,
                removed_checkpoint_ids=removed,
            )

    def ForkSandbox(
        self, request: pb.ForkSandboxRequest, context: grpc.ServicerContext
    ) -> pb.ForkSandboxResponse:
        with self._lock:
            cp = self.checkpoints.get(request.checkpoint_id)
            if cp is None:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown checkpoint {request.checkpoint_id}",
                )
            if self.fail_fork_after is not None and self.fork_count >= self.fail_fork_after:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "simulated fork capacity failure",
                )
            cp.ref_count += 1
            anc = cp.parent_checkpoint_id
            while anc and anc in self.checkpoints:
                parent = self.checkpoints[anc]
                parent.descendant_ref_count += 1
                anc = parent.parent_checkpoint_id
            self.fork_count += 1
            self._next_sb += 1
            self.last_fork_request = request
            sb_id = f"sb-fork-{self._next_sb}"
            disk_info = (
                self._attach_disk_locked(request.disk, sb_id, context)
                if request.HasField("disk")
                else None
            )
            info = pb.SandboxInfo(
                id=sb_id,
                name=request.name or sb_id,
                state=pb.SANDBOX_STATE_READY,
                parent_checkpoint_id=cp.id,
                epoch_id=0,
                vcpu_count=cp.vcpu_count,
                mem_size_mib=cp.mem_size_mib,
                labels=dict(request.labels),
                network=self._build_network_info(request.network, self._next_sb)
                if request.HasField("network")
                else None,
                workspace=self._build_workspace_info(request.workspace, sb_id)
                if request.HasField("workspace")
                else None,
                disk=disk_info,
            )
            self.sandboxes[sb_id] = info
            self.files[sb_id] = {}
            return pb.ForkSandboxResponse(sandbox=info, fork_us=1_500)

    def RollbackSandbox(
        self, request: pb.RollbackSandboxRequest, context: grpc.ServicerContext
    ) -> pb.RollbackSandboxResponse:
        with self._lock:
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            if not info.parent_checkpoint_id:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    "cannot rollback cold sandbox without parent checkpoint",
                )
            updated = pb.SandboxInfo()
            updated.CopyFrom(info)
            updated.epoch_id += 1
            updated.rollback_count += 1
            updated.last_rollback_us = 650
            self.sandboxes[request.sandbox_id] = updated
            self.files[request.sandbox_id] = {}
            self.pty_sessions.pop(request.sandbox_id, None)
            self.rollback_calls[request.sandbox_id] = (
                self.rollback_calls.get(request.sandbox_id, 0) + 1
            )
            return pb.RollbackSandboxResponse(
                sandbox=updated,
                epoch_id=updated.epoch_id,
                dirty_pages_discarded=128,
                rollback_us=650,
            )

    def RunCommand(
        self, request: pb.RunCommandRequest, context: grpc.ServicerContext
    ) -> Iterator[pb.RunCommandEvent]:
        with self._lock:
            if request.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            if not request.argv:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "argv must not be empty")
            file_count = len(self.files.get(request.sandbox_id, {}))

        joined = " ".join(request.argv)
        env_part = ",".join(f"{k}={v}" for k, v in sorted(request.env.items()))
        out = (
            f"sb={request.sandbox_id};cwd={request.cwd};env={env_part};"
            f"files={file_count};cmd={joined}\n"
        )
        yield pb.RunCommandEvent(seq=1, stdout=out.encode("utf-8"))
        if request.argv[0] == "fail":
            yield pb.RunCommandEvent(seq=2, stderr=b"boom\n")
            yield pb.RunCommandEvent(
                seq=3,
                exit=pb.CommandExit(
                    exit_code=42,
                    status=pb.COMMAND_EXIT_STATUS_EXITED,
                    duration_ms=2,
                ),
            )
        else:
            yield pb.RunCommandEvent(
                seq=2,
                exit=pb.CommandExit(
                    exit_code=0,
                    status=pb.COMMAND_EXIT_STATUS_EXITED,
                    duration_ms=1,
                ),
            )

    def CopyToSandbox(
        self,
        request_iterator: Iterator[pb.CopyToSandboxRequest],
        context: grpc.ServicerContext,
    ) -> pb.CopyToSandboxResponse:
        header: pb.CopyToSandboxHeader | None = None
        buf = bytearray()
        for msg in request_iterator:
            which = msg.WhichOneof("payload")
            if which == "header":
                header = msg.header
            elif which == "chunk":
                buf.extend(msg.chunk)
        if header is None:
            _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "missing header")
        with self._lock:
            if header.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {header.sandbox_id}")
            self.files[header.sandbox_id][header.guest_path] = (
                int(header.format),
                int(header.mode),
                bytes(buf),
            )
        return pb.CopyToSandboxResponse(bytes_transferred=len(buf), files_transferred=1)

    def CopyFromSandbox(
        self, request: pb.CopyFromSandboxRequest, context: grpc.ServicerContext
    ) -> Iterator[pb.CopyFromSandboxResponse]:
        with self._lock:
            sb_files = self.files.get(request.sandbox_id)
            if sb_files is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            entry = sb_files.get(request.guest_path)
            if entry is None:
                _abort(
                    context, grpc.StatusCode.NOT_FOUND, f"missing guest file {request.guest_path}"
                )
            fmt, mode, data = entry
        yield pb.CopyFromSandboxResponse(
            header=pb.CopyFromSandboxHeader(
                format=cast(pb.CopyFormat, fmt), total_bytes=len(data), mode=mode
            )
        )
        for i in range(0, len(data), 16):
            yield pb.CopyFromSandboxResponse(chunk=data[i : i + 16])
        yield pb.CopyFromSandboxResponse(
            trailer=pb.CopyFromSandboxTrailer(bytes_transferred=len(data), files_transferred=1)
        )

    def SnapshotWorkspace(
        self, request: pb.SnapshotWorkspaceRequest, context: grpc.ServicerContext
    ) -> pb.SnapshotWorkspaceResponse:
        host_dir = Path(request.host_path)
        if not host_dir.is_dir():
            _abort(
                context,
                grpc.StatusCode.INVALID_ARGUMENT,
                f"missing host_path {request.host_path}",
            )
        if not request.branch:
            _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "branch must not be empty")
        files: dict[str, bytes] = {}
        for p in sorted(host_dir.rglob("*")):
            if p.is_file() and ".git" not in p.parts:
                files[p.relative_to(host_dir).as_posix()] = p.read_bytes()
        with self._lock:
            self._next_ws_seq += 1
            seq = self._next_ws_seq
            commit_id = f"{seq:064x}"
            tree_id = f"{(seq + 1000):064x}"
            prev = self.branches.get(request.branch)
            parents = [prev.head_commit_id] if prev else []
            commit = pb.WorkspaceCommitInfo(
                commit_id=commit_id,
                tree_id=tree_id,
                parents=parents,
                message=request.message,
                author=request.author,
                created_at_unix_ms=1_700_000_010_000 + seq,
            )
            self.branches[request.branch] = pb.WorkspaceBranchInfo(
                name=request.branch,
                head_commit_id=commit_id,
                tree_id=tree_id,
                message=request.message,
                created_at_unix_ms=1_700_000_010_000 + seq,
            )
            self.branch_files[request.branch] = files
            total_bytes = sum(len(v) for v in files.values())
            return pb.SnapshotWorkspaceResponse(
                branch=request.branch,
                commit=commit,
                file_count=len(files),
                total_bytes=total_bytes,
                new_blobs=len(files),
                reused_blobs=0,
                git_head_oid=("a" * 40) if request.git_repo else "",
                git_branch="main" if request.git_repo else "",
                git_is_clean=True if request.git_repo else False,
            )

    def ListWorkspaceBranches(
        self, request: pb.ListWorkspaceBranchesRequest, context: grpc.ServicerContext
    ) -> pb.ListWorkspaceBranchesResponse:
        with self._lock:
            ordered = [self.branches[k] for k in sorted(self.branches)]
            return pb.ListWorkspaceBranchesResponse(branches=ordered)

    def ForkWorkspaceBranch(
        self, request: pb.ForkWorkspaceBranchRequest, context: grpc.ServicerContext
    ) -> pb.ForkWorkspaceBranchResponse:
        with self._lock:
            src = self.branches.get(request.source_branch)
            if src is None:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown branch {request.source_branch}",
                )
            if request.new_branch in self.branches:
                _abort(
                    context,
                    grpc.StatusCode.ALREADY_EXISTS,
                    f"branch exists {request.new_branch}",
                )
            forked = pb.WorkspaceBranchInfo(
                name=request.new_branch,
                head_commit_id=src.head_commit_id,
                tree_id=src.tree_id,
                message=src.message,
                created_at_unix_ms=src.created_at_unix_ms + 1,
            )
            self.branches[request.new_branch] = forked
            self.branch_files[request.new_branch] = dict(self.branch_files[request.source_branch])
            return pb.ForkWorkspaceBranchResponse(branch=forked)

    def DeleteWorkspaceBranch(
        self, request: pb.DeleteWorkspaceBranchRequest, context: grpc.ServicerContext
    ) -> pb.DeleteWorkspaceBranchResponse:
        with self._lock:
            if request.branch not in self.branches:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown branch {request.branch}")
            del self.branches[request.branch]
            self.branch_files.pop(request.branch, None)
            return pb.DeleteWorkspaceBranchResponse(branch=request.branch)

    def _compute_diff(
        self, base_ref: str, target_ref: str, include_patch: bool
    ) -> tuple[str, str, list[pb.WorkspaceDiffEntry], pb.WorkspaceDiffStats, str] | None:
        base_b = self.branches.get(base_ref)
        target_b = self.branches.get(target_ref)
        if base_b is None or target_b is None:
            return None
        base_files = self.branch_files[base_ref]
        target_files = self.branch_files[target_ref]
        entries: list[pb.WorkspaceDiffEntry] = []
        added = deleted = modified = bytes_added = bytes_deleted = 0
        patch_lines: list[str] = []
        for rel in sorted(set(base_files) | set(target_files)):
            old = base_files.get(rel)
            new = target_files.get(rel)
            if old is None and new is not None:
                added += 1
                bytes_added += len(new)
                entries.append(
                    pb.WorkspaceDiffEntry(
                        path=rel,
                        kind=pb.WORKSPACE_DIFF_KIND_ADDED,
                        new_kind="file",
                        new_size=len(new),
                    )
                )
                if include_patch:
                    patch_lines.append(f"+++ b/{rel}\n+{new.decode('utf-8', errors='replace')}")
            elif old is not None and new is None:
                deleted += 1
                bytes_deleted += len(old)
                entries.append(
                    pb.WorkspaceDiffEntry(
                        path=rel,
                        kind=pb.WORKSPACE_DIFF_KIND_DELETED,
                        old_kind="file",
                        old_size=len(old),
                    )
                )
                if include_patch:
                    patch_lines.append(f"--- a/{rel}\n-{old.decode('utf-8', errors='replace')}")
            elif old is not None and new is not None and old != new:
                modified += 1
                bytes_added += len(new)
                bytes_deleted += len(old)
                entries.append(
                    pb.WorkspaceDiffEntry(
                        path=rel,
                        kind=pb.WORKSPACE_DIFF_KIND_MODIFIED,
                        old_kind="file",
                        new_kind="file",
                        old_size=len(old),
                        new_size=len(new),
                    )
                )
                if include_patch:
                    patch_lines.append(
                        f"--- a/{rel}\n+++ b/{rel}\n"
                        f"-{old.decode('utf-8', errors='replace')}\n"
                        f"+{new.decode('utf-8', errors='replace')}"
                    )
        stats = pb.WorkspaceDiffStats(
            added=added,
            deleted=deleted,
            modified=modified,
            bytes_added=bytes_added,
            bytes_deleted=bytes_deleted,
        )
        return base_b.tree_id, target_b.tree_id, entries, stats, "\n".join(patch_lines)

    def DiffWorkspace(
        self, request: pb.DiffWorkspaceRequest, context: grpc.ServicerContext
    ) -> pb.DiffWorkspaceResponse:
        with self._lock:
            computed = self._compute_diff(
                request.base_ref, request.target_ref, request.include_patch
            )
            if computed is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, "unknown workspace ref")
            base_tree, target_tree, entries, stats, patch = computed
            return pb.DiffWorkspaceResponse(
                base_tree=base_tree,
                target_tree=target_tree,
                entries=entries,
                stats=stats,
                unified_patch=patch,
            )

    def SyncWorkspaceToSandbox(
        self, request: pb.SyncWorkspaceToSandboxRequest, context: grpc.ServicerContext
    ) -> pb.SyncWorkspaceToSandboxResponse:
        with self._lock:
            if request.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            b = self.branches.get(request.branch)
            if b is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown branch {request.branch}")
            guest_path = request.guest_path or "/workspace"
            key = (request.sandbox_id, guest_path)
            incremental = (not request.full_sync) and (key in self.synced_commits)
            self.synced_commits[key] = b.head_commit_id
            files = self.branch_files[request.branch]
            return pb.SyncWorkspaceToSandboxResponse(
                branch=request.branch,
                commit_id=b.head_commit_id,
                tree_id=b.tree_id,
                guest_path=guest_path,
                incremental=incremental,
                written_entries=len(files),
                deleted_entries=0,
                unchanged_entries=0,
                bytes_transferred=sum(len(v) for v in files.values()),
            )

    def SyncWorkspaceFromSandbox(
        self, request: pb.SyncWorkspaceFromSandboxRequest, context: grpc.ServicerContext
    ) -> pb.SyncWorkspaceFromSandboxResponse:
        with self._lock:
            if request.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            self._next_ws_seq += 1
            seq = self._next_ws_seq
            prev = self.branches.get(request.branch)
            parent_id = prev.head_commit_id if prev else ""
            commit_id = f"{seq:064x}"
            tree_id = f"{(seq + 2000):064x}"
            files = dict(self.branch_files.get(request.branch, {}))
            files["agent_edit.py"] = b"def edited(): return 42\n"
            self.branch_files[request.branch] = files
            commit = pb.WorkspaceCommitInfo(
                commit_id=commit_id,
                tree_id=tree_id,
                parents=[parent_id] if parent_id else [],
                message=request.message,
                author=request.author,
                created_at_unix_ms=1_700_000_020_000 + seq,
            )
            self.branches[request.branch] = pb.WorkspaceBranchInfo(
                name=request.branch,
                head_commit_id=commit_id,
                tree_id=tree_id,
                message=request.message,
                created_at_unix_ms=1_700_000_020_000 + seq,
            )
            return pb.SyncWorkspaceFromSandboxResponse(
                branch=request.branch,
                commit=commit,
                parent_commit_id=parent_id,
                file_count=len(files),
                total_bytes=sum(len(v) for v in files.values()),
                new_blobs=1,
                reused_blobs=max(0, len(files) - 1),
                diff_from_parent=pb.WorkspaceDiffStats(
                    added=1, bytes_added=len(files["agent_edit.py"])
                ),
            )

    def MergeBackWorkspace(
        self, request: pb.MergeBackWorkspaceRequest, context: grpc.ServicerContext
    ) -> pb.MergeBackWorkspaceResponse:
        with self._lock:
            computed = self._compute_diff(request.base_ref, request.target_ref, True)
            if computed is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, "unknown workspace ref")
            base_tree, target_tree, _entries, stats, patch = computed
            applied = not request.dry_run
            if applied:
                host_dir = Path(request.host_dir)
                host_dir.mkdir(parents=True, exist_ok=True)
                for rel, content in self.branch_files[request.target_ref].items():
                    dst = host_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_bytes(content)
            is_new_branch = request.git_mode == pb.WORKSPACE_GIT_MERGE_MODE_NEW_BRANCH
            return pb.MergeBackWorkspaceResponse(
                applied=applied,
                dry_run=request.dry_run,
                base_tree=base_tree,
                target_tree=target_tree,
                stats=stats,
                unified_patch=patch,
                git_branch=request.git_branch if (applied and is_new_branch) else "",
                git_commit_oid=("b" * 40) if (applied and is_new_branch) else "",
            )

    @staticmethod
    def _validate_pty_session_id(session_id: str, context: grpc.ServicerContext) -> None:
        if (
            not session_id
            or len(session_id) > 64
            or session_id in (".", "..")
            or not all(c.isalnum() or c in "-_." for c in session_id)
        ):
            _abort(context, grpc.StatusCode.INVALID_ARGUMENT, f"invalid session_id {session_id!r}")

    def ListPtySessions(
        self, request: pb.ListPtySessionsRequest, context: grpc.ServicerContext
    ) -> pb.ListPtySessionsResponse:
        with self._lock:
            if not request.sandbox_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "sandbox_id must not be empty")
            if request.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            sessions = list(self.pty_sessions.get(request.sandbox_id, {}).values())
            sessions.sort(key=lambda s: (s.created_at_unix_ms, s.session_id))
            return pb.ListPtySessionsResponse(sessions=[s.to_proto() for s in sessions])

    def ClosePtySession(
        self, request: pb.ClosePtySessionRequest, context: grpc.ServicerContext
    ) -> pb.ClosePtySessionResponse:
        with self._lock:
            if not request.sandbox_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "sandbox_id must not be empty")
            if not request.session_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "session_id must not be empty")
            if request.signal < 0:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "signal must be >= 0")
            if request.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            sb_sessions = self.pty_sessions.get(request.sandbox_id, {})
            session = sb_sessions.pop(request.session_id, None)
            if session is None:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown PTY session {request.session_id}",
                )
            session.alive = False
            session.attached = False
            return pb.ClosePtySessionResponse(
                sandbox_id=request.sandbox_id,
                session_id=request.session_id,
                closed=True,
            )

    def RunInteractive(
        self,
        request_iterator: Iterator[pb.RunInteractiveRequest],
        context: grpc.ServicerContext,
    ) -> Iterator[pb.RunCommandEvent]:
        first = next(request_iterator, None)
        if first is None or first.WhichOneof("input") != "start":
            _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "first message must be start")
        start = first.start
        session: _MockPtySession | None = None
        is_reattach = False
        replay = b""
        with self._lock:
            if start.sandbox_id not in self.sandboxes:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {start.sandbox_id}")
            pty = start.pty
            if not pty.enabled and (
                pty.session_id or pty.detach_on_disconnect or pty.replay_bytes > 0
            ):
                _abort(
                    context,
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "named PTY options require pty.enabled = true",
                )
            if not pty.session_id and (pty.detach_on_disconnect or pty.replay_bytes > 0):
                _abort(
                    context,
                    grpc.StatusCode.INVALID_ARGUMENT,
                    "detach_on_disconnect and replay_bytes require session_id",
                )
            if pty.session_id:
                self._validate_pty_session_id(pty.session_id, context)
                sb_sessions = self.pty_sessions.setdefault(start.sandbox_id, {})
                existing = sb_sessions.get(pty.session_id)
                if existing is not None and (existing.alive or not start.argv):
                    session = existing
                    is_reattach = True
                    if pty.cols > 0:
                        existing.cols = pty.cols
                    if pty.rows > 0:
                        existing.rows = pty.rows
                    self._next_pty_seq += 1
                    existing.last_attached_unix_ms = 1_700_000_040_000 + self._next_pty_seq
                    if existing.alive:
                        existing.attached = True
                    replay = (
                        bytes(existing.scrollback[-pty.replay_bytes:])
                        if pty.replay_bytes > 0
                        else bytes(existing.scrollback)
                    )
                else:
                    if not start.argv:
                        _abort(
                            context,
                            grpc.StatusCode.NOT_FOUND,
                            f"unknown PTY session {pty.session_id}",
                        )
                    self._next_pty_seq += 1
                    session = _MockPtySession(
                        sandbox_id=start.sandbox_id,
                        session_id=pty.session_id,
                        argv=list(start.argv),
                        cols=pty.cols or 80,
                        rows=pty.rows or 24,
                        term=pty.term or "xterm-256color",
                        detach_on_disconnect=pty.detach_on_disconnect,
                        created_at_unix_ms=1_700_000_040_000 + self._next_pty_seq,
                    )
                    sb_sessions[pty.session_id] = session
            elif not start.argv:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "argv must not be empty")

            self.last_interactive_start = start
            self.interactive_inputs = []
            self.interactive_resizes = []
            self.interactive_eof = False

        seq = 0
        try:
            if is_reattach:
                assert session is not None
                if replay:
                    seq += 1
                    yield pb.RunCommandEvent(seq=seq, stdout=replay)
                if not session.alive:
                    seq += 1
                    assert session.exit is not None
                    yield pb.RunCommandEvent(seq=seq, exit=session.exit)
                    return
            else:
                cols = session.cols if session is not None else start.pty.cols
                rows = session.rows if session is not None else start.pty.rows
                term = session.term if session is not None else start.pty.term
                banner = (
                    f"pty:{cols}x{rows}:{term}:"
                    f"cwd={start.cwd}:cmd={' '.join(start.argv)}\n"
                ).encode()
                if session is not None:
                    with self._lock:
                        session.scrollback.extend(banner)
                seq += 1
                yield pb.RunCommandEvent(seq=seq, stdout=banner)
                if start.env.get("MOCK_PTY_STDERR") == "1":
                    seq += 1
                    yield pb.RunCommandEvent(seq=seq, stderr=b"pty-err\n")
                if start.env.get("MOCK_PTY_NO_EXIT") == "1":
                    return

            for req in request_iterator:
                which = req.WhichOneof("input")
                if which == "stdin":
                    seq += 1
                    data = bytes(req.stdin)
                    out = b"echo:" + data
                    with self._lock:
                        self.interactive_inputs.append(data)
                        if session is not None:
                            session.scrollback.extend(out)
                    yield pb.RunCommandEvent(seq=seq, stdout=out)
                    if session is not None and data.strip() in (b"exit", b"exit 0"):
                        seq += 1
                        exit_msg = pb.CommandExit(
                            exit_code=0,
                            status=pb.COMMAND_EXIT_STATUS_EXITED,
                            duration_ms=2,
                        )
                        with self._lock:
                            session.alive = False
                            session.attached = False
                            session.exit = exit_msg
                        yield pb.RunCommandEvent(seq=seq, exit=exit_msg)
                        return
                elif which == "resize":
                    seq += 1
                    out = f"resize:{req.resize.cols}x{req.resize.rows}\n".encode()
                    with self._lock:
                        self.interactive_resizes.append((req.resize.cols, req.resize.rows))
                        if session is not None:
                            session.cols = req.resize.cols
                            session.rows = req.resize.rows
                            session.scrollback.extend(out)
                    yield pb.RunCommandEvent(seq=seq, stdout=out)
                elif which == "stdin_eof":
                    seq += 1
                    exit_msg = pb.CommandExit(
                        exit_code=0,
                        status=pb.COMMAND_EXIT_STATUS_EXITED,
                        duration_ms=3,
                    )
                    with self._lock:
                        self.interactive_eof = True
                        if session is not None:
                            session.alive = False
                            session.attached = False
                            session.exit = exit_msg
                    yield pb.RunCommandEvent(seq=seq, exit=exit_msg)
                    return

            if session is not None:
                disconnected = threading.Event()
                if session.detach_on_disconnect:
                    if context.add_callback(disconnected.set):
                        deadline = time.monotonic() + 5.0
                        while context.is_active() and time.monotonic() < deadline:
                            with self._lock:
                                if not session.alive:
                                    break
                            disconnected.wait(0.05)
                    return
                if context.add_callback(disconnected.set):
                    disconnected.wait(0.05)
                if not context.is_active():
                    return

            seq += 1
            exit_msg = pb.CommandExit(
                exit_code=0,
                status=pb.COMMAND_EXIT_STATUS_EXITED,
                duration_ms=1,
            )
            if session is not None:
                with self._lock:
                    session.alive = False
                    session.attached = False
                    session.exit = exit_msg
            yield pb.RunCommandEvent(seq=seq, exit=exit_msg)
        except grpc.RpcError:
            pass
        finally:
            if session is not None:
                with self._lock:
                    if session.alive:
                        if session.detach_on_disconnect:
                            session.attached = False
                        else:
                            session.alive = False
                            session.attached = False
                            self.pty_sessions.get(start.sandbox_id, {}).pop(
                                session.session_id, None
                            )

    def CreateDisk(
        self, request: pb.CreateDiskRequest, context: grpc.ServicerContext
    ) -> pb.CreateDiskResponse:
        with self._lock:
            if not request.id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "disk id must not be empty")
            if request.size_bytes == 0:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "size_bytes must be > 0")
            if request.id in self.disks:
                _abort(context, grpc.StatusCode.ALREADY_EXISTS, f"disk exists {request.id}")
            self._next_disk_seq += 1
            disk = pb.DiskInfo(
                id=request.id,
                logical_bytes=request.size_bytes,
                allocated_bytes=4096,
                created_at_unix_ms=1_700_000_030_000 + self._next_disk_seq,
                label=request.label,
            )
            self.disks[request.id] = disk
            self.disk_snapshots[request.id] = {}
            return pb.CreateDiskResponse(disk=disk)

    def GetDisk(
        self, request: pb.GetDiskRequest, context: grpc.ServicerContext
    ) -> pb.GetDiskResponse:
        with self._lock:
            disk = self.disks.get(request.disk_id)
            if disk is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown disk {request.disk_id}")
            return pb.GetDiskResponse(disk=disk)

    def ListDisks(
        self, request: pb.ListDisksRequest, context: grpc.ServicerContext
    ) -> pb.ListDisksResponse:
        with self._lock:
            ordered = [self.disks[k] for k in sorted(self.disks)]
            return pb.ListDisksResponse(disks=ordered)

    def DeleteDisk(
        self, request: pb.DeleteDiskRequest, context: grpc.ServicerContext
    ) -> pb.DeleteDiskResponse:
        with self._lock:
            disk = self.disks.get(request.disk_id)
            if disk is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown disk {request.disk_id}")
            if disk.attached_sandbox_id:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"disk {request.disk_id} is attached to {disk.attached_sandbox_id}",
                )
            del self.disks[request.disk_id]
            self.disk_snapshots.pop(request.disk_id, None)
            return pb.DeleteDiskResponse(disk_id=request.disk_id)

    def SnapshotDisk(
        self, request: pb.SnapshotDiskRequest, context: grpc.ServicerContext
    ) -> pb.SnapshotDiskResponse:
        with self._lock:
            disk = self.disks.get(request.disk_id)
            if disk is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown disk {request.disk_id}")
            if not request.snapshot_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "snapshot_id must not be empty")
            snaps = self.disk_snapshots[request.disk_id]
            if request.snapshot_id in snaps:
                _abort(
                    context,
                    grpc.StatusCode.ALREADY_EXISTS,
                    f"snapshot exists {request.snapshot_id}",
                )
            snaps[request.snapshot_id] = disk.allocated_bytes
            disk.snapshots.append(request.snapshot_id)
            return pb.SnapshotDiskResponse(
                disk_id=disk.id,
                snapshot_id=request.snapshot_id,
                clone_method=pb.DISK_CLONE_METHOD_REFLINK,
                logical_bytes=disk.logical_bytes,
                allocated_bytes=disk.allocated_bytes,
            )

    def CloneDisk(
        self, request: pb.CloneDiskRequest, context: grpc.ServicerContext
    ) -> pb.CloneDiskResponse:
        with self._lock:
            src = self.disks.get(request.source_disk_id)
            if src is None:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown disk {request.source_disk_id}",
                )
            if request.source_snapshot_id:
                if request.source_snapshot_id not in self.disk_snapshots[src.id]:
                    _abort(
                        context,
                        grpc.StatusCode.NOT_FOUND,
                        f"unknown snapshot {request.source_snapshot_id}",
                    )
            if request.new_disk_id in self.disks:
                _abort(
                    context,
                    grpc.StatusCode.ALREADY_EXISTS,
                    f"disk exists {request.new_disk_id}",
                )
            self._next_disk_seq += 1
            cloned = pb.DiskInfo(
                id=request.new_disk_id,
                logical_bytes=src.logical_bytes,
                allocated_bytes=src.allocated_bytes,
                created_at_unix_ms=1_700_000_030_000 + self._next_disk_seq,
                label=src.label,
            )
            self.disks[cloned.id] = cloned
            self.disk_snapshots[cloned.id] = {}
            return pb.CloneDiskResponse(
                disk=cloned,
                clone_method=pb.DISK_CLONE_METHOD_REFLINK,
            )

    def RollbackDisk(
        self, request: pb.RollbackDiskRequest, context: grpc.ServicerContext
    ) -> pb.RollbackDiskResponse:
        with self._lock:
            disk = self.disks.get(request.disk_id)
            if disk is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown disk {request.disk_id}")
            if disk.attached_sandbox_id:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"disk {request.disk_id} is attached to {disk.attached_sandbox_id}",
                )
            snaps = self.disk_snapshots[disk.id]
            if request.snapshot_id not in snaps:
                _abort(
                    context,
                    grpc.StatusCode.NOT_FOUND,
                    f"unknown snapshot {request.snapshot_id}",
                )
            disk.allocated_bytes = snaps[request.snapshot_id]
            return pb.RollbackDiskResponse(
                disk=disk,
                clone_method=pb.DISK_CLONE_METHOD_SPARSE_COPY,
            )

    def PromoteCacheBase(
        self, request: pb.PromoteCacheBaseRequest, context: grpc.ServicerContext
    ) -> pb.PromoteCacheBaseResponse:
        with self._lock:
            disk = self.disks.get(request.source_disk_id)
            if disk is None:
                _abort(
                    context, grpc.StatusCode.NOT_FOUND, f"unknown disk {request.source_disk_id}"
                )
            if request.cache_key in self.caches:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"cache {request.cache_key} already exists",
                )
            info = pb.CacheBaseInfo(
                key=request.cache_key,
                digest_sha256="a" * 64,
                logical_bytes=disk.logical_bytes,
                allocated_bytes=disk.allocated_bytes,
                block_size=4096,
            )
            self.caches[request.cache_key] = info
            return pb.PromoteCacheBaseResponse(cache=info)

    def ListCacheBases(
        self, request: pb.ListCacheBasesRequest, context: grpc.ServicerContext
    ) -> pb.ListCacheBasesResponse:
        del request, context
        with self._lock:
            caches = sorted(self.caches.values(), key=lambda c: c.key)
            return pb.ListCacheBasesResponse(caches=caches)

    def DeleteCacheBase(
        self, request: pb.DeleteCacheBaseRequest, context: grpc.ServicerContext
    ) -> pb.DeleteCacheBaseResponse:
        with self._lock:
            if self.caches.pop(request.cache_key, None) is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown cache {request.cache_key}")
            return pb.DeleteCacheBaseResponse(cache_key=request.cache_key, deleted=True)

    def UpdateSandboxNetwork(
        self, request: pb.UpdateSandboxNetworkRequest, context: grpc.ServicerContext
    ) -> pb.UpdateSandboxNetworkResponse:
        with self._lock:
            if not request.sandbox_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "sandbox_id must not be empty")
            if not request.HasField("network"):
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "network must be provided")
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            net = request.network
            for host in net.allowed_hosts:
                if host in ("*", "0.0.0.0/0"):
                    _abort(context, grpc.StatusCode.INVALID_ARGUMENT, f"disallowed host {host}")
            updated = pb.SandboxInfo()
            updated.CopyFrom(info)
            if not net.enabled:
                updated.ClearField("network")
                self.sandboxes[request.sandbox_id] = updated
                return pb.UpdateSandboxNetworkResponse(sandbox=updated)
            existing_ph = (
                dict(info.network.secret_placeholders) if info.HasField("network") else {}
            )
            net_info = self._build_network_info(net, self._next_sb)
            assert net_info is not None
            if info.HasField("network") and info.network.proxy_url:
                net_info.proxy_url = info.network.proxy_url
            for sec in net.secrets:
                if not sec.placeholder and sec.name in existing_ph:
                    net_info.secret_placeholders[sec.name] = existing_ph[sec.name]
            updated.network.CopyFrom(net_info)
            self.sandboxes[request.sandbox_id] = updated
            return pb.UpdateSandboxNetworkResponse(sandbox=updated, network=net_info)

    def ReloadSecrets(
        self, request: pb.ReloadSecretsRequest, context: grpc.ServicerContext
    ) -> pb.ReloadSecretsResponse:
        with self._lock:
            if not request.sandbox_id:
                _abort(context, grpc.StatusCode.INVALID_ARGUMENT, "sandbox_id must not be empty")
            info = self.sandboxes.get(request.sandbox_id)
            if info is None:
                _abort(context, grpc.StatusCode.NOT_FOUND, f"unknown sandbox {request.sandbox_id}")
            if not info.HasField("network") or not info.network.enabled:
                _abort(
                    context,
                    grpc.StatusCode.FAILED_PRECONDITION,
                    f"sandbox {request.sandbox_id} does not have networking enabled",
                )
            updated = pb.SandboxInfo()
            updated.CopyFrom(info)
            if request.secrets:
                existing_ph = dict(info.network.secret_placeholders)
                new_names: list[str] = []
                new_ph: dict[str, str] = {}
                for sec in request.secrets:
                    if sec.host_file_path and not Path(sec.host_file_path).exists():
                        _abort(
                            context,
                            grpc.StatusCode.INVALID_ARGUMENT,
                            f"missing secret file {sec.host_file_path}",
                        )
                    new_names.append(sec.name)
                    new_ph[sec.name] = (
                        sec.placeholder
                        or existing_ph.get(sec.name)
                        or f"pumice_secret_mock_{sec.name}"
                    )
                del updated.network.secret_names[:]
                updated.network.secret_names.extend(new_names)
                updated.network.secret_placeholders.clear()
                updated.network.secret_placeholders.update(new_ph)
                reloaded = new_names
            else:
                reloaded = list(info.network.secret_names)
            self.sandboxes[request.sandbox_id] = updated
            return pb.ReloadSecretsResponse(
                sandbox=updated,
                network=updated.network,
                reloaded_secret_names=reloaded,
            )


MockServer = tuple[Path, MockSandboxServicer]


@pytest.fixture()
def mock_uds_server(tmp_path: Path) -> Iterator[MockServer]:
    sock_path = tmp_path / "pumiced.sock"
    servicer = MockSandboxServicer()
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    pb_grpc.add_SandboxServiceServicer_to_server(servicer, server)  # type: ignore[no-untyped-call]
    server.add_insecure_port(f"unix://{sock_path}")
    server.start()
    try:
        yield sock_path, servicer
    finally:
        server.stop(grace=0)


def test_sync_client_full_lifecycle_and_copy(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    sock_path, servicer = mock_uds_server
    images_dir = tmp_path / "images"
    img_dir = images_dir / "py312"
    img_dir.mkdir(parents=True)
    (img_dir / "manifest.json").write_text("{}", encoding="utf-8")

    with PumiceClient(sock_path) as client:
        caps = client.capabilities()
        assert caps.kvm_available is True
        assert caps.capabilities.in_place_rollback is True

        with client.create(name="base", image="py312", images_dir=images_dir) as base:
            assert servicer.last_assets_dir == str(img_dir)
            assert base.boot_us == 12_345

            with pytest.raises(PreconditionError):
                base.rollback()

            cp = base.checkpoint(name="base-c0", labels={"suite": "swe"})
            assert cp.id == "cp-1"
            assert len(client.list_checkpoints(labels={"suite": "swe"})) == 1

            with client.fork(cp.id, name="worker-1") as sb:
                res = sb.run(["echo", "hello"], cwd="/testbed", env={"K": "V"})
                assert res.ok
                assert "cwd=/testbed" in res.stdout
                assert "env=K=V" in res.stdout

                fail_res = sb.run(["fail"])
                assert not fail_res.ok
                assert fail_res.exit_code == 42
                assert fail_res.stderr == "boom\n"
                assert fail_res.status == CommandExitStatus.EXITED

                sb.copy_in_bytes(b"patch-data-123", "/testbed/patch.diff", mode=0o640)
                assert sb.copy_out_bytes("/testbed/patch.diff") == b"patch-data-123"

                src_dir = tmp_path / "upload_dir"
                (src_dir / "sub").mkdir(parents=True)
                (src_dir / "sub" / "a.txt").write_text("alpha", encoding="utf-8")
                sb.copy_in(src_dir, "/testbed/pkg")

                dst_dir = tmp_path / "download_dir"
                sb.copy_out("/testbed/pkg", dst_dir)
                assert (dst_dir / "sub" / "a.txt").read_text(encoding="utf-8") == "alpha"

                rb = sb.rollback()
                assert rb.epoch_id == 1
                assert rb.rollback_us == 650
                assert sb.info.rollback_count == 1
                with pytest.raises(SandboxNotFoundError):
                    sb.copy_out_bytes("/testbed/patch.diff")

        assert client.list() == []
        client.remove_checkpoint(cp.id)
        assert client.list_checkpoints() == []

        with pytest.raises(SandboxNotFoundError):
            client.get("sb-does-not-exist")


def test_sync_rollout_pool_and_partial_fork_cleanup(mock_uds_server: MockServer) -> None:
    sock_path, servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        base = client.create(name="base")
        cp = base.checkpoint(name="c0")
        base.remove()

        with client.rollout_pool(cp.id, size=3) as pool:
            assert len(pool.sandboxes) == 3

            def run_task(sb: Sandbox, idx: int) -> tuple[int, str]:
                sb.copy_in_bytes(f"item-{idx}".encode(), "/tmp/state")
                res = sb.run(["task", str(idx)])
                return idx, res.stdout.strip()

            results = pool.map(run_task, range(9), rollback_between=True)
            assert [r[0] for r in results] == list(range(9))
            assert all("files=1;" in r[1] for r in results)
            assert sum(servicer.rollback_calls.values()) == 9

        assert client.list() == []

        servicer.fork_count = 0
        servicer.fail_fork_after = 2
        with pytest.raises(PreconditionError):
            client.fork_batch(cp.id, 4)
        assert client.list() == []


@pytest.mark.asyncio
async def test_async_client_and_rollout_pool(mock_uds_server: MockServer) -> None:
    sock_path, servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        caps = await client.capabilities()
        assert caps.api_version == "pumice.v1"

        async with await client.create(name="async-base") as base:
            cp = await base.checkpoint(name="async-c0")

        async with client.rollout_pool(cp.id, size=4) as pool:
            async def rollout(sb: AsyncSandbox, idx: int) -> tuple[int, str]:
                await sb.copy_in_bytes(f"async-{idx}".encode(), "/tmp/in")
                res = await sb.run(["eval", str(idx)])
                return idx, res.stdout.strip()

            out = await pool.map(rollout, range(12), rollback_between=True)
            assert [r[0] for r in out] == list(range(12))
            assert all("files=1;" in r[1] for r in out)
            assert sum(servicer.rollback_calls.values()) == 12

        assert await client.list() == []


def test_archive_extract_rejects_traversal_and_escaping_symlinks(tmp_path: Path) -> None:
    def build_tar(members: list[tuple[str, bytes | None, str | None]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, content, sym_target in members:
                ti = tarfile.TarInfo(name=name)
                if sym_target is not None:
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = sym_target
                    tf.addfile(ti)
                else:
                    assert content is not None
                    ti.size = len(content)
                    tf.addfile(ti, io.BytesIO(content))
        return buf.getvalue()

    bad_traversal = build_tar([("../escape.txt", b"evil", None)])
    with pytest.raises(ValueError, match="traversal"):
        extract_tar_safely(
            bad_traversal,
            tmp_path / "out1",
            tar_mode="r:gz",
            max_bytes=1024 * 1024,
            max_files=100,
        )

    bad_symlink = build_tar([("link", None, "../../etc/passwd")])
    with pytest.raises(ValueError, match="escapes"):
        extract_tar_safely(
            bad_symlink,
            tmp_path / "out2",
            tar_mode="r:gz",
            max_bytes=1024 * 1024,
            max_files=100,
        )


def test_path_resolution_precedence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PUMICE_SOCKET", str(tmp_path / "env.sock"))
    assert resolve_socket_path() == tmp_path / "env.sock"
    assert resolve_socket_path(tmp_path / "explicit.sock") == tmp_path / "explicit.sock"

    images_dir = tmp_path / "imgs"
    (images_dir / "alpine").mkdir(parents=True)
    (images_dir / "alpine" / "manifest.json").write_text("{}", encoding="utf-8")
    assert resolve_image_assets_dir("alpine", images_dir=images_dir) == images_dir / "alpine"

    with pytest.raises(ValueError):
        resolve_image_assets_dir("../escape", images_dir=images_dir)
    with pytest.raises(ValueError):
        resolve_image_assets_dir("-leading-dash", images_dir=images_dir)
    with pytest.raises(FileNotFoundError):
        resolve_image_assets_dir("missing", images_dir=images_dir)


def test_rollout_pool_fault_handling_no_deadlock_and_closed_guard() -> None:
    import time

    from pumice.client import RolloutPool

    class FaultySB:
        def __init__(self, idx: int, *, fail_rb: bool = True) -> None:
            self.id = f"sb-{idx}"
            self.fail_rb = fail_rb
            self.removed = False

        def rollback(self) -> None:
            if self.fail_rb:
                raise RuntimeError(f"vmm crashed on {self.id}")

        def remove(self, *, force: bool = True) -> None:
            self.removed = True

    class FakeClient:
        def __init__(self) -> None:
            self.created: list[FaultySB] = []

        def fork_batch(self, cp: str, count: int, **kwargs: Any) -> list[FaultySB]:
            sbs = [FaultySB(i) for i in range(count)]
            self.created.extend(sbs)
            return sbs

    fake = FakeClient()
    pool = RolloutPool(cast(PumiceClient, fake), "cp-1", size=2)
    pool.start()

    def _slow_task(sb: Sandbox, x: int) -> int:
        time.sleep(0.01)
        return x

    with pytest.raises(RuntimeError, match="vmm crashed"):
        pool.map(_slow_task, [1, 2, 3, 4], rollback_between=True)
    assert pool.sandboxes == []
    assert all(sb.removed for sb in fake.created)

    fake2 = FakeClient()
    pool2 = RolloutPool(cast(PumiceClient, fake2), "cp-1", size=1)
    pool2.start()

    def failing_fn(sb: Sandbox, item: int) -> None:
        raise ValueError(f"bad task {item}")

    with pytest.raises(ValueError, match="bad task"):
        pool2.map(failing_fn, [1, 2], rollback_between=True)
    assert all(sb.removed for sb in fake2.created)

    pool2.close()
    with pytest.raises(RuntimeError, match="closed"):
        pool2.start()
    with pytest.raises(RuntimeError, match="closed"):
        pool2.map(lambda sb, x: x, [1])


@pytest.mark.asyncio
async def test_async_rollout_pool_fault_handling_no_leaked_tasks() -> None:
    import asyncio

    from pumice.aio import AsyncRolloutPool

    class FaultyAsyncSB:
        def __init__(self, idx: int) -> None:
            self.id = f"asb-{idx}"
            self.removed = False

        async def rollback(self) -> None:
            raise RuntimeError(f"async vmm crashed on {self.id}")

        async def remove(self, *, force: bool = True) -> None:
            self.removed = True

    class FakeAsyncClient:
        def __init__(self) -> None:
            self.created: list[FaultyAsyncSB] = []

        async def fork_batch(self, cp: str, count: int, **kwargs: Any) -> list[FaultyAsyncSB]:
            sbs = [FaultyAsyncSB(i) for i in range(count)]
            self.created.extend(sbs)
            return sbs

    fake = FakeAsyncClient()
    pool = AsyncRolloutPool(cast(AsyncPumiceClient, fake), "cp-1", size=2)
    await pool.start()
    with pytest.raises(RuntimeError, match="async vmm crashed"):
        await pool.map(
            lambda sb, x: asyncio.sleep(0.01),
            [1, 2, 3, 4],
            rollback_between=True,
        )
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []
    assert pool.sandboxes == []
    assert all(sb.removed for sb in fake.created)

    await pool.close()
    with pytest.raises(RuntimeError, match="closed"):
        await pool.map(lambda sb, x: asyncio.sleep(0), [1])


def test_sandbox_remove_retries_after_failed_remove(
    mock_uds_server: MockServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        sb = client.create(name="retry-rm")
        orig_remove = client.remove
        calls: list[bool] = []

        def flaky_remove(sandbox_id: str, *, force: bool = False) -> None:
            calls.append(force)
            if not force:
                raise PreconditionError("busy")
            orig_remove(sandbox_id, force=True)

        monkeypatch.setattr(client, "remove", flaky_remove)
        with pytest.raises(PreconditionError):
            sb.remove(force=False)
        sb.remove(force=True)
        assert calls == [False, True]
        assert client.list() == []


def test_archive_nested_hardlink_and_symlink_dir_packing(tmp_path: Path) -> None:
    from pumice.archive import pack_local_path

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        ti = tarfile.TarInfo("sub/a.txt")
        data = b"hardlink-body"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))

        hl = tarfile.TarInfo("sub/b.txt")
        hl.type = tarfile.LNKTYPE
        hl.linkname = "sub/a.txt"
        tf.addfile(hl)

        self_hl = tarfile.TarInfo("sub/a.txt")
        self_hl.type = tarfile.LNKTYPE
        self_hl.linkname = "sub/a.txt"
        tf.addfile(self_hl)

    out_dir = tmp_path / "hardlink-out"
    extract_tar_safely(
        buf.getvalue(),
        out_dir,
        tar_mode="r:gz",
        max_bytes=1024 * 1024,
        max_files=100,
    )
    assert (out_dir / "sub/a.txt").read_bytes() == b"hardlink-body"
    assert (out_dir / "sub/b.txt").read_bytes() == b"hardlink-body"
    assert (out_dir / "sub/a.txt").stat().st_ino == (out_dir / "sub/b.txt").stat().st_ino

    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"followed")
    top_link = tmp_path / "link.txt"
    top_link.symlink_to(real_file)
    fmt, _mode, payload = pack_local_path(top_link)
    assert fmt == pb.COPY_FORMAT_SINGLE_FILE
    assert payload == b"followed"

    src_dir = tmp_path / "pkg"
    (src_dir / "real_sub").mkdir(parents=True)
    (src_dir / "real_sub" / "x.txt").write_text("hi", encoding="utf-8")
    (src_dir / "alias_sub").symlink_to("real_sub")
    fmt_d, _mode_d, tar_bytes = pack_local_path(src_dir)
    assert fmt_d == pb.COPY_FORMAT_TAR_GZ
    re_out = tmp_path / "pkg-out"
    extract_tar_safely(
        tar_bytes,
        re_out,
        tar_mode="r:gz",
        max_bytes=1024 * 1024,
        max_files=100,
    )
    assert (re_out / "alias_sub").is_symlink()
    assert (re_out / "alias_sub" / "x.txt").read_text(encoding="utf-8") == "hi"


def test_sync_multilevel_checkpoint_tree_and_recursive_gc(
    mock_uds_server: MockServer,
) -> None:
    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        with client.create(name="base") as sb0:
            c0 = sb0.checkpoint(name="c0")
            assert c0.parent_checkpoint_id == ""
            assert c0.depth == 0

            with client.fork(c0.id, name="f1") as sb1:
                c1 = sb1.checkpoint(name="c1")
                assert c1.parent_checkpoint_id == c0.id
                assert c1.depth == 1

                with client.fork(c1.id, name="f2") as sb2:
                    c2 = sb2.checkpoint(name="c2")
                    assert c2.parent_checkpoint_id == c1.id
                    assert c2.depth == 2

                    with client.fork(c2.id, name="f3"):
                        roots = client.checkpoint_tree()
                        assert len(roots) == 1
                        assert roots[0].id == c0.id
                        assert roots[0].checkpoint.child_count == 1
                        assert roots[0].checkpoint.descendant_ref_count >= 2
                        assert len(roots[0].children) == 1
                        assert roots[0].children[0].id == c1.id
                        assert roots[0].children[0].children[0].id == c2.id

                        with pytest.raises(PreconditionError):
                            client.remove_checkpoint(c0.id, recursive=True)

            assert [cp.id for cp in client.list_checkpoints(parent_checkpoint_id=c0.id)] == [c1.id]
            assert [cp.id for cp in client.list_checkpoints(ancestor_checkpoint_id=c1.id)] == [
                c1.id,
                c2.id,
            ]

            with pytest.raises(PreconditionError):
                client.remove_checkpoint(c0.id)

            removed = client.remove_checkpoint(c0.id, recursive=True)
            assert removed == [c2.id, c1.id, c0.id]
            assert client.list_checkpoints() == []


@pytest.mark.asyncio
async def test_async_multilevel_checkpoint_tree_and_recursive_gc(
    mock_uds_server: MockServer,
) -> None:
    sock_path, _servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        async with await client.create(name="async-base") as sb0:
            c0 = await sb0.checkpoint(name="c0")
            async with await client.fork(c0.id) as sb1:
                c1 = await sb1.checkpoint(name="c1")
                async with await client.fork(c1.id) as sb2:
                    c2 = await sb2.checkpoint(name="c2")

            tree = await client.checkpoint_tree(ancestor_checkpoint_id=c0.id)
            assert len(tree) == 1
            assert tree[0].id == c0.id
            assert tree[0].children[0].id == c1.id
            assert tree[0].children[0].children[0].id == c2.id

            removed = await client.remove_checkpoint(c0.id, recursive=True)
            assert removed == [c2.id, c1.id, c0.id]
            assert await client.list_checkpoints() == []


def test_build_checkpoint_tree_preserves_cycles_and_self_parent() -> None:
    from pumice import CheckpointInfo, build_checkpoint_tree

    def _cp(cp_id: str, parent: str, ts: int) -> CheckpointInfo:
        return CheckpointInfo(
            id=cp_id,
            name=cp_id,
            source_sandbox_id="sb-1",
            vcpu_count=1,
            mem_size_mib=256,
            memory_file_bytes=1,
            created_at_unix_ms=ts,
            ref_count=0,
            parent_checkpoint_id=parent,
        )

    forest = build_checkpoint_tree(
        [
            _cp("cp-self", "cp-self", 10),
            _cp("cp-a", "cp-b", 20),
            _cp("cp-b", "cp-a", 30),
        ]
    )

    seen: list[str] = []

    def _collect(nodes: Sequence[CheckpointNode]) -> None:
        for n in nodes:
            seen.append(n.id)
            _collect(n.children)

    _collect(forest)
    assert sorted(seen) == ["cp-a", "cp-b", "cp-self"]


def test_sync_path_b_network_secrets_and_workspace_create_fork(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    sock_path, servicer = mock_uds_server
    secret_file = tmp_path / "openai.key"
    secret_file.write_text("sk-host-only-secret\n", encoding="utf-8")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('v1')\n", encoding="utf-8")

    with PumiceClient(sock_path) as client:
        net = NetworkConfig(
            enabled=True,
            allowed_hosts=["api.openai.com:443"],
            deny_connect=True,
        )
        secret = SecretPlaceholderConfig(
            name="OPENAI_API_KEY",
            allowed_hosts=["api.openai.com"],
            host_file_path=str(secret_file),
            inject_query=False,
            inject_body=True,
        )
        ws = WorkspaceConfig(
            host_repo_path=str(repo_dir),
            mount_path="/workspace",
            branch="main",
            git_repo=True,
        )

        with client.create(
            name="path-b-base",
            network=net,
            secret_placeholders=[secret],
            workspace=ws,
        ) as sb:
            assert sb.network is not None
            assert sb.network.enabled is True
            assert sb.network.deny_connect is True
            assert sb.network.allowed_hosts == ("api.openai.com:443",)
            assert sb.network.secret_names == ("OPENAI_API_KEY",)
            assert "OPENAI_API_KEY" in sb.secret_placeholders
            assert "sk-host-only-secret" not in sb.secret_placeholders["OPENAI_API_KEY"]
            assert sb.workspace is not None
            assert sb.workspace.branch == "main"
            assert sb.workspace.mount_path == "/workspace"
            assert servicer.last_create_request is not None
            assert servicer.last_create_request.network.secrets[0].host_file_path == str(
                secret_file.resolve()
            )

            c0 = sb.checkpoint(name="c0")
            with client.fork(
                c0.id,
                name="path-b-fork",
                secret_placeholders=[
                    SecretPlaceholderConfig(
                        name="GITHUB_TOKEN",
                        allowed_hosts=["api.github.com"],
                        host_env_var="HOST_GITHUB_TOKEN",
                        placeholder="pumice_tok_gh",
                    )
                ],
                workspace=WorkspaceConfig(branch="agent-work"),
            ) as forked:
                assert forked.network is not None
                assert forked.secret_placeholders == {"GITHUB_TOKEN": "pumice_tok_gh"}
                assert forked.workspace is not None
                assert forked.workspace.branch == "agent-work"

            with client.rollout_pool(
                c0.id,
                size=2,
                network=NetworkConfig(enabled=True, allowed_hosts=["pypi.org:443"]),
            ) as pool:
                pool.start()
                assert all(s.network is not None and s.network.enabled for s in pool.sandboxes)


def test_path_b_client_side_zero_trust_validation(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    sock_path, _servicer = mock_uds_server
    with pytest.raises(ValueError, match="name must not be empty"):
        SecretPlaceholderConfig(name="", allowed_hosts=["api.openai.com"], host_env_var="X")
    with pytest.raises(ValueError, match="reserved proxy"):
        SecretPlaceholderConfig(
            name="HTTP_PROXY", allowed_hosts=["api.openai.com"], host_env_var="X"
        )
    with pytest.raises(ValueError, match="allowed_hosts"):
        SecretPlaceholderConfig(name="API_KEY", allowed_hosts=[], host_env_var="X")
    with pytest.raises(ValueError, match="exactly one"):
        SecretPlaceholderConfig(name="API_KEY", allowed_hosts=["api.openai.com"])
    with pytest.raises(ValueError, match="exactly one"):
        SecretPlaceholderConfig(
            name="API_KEY",
            allowed_hosts=["api.openai.com"],
            host_env_var="X",
            host_file_path="/tmp/x",
        )
    with pytest.raises(ValueError, match="allowed_hosts"):
        SecretPlaceholderConfig(
            name="API_KEY", allowed_hosts="api.openai.com", host_env_var="X"
        )
    with pytest.raises(ValueError, match="allowed_hosts"):
        SecretPlaceholderConfig(name="API_KEY", allowed_hosts=["  "], host_env_var="X")
    with pytest.raises(ValueError, match="whitespace"):
        SecretPlaceholderConfig(name="API_KEY", allowed_hosts=["api.openai.com"], host_env_var="  ")
    with pytest.raises(ValueError, match="allowed_hosts"):
        NetworkConfig(allowed_hosts="example.com")
    with pytest.raises(ValueError, match="empty entries"):
        NetworkConfig(allowed_hosts=[""])
    with pytest.raises(ValueError, match="enabled must be True"):
        NetworkConfig(enabled=False, allowed_hosts=["example.com"])
    with pytest.raises(ValueError, match="branch or host_repo_path"):
        WorkspaceConfig()
    with pytest.raises(ValueError, match="whitespace"):
        WorkspaceConfig(branch="   ")

    with PumiceClient(sock_path) as client:
        with pytest.raises(ValueError, match="host_path must not be empty"):
            client.workspace_snapshot("", branch="main")
        with pytest.raises(ValueError, match="host_dir must not be empty"):
            client.workspace_merge_back("main", "feat", "   ")
        with pytest.raises(ValueError, match="conflicts with declared secret"):
            client.create(
                env={"OPENAI_API_KEY": "sk-must-reject"},
                secret_placeholders=[
                    SecretPlaceholderConfig(
                        name="OPENAI_API_KEY",
                        allowed_hosts=["api.openai.com"],
                        host_env_var="HOST_OPENAI",
                    )
                ],
            )
        with client.create(
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="OPENAI_API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_env_var="HOST_OPENAI",
                )
            ],
        ) as sb:
            with pytest.raises(ValueError, match="conflicts with declared secret"):
                sb.run(["/bin/echo", "hi"], env={"OPENAI_API_KEY": "sk-leak"})
            with pytest.raises(ValueError, match="conflicts with declared secret"):
                sb.run_stream(["/bin/echo", "hi"], env={"OPENAI_API_KEY": "sk-leak"})
        with pytest.raises(ValueError, match="git_branch is required"):
            client.workspace_merge_back(
                "main",
                "feat",
                tmp_path,
                git_mode=WorkspaceGitMergeMode.NEW_BRANCH,
            )
        with pytest.raises(ValueError, match="context_lines"):
            client.workspace_diff("main", "feat", context_lines=-1)


def test_sync_workspace_lifecycle(mock_uds_server: MockServer, tmp_path: Path) -> None:
    sock_path, _servicer = mock_uds_server
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "main.py").write_text("print('v1')\n", encoding="utf-8")

    with PumiceClient(sock_path) as client:
        snap = client.workspace_snapshot(
            repo_dir,
            branch="main",
            message="initial snapshot",
            author="tester",
            git_repo=True,
        )
        assert snap.branch == "main"
        assert snap.file_count == 1
        assert snap.git_branch == "main"
        assert snap.git_is_clean is True

        forked_branch = client.workspace_branch("main", "agent-branch")
        assert forked_branch.name == "agent-branch"

        branches = client.workspace_list_branches()
        assert [b.name for b in branches] == ["agent-branch", "main"]

        with client.create(name="ws-sb") as sb:
            push1 = sb.workspace_push("agent-branch", guest_path="/workspace")
            assert push1.incremental is False
            assert push1.written_entries == 1

            push2 = client.workspace_sync_to_sandbox(sb.id, "agent-branch", guest_path="/workspace")
            assert push2.incremental is True

            pull = sb.workspace_pull("agent-branch", guest_path="/workspace", message="agent edit")
            assert pull.file_count == 2
            assert pull.diff_from_parent is not None
            assert pull.diff_from_parent.added == 1

        diff = client.workspace_diff("main", "agent-branch", include_patch=True)
        assert diff.stats.added == 1
        assert len(diff.entries) == 1
        assert diff.entries[0].path == "agent_edit.py"
        assert diff.entries[0].kind == WorkspaceDiffKind.ADDED
        assert "agent_edit.py" in diff.unified_patch

        dry = client.workspace_merge_back(
            "main",
            "agent-branch",
            repo_dir,
            dry_run=True,
            drift_policy=WorkspaceDriftPolicy.FAIL_ON_ANY_DRIFT,
        )
        assert dry.dry_run is True
        assert dry.applied is False
        assert not (repo_dir / "agent_edit.py").exists()

        merged = client.workspace_merge_back(
            "main",
            "agent-branch",
            repo_dir,
            git_mode=WorkspaceGitMergeMode.NEW_BRANCH,
            git_branch="pumice/agent-fix",
            commit_message="apply agent fix",
        )
        assert merged.applied is True
        assert merged.git_branch == "pumice/agent-fix"
        assert len(merged.git_commit_oid) == 40
        assert (
            repo_dir / "agent_edit.py"
        ).read_text(encoding="utf-8") == "def edited(): return 42\n"

        deleted = client.workspace_delete_branch("agent-branch")
        assert deleted == "agent-branch"
        with pytest.raises(SandboxNotFoundError):
            client.workspace_delete_branch("agent-branch")


@pytest.mark.asyncio
async def test_async_path_b_network_and_workspace_lifecycle(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    sock_path, _servicer = mock_uds_server
    repo_dir = tmp_path / "async-repo"
    repo_dir.mkdir()
    (repo_dir / "index.py").write_text("x = 1\n", encoding="utf-8")

    async with AsyncPumiceClient(sock_path) as client:
        snap = await client.workspace_snapshot(repo_dir, branch="main", message="async-init")
        assert snap.branch == "main"

        await client.workspace_branch("main", "async-agent")
        branches = await client.workspace_list_branches()
        assert {b.name for b in branches} == {"main", "async-agent"}

        async with await client.create(
            name="async-path-b",
            network=NetworkConfig(enabled=True, allowed_hosts=["api.anthropic.com:443"]),
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="ANTHROPIC_API_KEY",
                    allowed_hosts=["api.anthropic.com"],
                    host_env_var="HOST_ANTHROPIC_KEY",
                )
            ],
            workspace=WorkspaceConfig(branch="async-agent", mount_path="/workspace"),
        ) as sb:
            assert sb.network is not None and sb.network.enabled
            assert "ANTHROPIC_API_KEY" in sb.secret_placeholders
            assert sb.workspace is not None and sb.workspace.branch == "async-agent"

            push = await sb.workspace_push("async-agent")
            assert push.branch == "async-agent"

            pull = await sb.workspace_pull("async-agent", message="async edit")
            assert pull.file_count == 2

            with pytest.raises(ValueError, match="conflicts with declared secret"):
                await sb.run(["/bin/echo", "hi"], env={"ANTHROPIC_API_KEY": "sk-leak"})

            c0 = await sb.checkpoint(name="async-c0")
            async with await client.fork(
                c0.id,
                name="async-fork-path-b",
                network=NetworkConfig(enabled=True, allowed_hosts=["pypi.org:443"]),
                workspace=WorkspaceConfig(branch="async-agent"),
            ) as forked:
                assert forked.network is not None and forked.network.enabled
                assert forked.workspace is not None and forked.workspace.branch == "async-agent"

        with pytest.raises(ValueError, match="host_path must not be empty"):
            await client.workspace_snapshot("", branch="main")
        with pytest.raises(ValueError, match="host_dir must not be empty"):
            await client.workspace_merge_back("main", "async-agent", "")

        diff = await client.workspace_diff("main", "async-agent", include_patch=True)
        assert diff.stats.added == 1
        assert "agent_edit.py" in diff.unified_patch

        merged = await client.workspace_merge_back("main", "async-agent", repo_dir)
        assert merged.applied is True
        assert (repo_dir / "agent_edit.py").exists()

        assert await client.workspace_delete_branch("async-agent") == "async-agent"


def test_wave3_tls_mitm_network_config_serialization(mock_uds_server: MockServer) -> None:
    sock_path, servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        caps = client.capabilities()
        assert caps.capabilities.interactive_pty is True

        mode1_net = NetworkConfig(
            enabled=True,
            allowed_hosts=["api.openai.com:443"],
            upstream_tls_mode=ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
            upstream_tls_hosts=["api.openai.com"],
        )
        with client.create(
            name="tls-mode1",
            network=mode1_net,
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="OPENAI_API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_env_var="HOST_OPENAI_KEY",
                )
            ],
        ) as sb1:
            assert servicer.last_create_request is not None
            req_net = servicer.last_create_request.network
            assert req_net.upstream_tls_mode == pb.PROXY_UPSTREAM_TLS_MODE_ALL_ALLOWLISTED
            assert list(req_net.upstream_tls_hosts) == ["api.openai.com"]
            assert req_net.enable_mitm is False
            assert sb1.network is not None
            assert sb1.network.upstream_tls_mode == ProxyUpstreamTlsMode.ALL_ALLOWLISTED
            assert sb1.network.mitm_enabled is False

            c0 = sb1.checkpoint(name="c0-tls")

            mode2_net = NetworkConfig(
                enabled=True,
                allowed_hosts=["api.github.com:443"],
                upstream_tls_mode=ProxyUpstreamTlsMode.MATCHED_HOSTS,
                upstream_tls_hosts=["api.github.com"],
                enable_mitm=True,
                mitm_hosts=["api.github.com"],
                mitm_ca_guest_path="/etc/ssl/certs/pumice-ca.pem",
            )
            with client.fork(
                c0.id,
                name="tls-mode2-mitm",
                network=mode2_net,
                secret_placeholders=[
                    SecretPlaceholderConfig(
                        name="GITHUB_TOKEN",
                        allowed_hosts=["api.github.com"],
                        host_env_var="HOST_GITHUB_TOKEN",
                    )
                ],
            ) as sb2:
                assert servicer.last_fork_request is not None
                f_net = servicer.last_fork_request.network
                assert f_net.upstream_tls_mode == pb.PROXY_UPSTREAM_TLS_MODE_MATCHED_HOSTS
                assert list(f_net.upstream_tls_hosts) == ["api.github.com"]
                assert f_net.enable_mitm is True
                assert list(f_net.mitm_hosts) == ["api.github.com"]
                assert f_net.mitm_ca_guest_path == "/etc/ssl/certs/pumice-ca.pem"
                assert sb2.network is not None
                assert sb2.network.upstream_tls_mode == ProxyUpstreamTlsMode.MATCHED_HOSTS
                assert sb2.network.mitm_enabled is True
                assert "BEGIN CERTIFICATE" in sb2.network.mitm_ca_cert_pem
                assert sb2.network.mitm_ca_guest_path == "/etc/ssl/certs/pumice-ca.pem"
                assert sb2.network.mitm_hosts == ("api.github.com",)

    with pytest.raises(ValueError, match="upstream_tls_hosts"):
        NetworkConfig(upstream_tls_hosts="api.openai.com")
    with pytest.raises(ValueError, match="empty entries"):
        NetworkConfig(upstream_tls_hosts=[""])
    with pytest.raises(ValueError, match="mitm_hosts"):
        NetworkConfig(mitm_hosts="api.openai.com")
    with pytest.raises(ValueError, match="empty entries"):
        NetworkConfig(mitm_hosts=["   "])
    with pytest.raises(ValueError, match="whitespace"):
        NetworkConfig(mitm_ca_guest_path="   ")
    with pytest.raises(ValueError, match="enabled must be True"):
        NetworkConfig(enabled=False, enable_mitm=True)
    with pytest.raises(ValueError, match="disk_id"):
        PersistentDiskConfig(disk_id="  ")
    with pytest.raises(ValueError, match="whitespace"):
        PersistentDiskConfig(disk_id="d1", mount_path="  ")
    with pytest.raises(ValueError, match="rows and cols"):
        PtyConfig(enabled=True, cols=0, rows=24)
    with pytest.raises(ValueError, match="non-negative"):
        PtyConfig(enabled=True, cols=-1, rows=24)
    with pytest.raises(ValueError, match="non-negative"):
        PtyConfig(enabled=True, cols=80, rows=-1)
    with pytest.raises(ValueError, match="not bool"):
        PtyConfig(enabled=True, cols=True, rows=24)
    with pytest.raises(ValueError, match="replay_bytes"):
        PtyConfig(session_id="dev", replay_bytes=-1)
    with pytest.raises(ValueError, match="not bool"):
        PtyConfig(session_id="dev", replay_bytes=True)
    with pytest.raises(ValueError, match="not bool"):
        PtyConfig(session_id="dev", replay_bytes=False)
    with pytest.raises(ValueError, match="non-empty session_id"):
        PtyConfig(detach_on_disconnect=True)
    with pytest.raises(ValueError, match="non-empty session_id"):
        PtyConfig(replay_bytes=64)
    with pytest.raises(ValueError, match="enabled=True"):
        PtyConfig(enabled=False, session_id="dev")
    with pytest.raises(ValueError, match="whitespace"):
        PtyConfig(session_id="   ")
    attach_cfg = PtyConfig(
        session_id="dev",
        cols=0,
        rows=0,
        detach_on_disconnect=True,
        replay_bytes=4096,
    )
    assert attach_cfg.to_proto().session_id == "dev"
    assert attach_cfg.to_proto().detach_on_disconnect is True
    assert attach_cfg.to_proto().replay_bytes == 4096

    proto_sess = pb.PtySessionInfo(
        session_id="dev",
        sandbox_id="sb-1",
        state=pb.PTY_SESSION_STATE_DETACHED,
        cols=100,
        rows=32,
        buffered_bytes=256,
        created_at_unix_ms=1_700_000_000_000,
    )
    info = PtySessionInfo.from_proto(proto_sess)
    assert info.session_id == "dev"
    assert info.sandbox_id == "sb-1"
    assert info.alive is True
    assert info.attached is False
    assert info.cols == 100
    assert info.rows == 32
    assert info.buffered_bytes == 256
    assert info.exit_code is None
    assert info.created_at_unix_ms == 1_700_000_000_000

    attached_info = PtySessionInfo.from_proto(
        pb.PtySessionInfo(
            session_id="dev",
            sandbox_id="sb-1",
            state=pb.PTY_SESSION_STATE_ATTACHED,
        )
    )
    assert attached_info.alive is True
    assert attached_info.attached is True
    assert attached_info.exit_code is None

    exited_info = PtySessionInfo.from_proto(
        pb.PtySessionInfo(
            session_id="dev",
            sandbox_id="sb-1",
            state=pb.PTY_SESSION_STATE_EXITED,
            exit=pb.CommandExit(exit_code=7, status=pb.COMMAND_EXIT_STATUS_EXITED),
        )
    )
    assert exited_info.alive is False
    assert exited_info.attached is False
    assert exited_info.exit_code == 7

    unspec_info = PtySessionInfo.from_proto(
        pb.PtySessionInfo(
            session_id="dev",
            sandbox_id="sb-1",
            state=pb.PTY_SESSION_STATE_UNSPECIFIED,
        )
    )
    assert unspec_info.alive is False
    assert unspec_info.attached is False
    assert unspec_info.exit_code is None
    with pytest.raises(ValueError):
        NetworkConfig(upstream_tls_mode=cast(Any, 999))
    with pytest.raises(ValueError, match="ProxyUpstreamTlsMode"):
        NetworkConfig(upstream_tls_mode=cast(Any, True))


def test_sync_persistent_disk_lifecycle_and_attachment(mock_uds_server: MockServer) -> None:
    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        with pytest.raises(ValueError, match="disk_id"):
            client.create_disk("", size_bytes=1024)
        with pytest.raises(ValueError, match="size_bytes"):
            client.create_disk("d1", size_bytes=0)

        d1 = client.create_disk("ws-disk-1", size_bytes=128 * 1024 * 1024, label="cargo-cache")
        assert d1.id == "ws-disk-1"
        assert d1.logical_bytes == 128 * 1024 * 1024
        assert d1.label == "cargo-cache"
        assert d1.attached_sandbox_id == ""

        got = client.get_disk("ws-disk-1")
        assert got.id == d1.id
        assert [d.id for d in client.list_disks()] == ["ws-disk-1"]

        snap = client.snapshot_disk("ws-disk-1", "clean-deps")
        assert snap.disk_id == "ws-disk-1"
        assert snap.snapshot_id == "clean-deps"
        assert snap.clone_method == DiskCloneMethod.REFLINK

        disk_cfg = PersistentDiskConfig(disk_id="ws-disk-1", mount_path="/mnt/persist")
        with client.create(name="disk-sb", disk=disk_cfg) as sb:
            assert sb.disk is not None
            assert sb.disk.disk_id == "ws-disk-1"
            assert sb.disk.mount_path == "/mnt/persist"
            assert sb.disk.device_path == "/dev/vdb"
            assert client.get_disk("ws-disk-1").attached_sandbox_id == sb.id

            with pytest.raises(PreconditionError):
                client.delete_disk("ws-disk-1")
            with pytest.raises(PreconditionError):
                client.rollback_disk("ws-disk-1", "clean-deps")

            c0 = sb.checkpoint(name="c0-disk")

        assert client.get_disk("ws-disk-1").attached_sandbox_id == ""
        with client.fork(
            c0.id,
            name="disk-fork",
            disk=PersistentDiskConfig(disk_id="ws-disk-1", mount_path="/data", read_only=True),
        ) as forked:
            assert forked.disk is not None
            assert forked.disk.read_only is True
            assert forked.disk.mount_path == "/data"

        cloned = client.clone_disk(
            "ws-disk-1", "ws-disk-clone", source_snapshot_id="clean-deps"
        )
        assert cloned.disk.id == "ws-disk-clone"
        assert cloned.clone_method == DiskCloneMethod.REFLINK

        cloned_head = client.clone_disk("ws-disk-1", "ws-disk-head")
        assert cloned_head.disk.id == "ws-disk-head"

        rb = client.rollback_disk("ws-disk-1", "clean-deps")
        assert rb.disk.id == "ws-disk-1"
        assert rb.clone_method == DiskCloneMethod.SPARSE_COPY

        client.delete_disk("ws-disk-clone")
        client.delete_disk("ws-disk-head")
        client.delete_disk("ws-disk-1")
        assert client.list_disks() == []

        with pytest.raises(SandboxNotFoundError):
            client.get_disk("ws-disk-1")


@pytest.mark.asyncio
async def test_async_persistent_disk_lifecycle_and_attachment(
    mock_uds_server: MockServer,
) -> None:
    sock_path, _servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        d = await client.create_disk("async-disk-1", size_bytes=64 * 1024 * 1024, label="node")
        assert d.id == "async-disk-1"
        assert (await client.get_disk("async-disk-1")).label == "node"
        assert [x.id for x in await client.list_disks()] == ["async-disk-1"]

        snap = await client.snapshot_disk("async-disk-1", "s1")
        assert snap.snapshot_id == "s1"

        async with await client.create(
            name="async-disk-sb",
            disk=PersistentDiskConfig(disk_id="async-disk-1", mount_path="/mnt/work"),
        ) as sb:
            assert sb.disk is not None
            assert sb.disk.disk_id == "async-disk-1"
            assert sb.disk.mount_path == "/mnt/work"
            with pytest.raises(PreconditionError):
                await client.delete_disk("async-disk-1")

        cloned = await client.clone_disk("async-disk-1", "async-disk-2", source_snapshot_id="s1")
        assert cloned.disk.id == "async-disk-2"
        rb = await client.rollback_disk("async-disk-1", "s1")
        assert rb.disk.id == "async-disk-1"

        await client.delete_disk("async-disk-2")
        await client.delete_disk("async-disk-1")
        assert await client.list_disks() == []


def test_sync_interactive_pty_streaming_resize_and_guards(mock_uds_server: MockServer) -> None:
    sock_path, servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        with client.create(
            name="pty-sb",
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="OPENAI_API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_env_var="HOST_OPENAI",
                )
            ],
        ) as sb:
            with pytest.raises(ValueError, match="conflicts with declared secret"):
                sb.open_pty(["/bin/sh"], env={"OPENAI_API_KEY": "sk-leak"})
            with pytest.raises(ValueError, match="argv"):
                sb.open_pty([])

            with sb.open_pty(
                ["/bin/sh", "-i"],
                cols=100,
                rows=32,
                term="vt100",
                cwd="/workspace",
                env={"FOO": "bar"},
            ) as pty:
                with pytest.raises(ValueError, match="cols and rows"):
                    pty.resize(0, 24)

                pty.write("hello ")
                pty.write(b"world\n")
                pty.resize(132, 48)
                pty.send_eof()

                with pytest.raises(PumiceError, match="send_eof"):
                    pty.write("after-eof")

                res = pty.read_until_exit()
                assert res.ok
                assert res.exit_code == 0
                assert "pty:100x32:vt100:cwd=/workspace:cmd=/bin/sh -i" in res.stdout
                assert "echo:hello echo:world\n" in res.stdout
                assert "resize:132x48" in res.stdout

            assert servicer.last_interactive_start is not None
            assert servicer.last_interactive_start.pty.enabled is True
            assert servicer.last_interactive_start.pty.cols == 100
            assert servicer.last_interactive_start.pty.rows == 32
            assert servicer.last_interactive_start.pty.term == "vt100"
            assert dict(servicer.last_interactive_start.env) == {"FOO": "bar"}
            assert servicer.interactive_inputs == [b"hello ", b"world\n"]
            assert servicer.interactive_resizes == [(132, 48)]
            assert servicer.interactive_eof is True

            with pytest.raises(PumiceError, match="closed"):
                pty.write("after-close")

            with sb.open_pty(["/bin/sh"], env={"MOCK_PTY_STDERR": "1"}) as pty_err:
                pty_err.send_eof()
                res_err = pty_err.read_until_exit()
                assert res_err.stderr == "pty-err\n"

            with sb.open_pty(["/bin/sh"], env={"MOCK_PTY_NO_EXIT": "1"}) as pty_no_exit:
                with pytest.raises(PumiceError, match="without a terminal CommandExit"):
                    pty_no_exit.read_until_exit()

            with sb.open_pty(["/bin/sh"]) as pty2:
                ev_iter = pty2.events()
                first_ev = next(ev_iter)
                assert first_ev.stdout is not None
                assert b"pty:80x24:xterm-256color" in first_ev.stdout
                pty2.write("ping\n")
                second_ev = next(ev_iter)
                assert second_ev.stdout == b"echo:ping\n"

        with client.open_pty("sb-missing", ["/bin/sh"]) as missing_pty:
            import time

            time.sleep(0.05)
            with pytest.raises(SandboxNotFoundError):
                missing_pty.write("should-fail")
            with pytest.raises(SandboxNotFoundError):
                missing_pty.resize(80, 24)
            with pytest.raises(SandboxNotFoundError):
                missing_pty.send_eof()
            with pytest.raises(SandboxNotFoundError):
                missing_pty.read_until_exit()


@pytest.mark.asyncio
async def test_async_interactive_pty_streaming_resize_and_no_leaked_tasks(
    mock_uds_server: MockServer,
) -> None:
    import asyncio

    sock_path, servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        async with await client.create(
            name="async-pty-sb",
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_env_var="HOST_KEY",
                )
            ],
        ) as sb:
            with pytest.raises(ValueError, match="conflicts with declared secret"):
                sb.open_pty(["/bin/sh"], env={"API_KEY": "sk-leak"})

            async with sb.open_pty(
                ["/bin/sh"], cols=90, rows=30, term="xterm-256color", cwd="/app"
            ) as pty:
                with pytest.raises(ValueError, match="cols and rows"):
                    await pty.resize(80, 0)

                await pty.write("ls -la\n")
                await pty.resize(120, 40)
                await pty.send_eof()

                with pytest.raises(PumiceError, match="send_eof"):
                    await pty.write("late")

                seen_events = []
                async for ev in pty.events():
                    seen_events.append(ev)

                assert any(
                    e.stdout and b"pty:90x30:xterm-256color:cwd=/app" in e.stdout
                    for e in seen_events
                )
                assert any(e.stdout and b"echo:ls -la\n" in e.stdout for e in seen_events)
                assert any(e.stdout and b"resize:120x40" in e.stdout for e in seen_events)
                assert seen_events[-1].exit is not None
                assert seen_events[-1].exit.exit_code == 0

            assert servicer.interactive_resizes == [(120, 40)]
            assert servicer.interactive_eof is True

            async with sb.open_pty(["/bin/cat"]) as pty2:
                await pty2.write(b"abc")
                await pty2.send_eof()
                res = await pty2.read_until_exit()
                assert res.ok and "echo:abc" in res.stdout

            async with sb.open_pty(["/bin/sh"]) as pty3:
                ev_gen = pty3.events()
                first = await anext(ev_gen)
                assert first.stdout is not None and b"pty:80x24" in first.stdout

            async with sb.open_pty(["/bin/sh"]) as pty4:
                await pty4.write("step1\n")
                out_chunks: list[bytes] = []
                sent_resize = False
                async for ev in pty4.events():
                    if ev.stdout:
                        out_chunks.append(ev.stdout)
                        if not sent_resize and b"echo:step1\n" in ev.stdout:
                            sent_resize = True
                            await pty4.resize(110, 40)
                            await pty4.send_eof()
                    if ev.exit is not None:
                        assert ev.exit.exit_code == 0
                joined = b"".join(out_chunks)
                assert b"echo:step1\n" in joined
                assert b"resize:110x40\n" in joined

            async with sb.open_pty(["/bin/sh"], env={"MOCK_PTY_STDERR": "1"}) as pty_err:
                await pty_err.send_eof()
                res_err = await pty_err.read_until_exit()
                assert res_err.stderr == "pty-err\n"

            async with sb.open_pty(["/bin/sh"], env={"MOCK_PTY_NO_EXIT": "1"}) as pty_no_exit:
                with pytest.raises(PumiceError, match="without a terminal CommandExit"):
                    await pty_no_exit.read_until_exit()

            unstarted_pty = sb.open_pty(["/bin/sh"])
            await unstarted_pty.close()
            with pytest.raises(PumiceError, match="closed"):
                await asyncio.wait_for(unstarted_pty.read_until_exit(), timeout=1.0)

        async with client.open_pty("sb-missing", ["/bin/sh"]) as missing_pty:
            await asyncio.sleep(0.05)
            with pytest.raises(SandboxNotFoundError):
                await missing_pty.write("should-fail")
            with pytest.raises(SandboxNotFoundError):
                await missing_pty.resize(80, 24)
            with pytest.raises(SandboxNotFoundError):
                await missing_pty.send_eof()
            with pytest.raises(SandboxNotFoundError):
                await missing_pty.read_until_exit()

    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []


def test_sync_named_persistent_pty_session_lifecycle(mock_uds_server: MockServer) -> None:
    sock_path, servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        with client.create(name="named-pty-sb") as sb:
            with pytest.raises(ValueError, match="session_id"):
                sb.attach_pty("")
            with pytest.raises(ValueError, match="session_id"):
                sb.attach_pty("   ")
            with pytest.raises(ValueError, match="session_id"):
                sb.close_pty_session("")
            with pytest.raises(ValueError, match="signal"):
                sb.close_pty_session("py-dev", signal=-1)
            with pytest.raises(ValueError, match="replay_bytes"):
                sb.open_pty(["/bin/sh"], session_id="py-dev", replay_bytes=-5)
            with pytest.raises(ValueError, match="not bool"):
                sb.open_pty(["/bin/sh"], session_id="py-dev", replay_bytes=True)
            with pytest.raises(ValueError, match="non-empty session_id"):
                sb.open_pty(["/bin/sh"], detach_on_disconnect=True)

            with sb.open_pty(
                ["/bin/sh"],
                cols=90,
                rows=30,
                session_id="py-dev",
                detach_on_disconnect=True,
            ) as pty:
                pty.write("PERSIST_MARKER_123\n")
                seen = bytearray()
                for ev in pty.events():
                    if ev.stdout:
                        seen.extend(ev.stdout)
                        if b"echo:PERSIST_MARKER_123\n" in seen:
                            break

            assert servicer.last_interactive_start is not None
            assert servicer.last_interactive_start.pty.session_id == "py-dev"
            assert servicer.last_interactive_start.pty.detach_on_disconnect is True

            detached = None
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                sessions = sb.list_pty_sessions()
                if len(sessions) == 1 and sessions[0].alive and not sessions[0].attached:
                    detached = sessions[0]
                    break
                time.sleep(0.01)

            assert detached is not None
            assert detached.session_id == "py-dev"
            assert detached.sandbox_id == sb.id
            assert detached.cols == 90
            assert detached.rows == 30
            assert detached.buffered_bytes > 0
            assert detached.exit_code is None
            assert detached.created_at_unix_ms > 0
            assert client.list_pty_sessions(sb.id) == [detached]

            tail_expect = b"echo:PERSIST_MARKER_123\n"
            with sb.attach_pty(
                "py-dev",
                cols=120,
                rows=0,
                replay_bytes=len(tail_expect),
            ) as pty_tail:
                ev = next(pty_tail.events())
                assert ev.stdout == tail_expect

            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                sessions = sb.list_pty_sessions()
                if len(sessions) == 1 and not sessions[0].attached:
                    break
                time.sleep(0.01)
            assert sb.list_pty_sessions()[0].cols == 120
            assert sb.list_pty_sessions()[0].rows == 30

            with sb.attach_pty("py-dev") as pty2:
                pty2.write("exit 0\n")
                res = pty2.read_until_exit()
                assert res.ok
                assert res.exit_code == 0
                assert "PERSIST_MARKER_123" in res.stdout

            exited_list = sb.list_pty_sessions()
            assert len(exited_list) == 1
            assert exited_list[0].alive is False
            assert exited_list[0].attached is False
            assert exited_list[0].exit_code == 0

            with sb.attach_pty("py-dev") as pty_exited:
                exited_res = pty_exited.read_until_exit()
                assert exited_res.ok
                assert exited_res.exit_code == 0
                assert "PERSIST_MARKER_123" in exited_res.stdout

            assert sb.close_pty_session("py-dev") is True
            assert sb.list_pty_sessions() == []

            pty_half = sb.open_pty(
                ["/bin/sh"],
                session_id="half-close-persist",
                detach_on_disconnect=True,
            )
            try:
                next(pty_half.events())
                pty_half._send_queue.put(None)
                time.sleep(0.05)
            finally:
                pty_half.close()
            hc_detached = None
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                sessions = sb.list_pty_sessions()
                if len(sessions) == 1 and sessions[0].alive and not sessions[0].attached:
                    hc_detached = sessions[0]
                    break
                time.sleep(0.01)
            assert hc_detached is not None
            assert hc_detached.session_id == "half-close-persist"
            assert hc_detached.exit_code is None
            assert sb.close_pty_session("half-close-persist") is True

            with pytest.raises(SandboxNotFoundError):
                sb.close_pty_session("py-dev")
            with pytest.raises(SandboxNotFoundError):
                with sb.attach_pty("py-missing") as missing_attach:
                    missing_attach.read_until_exit()

            with sb.open_pty(
                ["/bin/sh"],
                session_id="ephemeral-named",
                detach_on_disconnect=False,
            ) as pty_eph:
                ev = next(pty_eph.events())
                assert ev.stdout is not None

            cleaned = False
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline:
                if sb.list_pty_sessions() == []:
                    cleaned = True
                    break
                time.sleep(0.01)
            assert cleaned is True

            with client.open_pty(
                sb.id,
                ["/bin/sh"],
                session_id="client-close-sess",
                detach_on_disconnect=True,
            ) as pty_c:
                next(pty_c.events())
            assert client.close_pty_session(sb.id, "client-close-sess") is True
            assert client.list_pty_sessions(sb.id) == []


@pytest.mark.asyncio
async def test_async_named_persistent_pty_session_lifecycle(mock_uds_server: MockServer) -> None:
    import asyncio

    sock_path, _servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        async with await client.create(name="async-named-pty-sb") as sb:
            with pytest.raises(ValueError, match="session_id"):
                sb.attach_pty("")
            with pytest.raises(ValueError, match="session_id"):
                await sb.close_pty_session("  ")
            with pytest.raises(ValueError, match="signal"):
                await sb.close_pty_session("py-async", signal=-2)
            with pytest.raises(ValueError, match="replay_bytes"):
                sb.open_pty(["/bin/sh"], session_id="py-async", replay_bytes=-1)

            async with sb.open_pty(
                ["/bin/sh"],
                cols=100,
                rows=35,
                session_id="py-async",
                detach_on_disconnect=True,
            ) as pty:
                await pty.write("ASYNC_PERSIST_OK\n")
                seen = bytearray()
                async for ev in pty.events():
                    if ev.stdout:
                        seen.extend(ev.stdout)
                        if b"echo:ASYNC_PERSIST_OK\n" in seen:
                            break

            detached = None
            for _ in range(50):
                sessions = await sb.list_pty_sessions()
                if len(sessions) == 1 and sessions[0].alive and not sessions[0].attached:
                    detached = sessions[0]
                    break
                await asyncio.sleep(0.01)

            assert detached is not None
            assert detached.session_id == "py-async"
            assert detached.cols == 100
            assert detached.rows == 35
            assert detached.buffered_bytes > 0
            assert detached.exit_code is None
            assert await client.list_pty_sessions(sb.id) == [detached]

            tail_expect = b"echo:ASYNC_PERSIST_OK\n"
            async with sb.attach_pty(
                "py-async",
                cols=120,
                rows=0,
                replay_bytes=len(tail_expect),
            ) as pty_tail:
                ev = await pty_tail.events().__anext__()
                assert ev.stdout == tail_expect

            for _ in range(50):
                sessions = await sb.list_pty_sessions()
                if len(sessions) == 1 and not sessions[0].attached:
                    break
                await asyncio.sleep(0.01)
            assert (await sb.list_pty_sessions())[0].cols == 120
            assert (await sb.list_pty_sessions())[0].rows == 35

            async with sb.attach_pty("py-async", replay_bytes=0) as pty2:
                await pty2.write("exit 0\n")
                res = await pty2.read_until_exit()
                assert res.ok
                assert res.exit_code == 0
                assert "ASYNC_PERSIST_OK" in res.stdout

            after_exit = await sb.list_pty_sessions()
            assert len(after_exit) == 1
            assert after_exit[0].alive is False
            assert after_exit[0].exit_code == 0

            assert await client.close_pty_session(sb.id, "py-async") is True
            assert await sb.list_pty_sessions() == []

            with pytest.raises(SandboxNotFoundError):
                await sb.close_pty_session("py-async")
            with pytest.raises(SandboxNotFoundError):
                async with sb.attach_pty("py-missing") as missing_attach:
                    await missing_attach.read_until_exit()

            async with sb.open_pty(
                ["/bin/sh"],
                session_id="async-ephemeral",
                detach_on_disconnect=False,
            ) as pty_eph:
                ev = await pty_eph.events().__anext__()
                assert ev.stdout is not None

            cleaned = False
            for _ in range(50):
                if await sb.list_pty_sessions() == []:
                    cleaned = True
                    break
                await asyncio.sleep(0.01)
            assert cleaned is True

    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []


def test_sync_update_sandbox_network_and_reload_secrets_preserve_pty(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    sock_path, _servicer = mock_uds_server
    secret_v1 = tmp_path / "api_key.txt"
    secret_v1.write_text("sk-host-v1", encoding="utf-8")

    with PumiceClient(sock_path) as client:
        with pytest.raises(ValueError, match="sandbox_id"):
            client.update_sandbox_network(" ", NetworkConfig(enabled=True))
        with pytest.raises(ValueError, match="network or secret_placeholders"):
            client.update_sandbox_network("sb-1")
        with pytest.raises(ValueError, match="sandbox_id"):
            client.reload_secrets("")
        with pytest.raises(ValueError, match="duplicate"):
            client.reload_secrets(
                "sb-1",
                secrets=[
                    SecretPlaceholderConfig(
                        name="K", allowed_hosts=["example.com"], host_env_var="A"
                    ),
                    SecretPlaceholderConfig(
                        name="K", allowed_hosts=["example.com"], host_env_var="B"
                    ),
                ],
            )

        with client.create(
            name="hot-net-sync",
            network=NetworkConfig(enabled=True, allowed_hosts=["api.openai.com:443"]),
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="OPENAI_API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_file_path=str(secret_v1),
                )
            ],
        ) as sb:
            orig_proxy = sb.network.proxy_url if sb.network else ""
            orig_ph = sb.secret_placeholders["OPENAI_API_KEY"]

            with sb.open_pty(
                ["/bin/sh"],
                session_id="hot-pty",
                detach_on_disconnect=True,
            ) as pty:
                first_ev = next(pty.events())
                assert first_ev.stdout is not None

                updated = sb.update_sandbox_network(
                    NetworkConfig(
                        enabled=True,
                        allowed_hosts=["api.openai.com:443", "api.anthropic.com:443"],
                    ),
                    secret_placeholders=[
                        SecretPlaceholderConfig(
                            name="OPENAI_API_KEY",
                            allowed_hosts=["api.openai.com"],
                            host_file_path=str(secret_v1),
                        )
                    ],
                )
                assert updated.network is not None
                assert updated.network.proxy_url == orig_proxy
                assert updated.network.allowed_hosts == (
                    "api.openai.com:443",
                    "api.anthropic.com:443",
                )
                assert sb.secret_placeholders["OPENAI_API_KEY"] == orig_ph

                secret_v1.write_text("sk-host-v2", encoding="utf-8")
                rel = sb.reload_secrets()
                assert isinstance(rel, ReloadSecretsResult)
                assert rel.reloaded_secret_names == ("OPENAI_API_KEY",)
                assert rel.network is not None
                assert rel.network.secret_placeholders["OPENAI_API_KEY"] == orig_ph

                secret_extra = tmp_path / "anthropic.txt"
                secret_extra.write_text("sk-ant-1", encoding="utf-8")
                rel2 = sb.reload_secrets(
                    secrets=[
                        SecretPlaceholderConfig(
                            name="ANTHROPIC_API_KEY",
                            allowed_hosts=["api.anthropic.com"],
                            host_file_path=str(secret_extra),
                        )
                    ]
                )
                assert rel2.reloaded_secret_names == ("ANTHROPIC_API_KEY",)
                assert "ANTHROPIC_API_KEY" in sb.secret_placeholders
                assert "OPENAI_API_KEY" not in sb.secret_placeholders

                with pytest.raises(InvalidArgumentError):
                    sb.update_sandbox_network(
                        NetworkConfig(enabled=True, allowed_hosts=["*"])
                    )

                pty.write("STILL_ALIVE\n")
                pty.write("exit 0\n")
                res = pty.read_until_exit()
                assert res.ok
                assert "echo:STILL_ALIVE\n" in res.stdout

            disabled = sb.update_sandbox_network(NetworkConfig(enabled=False))
            assert disabled.network is None
            assert sb.secret_placeholders == {}
            with pytest.raises(PreconditionError):
                sb.reload_secrets()

        with pytest.raises(SandboxNotFoundError):
            client.update_sandbox_network("sb-missing", NetworkConfig(enabled=True))
        with pytest.raises(SandboxNotFoundError):
            client.reload_secrets("sb-missing")


@pytest.mark.asyncio
async def test_async_update_sandbox_network_and_reload_secrets_preserve_pty(
    mock_uds_server: MockServer, tmp_path: Path
) -> None:
    import asyncio

    sock_path, _servicer = mock_uds_server
    secret_file = tmp_path / "async_key.txt"
    secret_file.write_text("sk-async-v1", encoding="utf-8")

    async with AsyncPumiceClient(sock_path) as client:
        with pytest.raises(ValueError, match="sandbox_id"):
            await client.update_sandbox_network("", NetworkConfig(enabled=True))
        with pytest.raises(ValueError, match="network or secret_placeholders"):
            await client.update_sandbox_network("sb-1")
        with pytest.raises(ValueError, match="sandbox_id"):
            await client.reload_secrets("  ")

        async with await client.create(
            name="hot-net-async",
            network=NetworkConfig(enabled=True, allowed_hosts=["api.openai.com:443"]),
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="OPENAI_API_KEY",
                    allowed_hosts=["api.openai.com"],
                    host_file_path=str(secret_file),
                )
            ],
        ) as sb:
            orig_ph = sb.secret_placeholders["OPENAI_API_KEY"]

            async with sb.open_pty(
                ["/bin/sh"],
                session_id="async-hot-pty",
                detach_on_disconnect=True,
            ) as pty:
                first_ev = await pty.events().__anext__()
                assert first_ev.stdout is not None

                updated = await sb.update_sandbox_network(
                    NetworkConfig(
                        enabled=True,
                        allowed_hosts=["api.openai.com:443", "github.com:443"],
                    ),
                    secret_placeholders=[
                        SecretPlaceholderConfig(
                            name="OPENAI_API_KEY",
                            allowed_hosts=["api.openai.com"],
                            host_file_path=str(secret_file),
                        )
                    ],
                )
                assert updated.network is not None
                assert updated.network.allowed_hosts == (
                    "api.openai.com:443",
                    "github.com:443",
                )
                assert sb.secret_placeholders["OPENAI_API_KEY"] == orig_ph

                secret_file.write_text("sk-async-v2", encoding="utf-8")
                rel = await sb.reload_secrets()
                assert rel.reloaded_secret_names == ("OPENAI_API_KEY",)
                assert rel.network is not None
                assert rel.network.secret_placeholders["OPENAI_API_KEY"] == orig_ph

                await pty.write("ASYNC_HOT_OK\n")
                await pty.write("exit 0\n")
                res = await pty.read_until_exit()
                assert res.ok
                assert "echo:ASYNC_HOT_OK\n" in res.stdout

            disabled = await sb.update_sandbox_network(NetworkConfig(enabled=False))
            assert disabled.network is None
            with pytest.raises(PreconditionError):
                await sb.reload_secrets()

    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    assert pending == []


def test_persistent_disk_config_cache_key_validation_and_roundtrip(
    mock_uds_server: MockServer,
) -> None:
    with pytest.raises(ValueError, match="either disk_id or cache_key"):
        PersistentDiskConfig()
    with pytest.raises(ValueError, match="both disk_id and cache_key"):
        PersistentDiskConfig(disk_id="d1", cache_key="c1")

    cfg = PersistentDiskConfig(cache_key="rust-deps", mount_path="/deps", read_only=True)
    proto = cfg.to_proto()
    assert proto.cache_key == "rust-deps"
    assert proto.disk_id == ""

    sock_path, _servicer = mock_uds_server
    with PumiceClient(sock_path) as client:
        client.create_disk("seed-py", size_bytes=64 * 1024 * 1024)
        promoted = client.promote_cache_base("seed-py", "rust-deps")
        assert isinstance(promoted, CacheBaseInfo)
        assert promoted.key == "rust-deps"
        assert [c.key for c in client.list_cache_bases()] == ["rust-deps"]

        with client.create(name="cache-sb", disk=cfg) as sb:
            assert sb.disk is not None
            assert sb.disk.cache_key == "rust-deps"
            assert sb.disk.ephemeral is True
            assert sb.disk.mount_path == "/deps"
            assert sb.disk.read_only is True

        assert client.delete_cache_base("rust-deps") is True
        assert client.list_cache_bases() == []


@pytest.mark.asyncio
async def test_async_client_cache_base_roundtrip(mock_uds_server: MockServer) -> None:
    sock_path, _servicer = mock_uds_server
    async with AsyncPumiceClient(sock_path) as client:
        await client.create_disk("seed-async", size_bytes=64 * 1024 * 1024)
        promoted = await client.promote_cache_base("seed-async", "node-deps")
        assert promoted.key == "node-deps"
        assert [c.key for c in await client.list_cache_bases()] == ["node-deps"]
        assert await client.delete_cache_base("node-deps") is True
        assert await client.list_cache_bases() == []

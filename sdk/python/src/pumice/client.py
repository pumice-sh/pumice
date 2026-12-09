"""Synchronous gRPC client, `Sandbox` handle, and batched `RolloutPool` for Pumice."""

from __future__ import annotations

import builtins
import os
import queue
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import TracebackType
from typing import TypeVar, cast

import grpc

from pumice._proto.pumice.v1 import sandbox_pb2 as pb
from pumice._proto.pumice.v1 import sandbox_pb2_grpc as pb_grpc
from pumice.archive import (
    DEFAULT_MAX_COPY_BYTES,
    DEFAULT_MAX_COPY_FILES,
    iter_copy_to_requests,
    pack_local_path,
    write_downloaded_payload,
)
from pumice.errors import PumiceError, SandboxNotFoundError, raise_for_rpc_error
from pumice.paths import resolve_image_assets_dir, resolve_socket_path, socket_to_grpc_target
from pumice.types import (
    CacheBaseInfo,
    Capabilities,
    CheckpointInfo,
    CheckpointNode,
    CommandExit,
    CopyResult,
    DiskCloneResult,
    DiskInfo,
    DiskRollbackResult,
    DiskSnapshotResult,
    NetworkConfig,
    PersistentDiskConfig,
    PtyConfig,
    PtySessionInfo,
    ReloadSecretsResult,
    RollbackResult,
    RunEvent,
    RunResult,
    SandboxDiskInfo,
    SandboxInfo,
    SandboxNetworkInfo,
    SandboxState,
    SandboxWorkspaceInfo,
    SecretPlaceholderConfig,
    WorkspaceBranchInfo,
    WorkspaceConfig,
    WorkspaceDiffResult,
    WorkspaceDriftPolicy,
    WorkspaceGitMergeMode,
    WorkspaceMergeBackResult,
    WorkspaceSnapshotResult,
    WorkspaceSyncFromResult,
    WorkspaceSyncToResult,
    build_checkpoint_tree,
    resolve_network_config,
    resolve_non_empty_host_path,
)

T = TypeVar("T")
R = TypeVar("R")

_PTY_STREAM_END = object()

_DEFAULT_CHANNEL_OPTIONS = [
    # Rust `tonic`/`hyper` enforces strict RFC 3986 HTTP/2 `:authority`; UDS targets otherwise
    # emit percent-encoded paths that trigger HTTP/2 PROTOCOL_ERROR (`RST_STREAM` code 1).
    ("grpc.default_authority", "localhost"),
    ("grpc.max_send_message_length", 64 * 1024 * 1024),
    ("grpc.max_receive_message_length", 64 * 1024 * 1024),
]


class PtySession:
    """Synchronous interactive PTY session backed by `SandboxService.RunInteractive`."""

    def __init__(
        self,
        stub: pb_grpc.SandboxServiceStub,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cols: int = 80,
        rows: int = 24,
        term: str = "xterm-256color",
        env: Mapping[str, str] | None = None,
        cwd: str = "",
        timeout_ms: int = 0,
        rpc_timeout: float | None = 60.0,
        session_id: str = "",
        detach_on_disconnect: bool = False,
        replay_bytes: int = 0,
    ) -> None:
        if not argv and not session_id:
            raise ValueError("argv must not be empty")
        pty_cfg = PtyConfig(
            enabled=True,
            rows=rows,
            cols=cols,
            term=term,
            session_id=session_id,
            detach_on_disconnect=detach_on_disconnect,
            replay_bytes=replay_bytes,
        )
        self._send_queue: queue.Queue[pb.RunInteractiveRequest | None] = queue.Queue()
        self._recv_queue: queue.Queue[RunEvent | BaseException | object] = queue.Queue()
        self._state_lock = threading.Lock()
        self._closed = False
        self._eof_sent = False
        self._recv_done = False
        self._recv_error: BaseException | None = None
        self._stream_error: BaseException | None = None
        self._last_exit: CommandExit | None = None

        start_req = pb.RunCommandRequest(
            sandbox_id=sandbox_id,
            argv=list(argv),
            env=dict(env) if env else {},
            cwd=cwd,
            timeout_ms=timeout_ms,
            pty=pty_cfg.to_proto(),
        )
        self._send_queue.put(pb.RunInteractiveRequest(start=start_req))

        def _request_iter() -> Iterator[pb.RunInteractiveRequest]:
            while True:
                item = self._send_queue.get()
                if item is None:
                    return
                yield item

        try:
            self._call = stub.RunInteractive(_request_iter(), timeout=rpc_timeout)
        except grpc.RpcError as err:
            self._closed = True
            self._recv_done = True
            self._send_queue.put(None)
            raise_for_rpc_error(err)
        except BaseException:
            self._closed = True
            self._recv_done = True
            self._send_queue.put(None)
            raise

        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name=f"pumice-pty-{sandbox_id}",
            daemon=True,
        )
        self._reader_thread.start()

    def _read_loop(self) -> None:
        try:
            for msg in self._call:
                self._recv_queue.put(RunEvent.from_proto(msg))
        except BaseException as err:
            with self._state_lock:
                closed = self._closed
                if not closed:
                    self._stream_error = err
            if not closed:
                self._recv_queue.put(err)
        finally:
            self._recv_queue.put(_PTY_STREAM_END)

    def _raise_if_recv_error_locked(self) -> None:
        if self._recv_error is not None:
            err = self._recv_error
            if isinstance(err, grpc.RpcError):
                raise_for_rpc_error(err)
            raise err

    def _raise_if_write_error_locked(self) -> None:
        err = self._recv_error if self._recv_error is not None else self._stream_error
        if err is not None:
            if isinstance(err, grpc.RpcError):
                raise_for_rpc_error(err)
            raise err

    def write(self, data: bytes | str) -> None:
        if isinstance(data, str):
            payload = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray, memoryview)):
            payload = bytes(data)
        else:
            raise TypeError("data must be bytes or str")
        with self._state_lock:
            if self._closed:
                raise PumiceError("PTY session is closed")
            self._raise_if_write_error_locked()
            if self._eof_sent:
                raise PumiceError("cannot write to PTY after send_eof()")
            if not payload:
                return
            self._send_queue.put(pb.RunInteractiveRequest(stdin=payload))

    def send_eof(self) -> None:
        with self._state_lock:
            if self._closed:
                raise PumiceError("PTY session is closed")
            self._raise_if_write_error_locked()
            if self._eof_sent:
                return
            self._eof_sent = True
            self._send_queue.put(pb.RunInteractiveRequest(stdin_eof=True))

    def resize(self, cols: int, rows: int) -> None:
        if isinstance(cols, bool) or isinstance(rows, bool) or cols <= 0 or rows <= 0:
            raise ValueError(f"cols and rows must be > 0, got cols={cols}, rows={rows}")
        with self._state_lock:
            if self._closed:
                raise PumiceError("PTY session is closed")
            self._raise_if_write_error_locked()
            self._send_queue.put(
                pb.RunInteractiveRequest(resize=pb.PtyResizeRequest(cols=cols, rows=rows))
            )

    def events(self) -> Iterator[RunEvent]:
        while True:
            with self._state_lock:
                self._raise_if_recv_error_locked()
                if self._recv_done:
                    return
            item = self._recv_queue.get()
            if item is _PTY_STREAM_END:
                with self._state_lock:
                    self._recv_done = True
                return
            if isinstance(item, BaseException):
                with self._state_lock:
                    self._recv_error = item
                    self._recv_done = True
                if isinstance(item, grpc.RpcError):
                    raise_for_rpc_error(item)
                raise item
            event = cast(RunEvent, item)
            if event.exit is not None:
                self._last_exit = event.exit
            yield event

    def read_until_exit(self) -> RunResult:
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        exit_info: CommandExit | None = None
        for event in self.events():
            if event.stdout is not None:
                stdout_buf.extend(event.stdout)
            elif event.stderr is not None:
                stderr_buf.extend(event.stderr)
            elif event.exit is not None:
                exit_info = event.exit

        if exit_info is None:
            exit_info = self._last_exit
        if exit_info is None:
            raise PumiceError("RunInteractive stream ended without a terminal CommandExit event")
        return RunResult(
            stdout_bytes=bytes(stdout_buf),
            stderr_bytes=bytes(stderr_buf),
            exit_code=exit_info.exit_code,
            signal=exit_info.signal,
            status=exit_info.status,
            duration_ms=exit_info.duration_ms,
            error_message=exit_info.error_message,
        )

    def close(self) -> None:
        with self._state_lock:
            if self._closed:
                return
            self._closed = True
            recv_done = self._recv_done
        self._send_queue.put(None)
        if not recv_done:
            try:
                self._call.cancel()
            except Exception:
                pass
        if threading.current_thread() is not self._reader_thread:
            self._reader_thread.join(timeout=2.0)
        if self._reader_thread.is_alive():
            self._recv_queue.put(_PTY_STREAM_END)

    def __enter__(self) -> PtySession:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class Sandbox:
    """Ergonomic handle to a single live microVM sandbox managed by `pumiced`.

    Can be used as a context manager to automatically remove the sandbox on exit:

    ```python
    with client.fork(checkpoint_id) as sb:
        res = sb.run(["pytest", "-q"])
        sb.rollback()
    ```
    """

    def __init__(
        self,
        client: PumiceClient,
        info: SandboxInfo,
        *,
        boot_us: int = 0,
        fork_us: int = 0,
    ) -> None:
        self._client = client
        self.info = info
        self.boot_us = boot_us
        self.fork_us = fork_us
        self._removed = False

    @property
    def id(self) -> str:
        return self.info.id

    @property
    def network(self) -> SandboxNetworkInfo | None:
        return self.info.network

    @property
    def secret_placeholders(self) -> dict[str, str]:
        if self.info.network is None:
            return {}
        return dict(self.info.network.secret_placeholders)

    @property
    def workspace(self) -> SandboxWorkspaceInfo | None:
        return self.info.workspace

    @property
    def disk(self) -> SandboxDiskInfo | None:
        return self.info.disk

    def refresh(self) -> SandboxInfo:
        self.info = self._client.get(self.id)
        return self.info

    def _validate_run_env(self, env: Mapping[str, str] | None) -> None:
        if not env or self.info.network is None:
            return
        for secret_name in self.info.network.secret_names:
            if secret_name in env:
                raise ValueError(
                    f"env var {secret_name!r} conflicts with declared secret placeholder; "
                    "remove it from run env so real credentials never enter the guest"
                )

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> RunResult:
        self._validate_run_env(env)
        return self._client.run(self.id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms)

    def run_stream(
        self,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> Iterator[RunEvent]:
        self._validate_run_env(env)
        return self._client.run_stream(self.id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms)

    def open_pty(
        self,
        argv: Sequence[str],
        *,
        cols: int = 80,
        rows: int = 24,
        term: str = "xterm-256color",
        env: Mapping[str, str] | None = None,
        cwd: str = "",
        timeout_ms: int = 0,
        session_id: str = "",
        detach_on_disconnect: bool = False,
        replay_bytes: int = 0,
    ) -> PtySession:
        self._validate_run_env(env)
        return self._client.open_pty(
            self.id,
            argv,
            cols=cols,
            rows=rows,
            term=term,
            env=env,
            cwd=cwd,
            timeout_ms=timeout_ms,
            session_id=session_id,
            detach_on_disconnect=detach_on_disconnect,
            replay_bytes=replay_bytes,
        )

    def attach_pty(
        self,
        session_id: str,
        *,
        cols: int = 0,
        rows: int = 0,
        replay_bytes: int = 0,
        detach_on_disconnect: bool = True,
        timeout_ms: int = 0,
    ) -> PtySession:
        return self._client.attach_pty(
            self.id,
            session_id,
            cols=cols,
            rows=rows,
            replay_bytes=replay_bytes,
            detach_on_disconnect=detach_on_disconnect,
            timeout_ms=timeout_ms,
        )

    def list_pty_sessions(self) -> list[PtySessionInfo]:
        return self._client.list_pty_sessions(self.id)

    def close_pty_session(self, session_id: str, *, signal: int = 0) -> bool:
        return self._client.close_pty_session(self.id, session_id, signal=signal)

    def update_sandbox_network(
        self,
        network: NetworkConfig | None = None,
        *,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
    ) -> SandboxInfo:
        updated = self._client.update_sandbox_network(
            self.id, network, secret_placeholders=secret_placeholders
        )
        self.info = updated
        return updated

    def reload_secrets(
        self,
        *,
        secrets: Sequence[SecretPlaceholderConfig] | None = None,
    ) -> ReloadSecretsResult:
        res = self._client.reload_secrets(self.id, secrets=secrets)
        self.info = res.sandbox
        return res

    def rollback(self) -> RollbackResult:
        res = self._client.rollback(self.id)
        self.info = res.sandbox
        return res

    def checkpoint(
        self,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
    ) -> CheckpointInfo:
        return self._client.checkpoint(self.id, name=name, labels=labels)

    def copy_in(self, local_path: str | os.PathLike[str], guest_path: str) -> CopyResult:
        return self._client.copy_in(self.id, local_path, guest_path)

    def copy_in_bytes(
        self,
        data: bytes,
        guest_path: str,
        *,
        mode: int = 0o644,
    ) -> CopyResult:
        return self._client.copy_in_bytes(self.id, data, guest_path, mode=mode)

    def copy_out(
        self,
        guest_path: str,
        local_path: str | os.PathLike[str],
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> CopyResult:
        return self._client.copy_out(
            self.id,
            guest_path,
            local_path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    def copy_out_bytes(
        self,
        guest_path: str,
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> bytes:
        return self._client.copy_out_bytes(
            self.id,
            guest_path,
            max_bytes=max_bytes,
            max_files=max_files,
        )

    def workspace_push(
        self,
        branch: str,
        *,
        guest_path: str = "",
        full_sync: bool = False,
    ) -> WorkspaceSyncToResult:
        return self._client.workspace_sync_to_sandbox(
            self.id,
            branch,
            guest_path=guest_path,
            full_sync=full_sync,
        )

    def workspace_pull(
        self,
        branch: str,
        *,
        guest_path: str = "",
        message: str = "",
        author: str = "",
    ) -> WorkspaceSyncFromResult:
        return self._client.workspace_sync_from_sandbox(
            self.id,
            branch,
            guest_path=guest_path,
            message=message,
            author=author,
        )

    def remove(self, *, force: bool = True) -> None:
        if self._removed:
            return
        try:
            self._client.remove(self.id, force=force)
        except SandboxNotFoundError:
            self._removed = True
            return
        self._removed = True

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.remove(force=True)


class RolloutPool:
    """Reusable pool of sibling microVM sandboxes forked from one warm `C0` checkpoint.

    Designed for SWE-bench evals, RL rollouts, and tree-search: forks `size` isolated
    siblings upfront and rolls each sibling back in place (`<1 ms` VMM rollback) between
    tasks so thousands of rollouts reuse the same warm microVMs.
    """

    def __init__(
        self,
        client: PumiceClient,
        checkpoint_id: str,
        *,
        size: int,
        name_prefix: str = "rollout",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
        network: NetworkConfig | None = None,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
        workspace: WorkspaceConfig | None = None,
    ) -> None:
        if size <= 0:
            raise ValueError(f"RolloutPool size must be >= 1, got {size}")
        self._client = client
        self._checkpoint_id = checkpoint_id
        self._size = size
        self._name_prefix = name_prefix
        self._labels = dict(labels) if labels else None
        self._prewarm_hot_pages = prewarm_hot_pages
        self._network = network
        self._secret_placeholders = tuple(secret_placeholders) if secret_placeholders else None
        self._workspace = workspace
        self._sandboxes: list[Sandbox] = []
        self._map_lock = threading.Lock()
        self._closed = False

    def start(self) -> RolloutPool:
        if self._closed:
            raise RuntimeError("RolloutPool is closed")
        if self._sandboxes:
            return self
        self._sandboxes = self._client.fork_batch(
            self._checkpoint_id,
            self._size,
            name_prefix=self._name_prefix,
            labels=self._labels,
            prewarm_hot_pages=self._prewarm_hot_pages,
            network=self._network,
            secret_placeholders=self._secret_placeholders,
            workspace=self._workspace,
        )
        return self

    @property
    def sandboxes(self) -> list[Sandbox]:
        return list(self._sandboxes)

    def map(
        self,
        fn: Callable[[Sandbox, T], R],
        items: Iterable[T],
        *,
        rollback_between: bool = True,
    ) -> list[R]:
        """Execute `fn(sandbox, item)` across pooled siblings, preserving input order."""
        if self._closed:
            raise RuntimeError("RolloutPool is closed")
        item_list = list(items)
        if not item_list:
            return []

        with self._map_lock:
            if self._closed:
                raise RuntimeError("RolloutPool is closed")
            if not self._sandboxes:
                self.start()

            worker_count = min(len(self._sandboxes), len(item_list))
            slots: list[Sandbox | None] = list(self._sandboxes)
            results: list[R | None] = [None] * len(item_list)
            cursor_lock = threading.Lock()
            next_idx = 0
            stop_event = threading.Event()
            first_error: BaseException | None = None

            def _record_error(err: BaseException) -> None:
                nonlocal first_error
                with cursor_lock:
                    if first_error is None:
                        first_error = err
                stop_event.set()

            def _worker(slot_idx: int) -> None:
                nonlocal next_idx
                sb = slots[slot_idx]
                assert sb is not None
                while not stop_event.is_set() and not self._closed:
                    with cursor_lock:
                        if stop_event.is_set() or next_idx >= len(item_list):
                            return
                        idx = next_idx
                        next_idx += 1
                    item = item_list[idx]
                    fn_failed = False
                    try:
                        results[idx] = fn(sb, item)
                    except BaseException as err:
                        fn_failed = True
                        _record_error(err)

                    if rollback_between and not self._closed:
                        try:
                            sb.rollback()
                        except BaseException as rb_err:
                            slots[slot_idx] = None
                            try:
                                sb.remove(force=True)
                            except Exception:
                                pass
                            if not fn_failed:
                                _record_error(rb_err)
                            return
                    if fn_failed:
                        return

            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                futs = [executor.submit(_worker, i) for i in range(worker_count)]
                for fut in futs:
                    fut.result()

            self._sandboxes = [sb for sb in slots if sb is not None]
            if first_error is not None:
                raise first_error
            return cast(list[R], results)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        errors: list[Exception] = []
        for sb in self._sandboxes:
            try:
                sb.remove(force=True)
            except Exception as err:
                errors.append(err)
        self._sandboxes.clear()
        if errors:
            raise errors[0]

    def __enter__(self) -> RolloutPool:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class PumiceClient:
    """Thin synchronous gRPC client over `pumiced`'s local Unix domain socket."""

    def __init__(
        self,
        socket_path: str | os.PathLike[str] | None = None,
        *,
        timeout: float | None = 60.0,
        channel: grpc.Channel | None = None,
    ) -> None:
        self.socket_path: Path = resolve_socket_path(socket_path)
        self.timeout = timeout
        if channel is not None:
            self._channel = channel
            self._owns_channel = False
        else:
            self._channel = grpc.insecure_channel(
                socket_to_grpc_target(self.socket_path),
                options=_DEFAULT_CHANNEL_OPTIONS,
            )
            self._owns_channel = True
        self._stub = pb_grpc.SandboxServiceStub(self._channel)  # type: ignore[no-untyped-call]

    def close(self) -> None:
        if self._owns_channel:
            self._channel.close()

    def __enter__(self) -> PumiceClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def capabilities(self) -> Capabilities:
        try:
            resp = self._stub.GetCapabilities(
                pb.GetCapabilitiesRequest(), timeout=self.timeout
            )
            return Capabilities.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def create(
        self,
        *,
        name: str = "",
        vcpus: int = 0,
        mem_mib: int = 0,
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        assets_dir: str | os.PathLike[str] | None = None,
        image: str | None = None,
        images_dir: str | os.PathLike[str] | None = None,
        boot_timeout_ms: int = 0,
        network: NetworkConfig | None = None,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
        workspace: WorkspaceConfig | None = None,
        disk: PersistentDiskConfig | None = None,
    ) -> Sandbox:
        if image is not None and assets_dir is not None:
            raise ValueError("pass either `image` or `assets_dir`, not both")
        resolved_assets = ""
        if image is not None:
            resolved_assets = str(resolve_image_assets_dir(image, images_dir=images_dir))
        elif assets_dir is not None:
            resolved_assets = os.fspath(assets_dir)

        network_pb = resolve_network_config(network, secret_placeholders, env=env)
        workspace_pb = workspace.to_proto() if workspace is not None else None
        disk_pb = disk.to_proto() if disk is not None else None

        try:
            resp = self._stub.CreateSandbox(
                pb.CreateSandboxRequest(
                    name=name,
                    vcpu_count=vcpus,
                    mem_size_mib=mem_mib,
                    env=dict(env) if env else {},
                    labels=dict(labels) if labels else {},
                    assets_dir=resolved_assets,
                    boot_timeout_ms=boot_timeout_ms,
                    network=network_pb,
                    workspace=workspace_pb,
                    disk=disk_pb,
                ),
                timeout=self.timeout,
            )
            return Sandbox(
                self,
                SandboxInfo.from_proto(resp.sandbox),
                boot_us=resp.boot_us,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def get(self, sandbox_id: str) -> SandboxInfo:
        try:
            resp = self._stub.GetSandbox(
                pb.GetSandboxRequest(sandbox_id=sandbox_id),
                timeout=self.timeout,
            )
            return SandboxInfo.from_proto(resp.sandbox)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def list(
        self,
        *,
        states: Sequence[SandboxState] | None = None,
        labels: Mapping[str, str] | None = None,
        parent_checkpoint_id: str = "",
    ) -> builtins.list[SandboxInfo]:
        try:
            resp = self._stub.ListSandboxes(
                pb.ListSandboxesRequest(
                    states=[cast(pb.SandboxState, int(s)) for s in states] if states else [],
                    label_selector=dict(labels) if labels else {},
                    parent_checkpoint_id=parent_checkpoint_id,
                ),
                timeout=self.timeout,
            )
            return [SandboxInfo.from_proto(sb) for sb in resp.sandboxes]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def remove(self, sandbox_id: str, *, force: bool = False) -> None:
        try:
            self._stub.RemoveSandbox(
                pb.RemoveSandboxRequest(sandbox_id=sandbox_id, force=force),
                timeout=self.timeout,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def fork(
        self,
        checkpoint_id: str,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
        network: NetworkConfig | None = None,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
        workspace: WorkspaceConfig | None = None,
        disk: PersistentDiskConfig | None = None,
    ) -> Sandbox:
        network_pb = resolve_network_config(network, secret_placeholders)
        workspace_pb = workspace.to_proto() if workspace is not None else None
        disk_pb = disk.to_proto() if disk is not None else None
        try:
            resp = self._stub.ForkSandbox(
                pb.ForkSandboxRequest(
                    checkpoint_id=checkpoint_id,
                    name=name,
                    labels=dict(labels) if labels else {},
                    prewarm_hot_pages=prewarm_hot_pages,
                    network=network_pb,
                    workspace=workspace_pb,
                    disk=disk_pb,
                ),
                timeout=self.timeout,
            )
            return Sandbox(
                self,
                SandboxInfo.from_proto(resp.sandbox),
                fork_us=resp.fork_us,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def fork_batch(
        self,
        checkpoint_id: str,
        count: int,
        *,
        name_prefix: str = "sibling",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
        network: NetworkConfig | None = None,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
        workspace: WorkspaceConfig | None = None,
    ) -> builtins.list[Sandbox]:
        """Fork `count` isolated sibling sandboxes from `checkpoint_id`.

        If any fork fails, already-created siblings are removed before re-raising.
        """
        if count < 0:
            raise ValueError(f"count must be >= 0, got {count}")
        created: list[Sandbox] = []
        try:
            for idx in range(count):
                sb = self.fork(
                    checkpoint_id,
                    name=f"{name_prefix}-{idx}" if name_prefix else "",
                    labels=labels,
                    prewarm_hot_pages=prewarm_hot_pages,
                    network=network,
                    secret_placeholders=secret_placeholders,
                    workspace=workspace,
                )
                created.append(sb)
        except Exception:
            for sb in created:
                try:
                    sb.remove(force=True)
                except Exception:
                    pass
            raise
        return created

    def rollout_pool(
        self,
        checkpoint_id: str,
        *,
        size: int,
        name_prefix: str = "rollout",
        labels: Mapping[str, str] | None = None,
        prewarm_hot_pages: bool = False,
        network: NetworkConfig | None = None,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
        workspace: WorkspaceConfig | None = None,
    ) -> RolloutPool:
        """Create a context-managed `RolloutPool` of `size` warm sibling sandboxes."""
        return RolloutPool(
            self,
            checkpoint_id,
            size=size,
            name_prefix=name_prefix,
            labels=labels,
            prewarm_hot_pages=prewarm_hot_pages,
            network=network,
            secret_placeholders=secret_placeholders,
            workspace=workspace,
        )

    def rollback(self, sandbox_id: str) -> RollbackResult:
        try:
            resp = self._stub.RollbackSandbox(
                pb.RollbackSandboxRequest(sandbox_id=sandbox_id),
                timeout=self.timeout,
            )
            return RollbackResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def checkpoint(
        self,
        sandbox_id: str,
        *,
        name: str = "",
        labels: Mapping[str, str] | None = None,
    ) -> CheckpointInfo:
        try:
            resp = self._stub.CreateCheckpoint(
                pb.CreateCheckpointRequest(
                    sandbox_id=sandbox_id,
                    name=name,
                    labels=dict(labels) if labels else {},
                ),
                timeout=self.timeout,
            )
            return CheckpointInfo.from_proto(
                resp.checkpoint, checkpoint_us=resp.checkpoint_us
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def list_checkpoints(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        parent_checkpoint_id: str = "",
        ancestor_checkpoint_id: str = "",
    ) -> builtins.list[CheckpointInfo]:
        try:
            resp = self._stub.ListCheckpoints(
                pb.ListCheckpointsRequest(
                    label_selector=dict(labels) if labels else {},
                    parent_checkpoint_id=parent_checkpoint_id,
                    ancestor_checkpoint_id=ancestor_checkpoint_id,
                ),
                timeout=self.timeout,
            )
            return [CheckpointInfo.from_proto(cp) for cp in resp.checkpoints]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def checkpoint_tree(
        self,
        *,
        labels: Mapping[str, str] | None = None,
        ancestor_checkpoint_id: str = "",
    ) -> builtins.list[CheckpointNode]:
        """Fetch checkpoints and assemble them into a hierarchical forest (`C0 -> C1 -> C2`)."""
        return build_checkpoint_tree(
            self.list_checkpoints(
                labels=labels,
                ancestor_checkpoint_id=ancestor_checkpoint_id,
            )
        )

    def remove_checkpoint(
        self,
        checkpoint_id: str,
        *,
        force: bool = False,
        recursive: bool = False,
    ) -> builtins.list[str]:
        try:
            resp = self._stub.RemoveCheckpoint(
                pb.RemoveCheckpointRequest(
                    checkpoint_id=checkpoint_id,
                    force=force,
                    recursive=recursive,
                ),
                timeout=self.timeout,
            )
            removed = list(resp.removed_checkpoint_ids)
            return removed if removed else [resp.checkpoint_id]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def run_stream(
        self,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> Iterator[RunEvent]:
        if not argv:
            raise ValueError("argv must not be empty")
        rpc_timeout = (
            max(self.timeout or 60.0, (timeout_ms / 1000.0) + 10.0)
            if timeout_ms > 0
            else self.timeout
        )
        try:
            stream = self._stub.RunCommand(
                pb.RunCommandRequest(
                    sandbox_id=sandbox_id,
                    argv=list(argv),
                    env=dict(env) if env else {},
                    cwd=cwd,
                    timeout_ms=timeout_ms,
                ),
                timeout=rpc_timeout,
            )
            for msg in stream:
                yield RunEvent.from_proto(msg)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def run(
        self,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cwd: str = "",
        env: Mapping[str, str] | None = None,
        timeout_ms: int = 0,
    ) -> RunResult:
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        exit_info = None
        for event in self.run_stream(
            sandbox_id, argv, cwd=cwd, env=env, timeout_ms=timeout_ms
        ):
            if event.stdout is not None:
                stdout_buf.extend(event.stdout)
            elif event.stderr is not None:
                stderr_buf.extend(event.stderr)
            elif event.exit is not None:
                exit_info = event.exit

        if exit_info is None:
            raise PumiceError("RunCommand stream ended without a terminal CommandExit event")
        return RunResult(
            stdout_bytes=bytes(stdout_buf),
            stderr_bytes=bytes(stderr_buf),
            exit_code=exit_info.exit_code,
            signal=exit_info.signal,
            status=exit_info.status,
            duration_ms=exit_info.duration_ms,
            error_message=exit_info.error_message,
        )

    def open_pty(
        self,
        sandbox_id: str,
        argv: Sequence[str],
        *,
        cols: int = 80,
        rows: int = 24,
        term: str = "xterm-256color",
        env: Mapping[str, str] | None = None,
        cwd: str = "",
        timeout_ms: int = 0,
        session_id: str = "",
        detach_on_disconnect: bool = False,
        replay_bytes: int = 0,
    ) -> PtySession:
        if not argv:
            raise ValueError("argv must not be empty")
        rpc_timeout = (
            max(self.timeout or 60.0, (timeout_ms / 1000.0) + 10.0)
            if timeout_ms > 0
            else self.timeout
        )
        return PtySession(
            self._stub,
            sandbox_id,
            argv,
            cols=cols,
            rows=rows,
            term=term,
            env=env,
            cwd=cwd,
            timeout_ms=timeout_ms,
            rpc_timeout=rpc_timeout,
            session_id=session_id,
            detach_on_disconnect=detach_on_disconnect,
            replay_bytes=replay_bytes,
        )

    def attach_pty(
        self,
        sandbox_id: str,
        session_id: str,
        *,
        cols: int = 0,
        rows: int = 0,
        replay_bytes: int = 0,
        detach_on_disconnect: bool = True,
        timeout_ms: int = 0,
    ) -> PtySession:
        if not session_id or not session_id.strip():
            raise ValueError("session_id must not be empty")
        rpc_timeout = (
            max(self.timeout or 60.0, (timeout_ms / 1000.0) + 10.0)
            if timeout_ms > 0
            else self.timeout
        )
        return PtySession(
            self._stub,
            sandbox_id,
            (),
            cols=cols,
            rows=rows,
            session_id=session_id,
            detach_on_disconnect=detach_on_disconnect,
            replay_bytes=replay_bytes,
            timeout_ms=timeout_ms,
            rpc_timeout=rpc_timeout,
        )

    def list_pty_sessions(self, sandbox_id: str) -> builtins.list[PtySessionInfo]:
        try:
            resp = self._stub.ListPtySessions(
                pb.ListPtySessionsRequest(sandbox_id=sandbox_id),
                timeout=self.timeout,
            )
            return [PtySessionInfo.from_proto(s) for s in resp.sessions]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def close_pty_session(
        self,
        sandbox_id: str,
        session_id: str,
        *,
        signal: int = 0,
    ) -> bool:
        if not session_id or not session_id.strip():
            raise ValueError("session_id must not be empty")
        if isinstance(signal, bool) or signal < 0:
            raise ValueError(f"signal must be >= 0, got {signal}")
        try:
            resp = self._stub.ClosePtySession(
                pb.ClosePtySessionRequest(
                    sandbox_id=sandbox_id,
                    session_id=session_id,
                    signal=signal,
                ),
                timeout=self.timeout,
            )
            return bool(resp.closed)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def copy_in(
        self,
        sandbox_id: str,
        local_path: str | os.PathLike[str],
        guest_path: str,
    ) -> CopyResult:
        copy_format, mode, payload = pack_local_path(local_path)
        return self._send_copy_in(sandbox_id, guest_path, copy_format, mode, payload)

    def copy_in_bytes(
        self,
        sandbox_id: str,
        data: bytes,
        guest_path: str,
        *,
        mode: int = 0o644,
    ) -> CopyResult:
        return self._send_copy_in(
            sandbox_id,
            guest_path,
            pb.COPY_FORMAT_SINGLE_FILE,
            mode,
            data,
        )

    def _send_copy_in(
        self,
        sandbox_id: str,
        guest_path: str,
        copy_format: int,
        mode: int,
        payload: bytes,
    ) -> CopyResult:
        try:
            resp = self._stub.CopyToSandbox(
                iter_copy_to_requests(sandbox_id, guest_path, copy_format, mode, payload),
                timeout=self.timeout,
            )
            return CopyResult(
                bytes_transferred=resp.bytes_transferred,
                files_transferred=resp.files_transferred,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def copy_out(
        self,
        sandbox_id: str,
        guest_path: str,
        local_path: str | os.PathLike[str],
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> CopyResult:
        fmt, mode, payload, result = self._recv_copy_out(
            sandbox_id, guest_path, max_bytes=max_bytes, max_files=max_files
        )
        write_downloaded_payload(
            local_path,
            fmt,
            mode,
            payload,
            max_bytes=max_bytes or DEFAULT_MAX_COPY_BYTES,
            max_files=max_files or DEFAULT_MAX_COPY_FILES,
        )
        return result

    def copy_out_bytes(
        self,
        sandbox_id: str,
        guest_path: str,
        *,
        max_bytes: int = 0,
        max_files: int = 0,
    ) -> bytes:
        fmt, _mode, payload, _result = self._recv_copy_out(
            sandbox_id, guest_path, max_bytes=max_bytes, max_files=max_files
        )
        if fmt != pb.COPY_FORMAT_SINGLE_FILE:
            raise PumiceError(
                "copy_out_bytes expected a single file, "
                f"but guest path {guest_path!r} returned archive format {fmt}"
            )
        return payload

    def _recv_copy_out(
        self,
        sandbox_id: str,
        guest_path: str,
        *,
        max_bytes: int,
        max_files: int,
    ) -> tuple[int, int, bytes, CopyResult]:
        try:
            stream = self._stub.CopyFromSandbox(
                pb.CopyFromSandboxRequest(
                    sandbox_id=sandbox_id,
                    guest_path=guest_path,
                    format=pb.COPY_FORMAT_UNSPECIFIED,
                    max_bytes=max_bytes,
                    max_files=max_files,
                ),
                timeout=self.timeout,
            )
            header = None
            trailer = None
            buf = bytearray()
            effective_max = max_bytes or DEFAULT_MAX_COPY_BYTES
            for msg in stream:
                which = msg.WhichOneof("payload")
                if which == "header":
                    header = msg.header
                elif which == "chunk":
                    if len(buf) + len(msg.chunk) > effective_max:
                        raise ValueError(
                            f"CopyFromSandbox payload exceeds max_bytes limit ({effective_max})"
                        )
                    buf.extend(msg.chunk)
                elif which == "trailer":
                    trailer = msg.trailer
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

        if header is None:
            raise PumiceError("CopyFromSandbox stream ended without a header")
        result = CopyResult(
            bytes_transferred=trailer.bytes_transferred if trailer else len(buf),
            files_transferred=trailer.files_transferred if trailer else 1,
        )
        return (int(header.format), int(header.mode), bytes(buf), result)

    def workspace_snapshot(
        self,
        host_path: str | os.PathLike[str],
        *,
        branch: str = "",
        message: str = "",
        author: str = "",
        git_repo: bool = False,
    ) -> WorkspaceSnapshotResult:
        resolved = resolve_non_empty_host_path(host_path, field_name="host_path")
        try:
            resp = self._stub.SnapshotWorkspace(
                pb.SnapshotWorkspaceRequest(
                    host_path=resolved,
                    branch=branch,
                    message=message,
                    author=author,
                    git_repo=git_repo,
                ),
                timeout=self.timeout,
            )
            return WorkspaceSnapshotResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_list_branches(self) -> builtins.list[WorkspaceBranchInfo]:
        try:
            resp = self._stub.ListWorkspaceBranches(
                pb.ListWorkspaceBranchesRequest(),
                timeout=self.timeout,
            )
            return [WorkspaceBranchInfo.from_proto(b) for b in resp.branches]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_branch(self, source_branch: str, new_branch: str) -> WorkspaceBranchInfo:
        try:
            resp = self._stub.ForkWorkspaceBranch(
                pb.ForkWorkspaceBranchRequest(
                    source_branch=source_branch,
                    new_branch=new_branch,
                ),
                timeout=self.timeout,
            )
            return WorkspaceBranchInfo.from_proto(resp.branch)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_delete_branch(self, branch: str) -> str:
        try:
            resp = self._stub.DeleteWorkspaceBranch(
                pb.DeleteWorkspaceBranchRequest(branch=branch),
                timeout=self.timeout,
            )
            return str(resp.branch)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_diff(
        self,
        base_ref: str,
        target_ref: str,
        *,
        include_patch: bool = False,
        context_lines: int = 3,
    ) -> WorkspaceDiffResult:
        if context_lines < 0:
            raise ValueError(f"context_lines must be >= 0, got {context_lines}")
        try:
            resp = self._stub.DiffWorkspace(
                pb.DiffWorkspaceRequest(
                    base_ref=base_ref,
                    target_ref=target_ref,
                    include_patch=include_patch,
                    context_lines=context_lines,
                ),
                timeout=self.timeout,
            )
            return WorkspaceDiffResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_sync_to_sandbox(
        self,
        sandbox_id: str,
        branch: str,
        *,
        guest_path: str = "",
        full_sync: bool = False,
    ) -> WorkspaceSyncToResult:
        try:
            resp = self._stub.SyncWorkspaceToSandbox(
                pb.SyncWorkspaceToSandboxRequest(
                    sandbox_id=sandbox_id,
                    branch=branch,
                    guest_path=guest_path,
                    full_sync=full_sync,
                ),
                timeout=self.timeout,
            )
            return WorkspaceSyncToResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_sync_from_sandbox(
        self,
        sandbox_id: str,
        branch: str,
        *,
        guest_path: str = "",
        message: str = "",
        author: str = "",
    ) -> WorkspaceSyncFromResult:
        try:
            resp = self._stub.SyncWorkspaceFromSandbox(
                pb.SyncWorkspaceFromSandboxRequest(
                    sandbox_id=sandbox_id,
                    branch=branch,
                    guest_path=guest_path,
                    message=message,
                    author=author,
                ),
                timeout=self.timeout,
            )
            return WorkspaceSyncFromResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def workspace_merge_back(
        self,
        base_ref: str,
        target_ref: str,
        host_dir: str | os.PathLike[str],
        *,
        dry_run: bool = False,
        drift_policy: WorkspaceDriftPolicy = WorkspaceDriftPolicy.FAIL_ON_CONFLICT,
        git_mode: WorkspaceGitMergeMode = WorkspaceGitMergeMode.NONE,
        git_branch: str = "",
        git_base_rev: str = "",
        git_allow_dirty: bool = False,
        commit_message: str = "",
        author_name: str = "",
        author_email: str = "",
    ) -> WorkspaceMergeBackResult:
        resolved_dir = resolve_non_empty_host_path(host_dir, field_name="host_dir")
        if git_mode == WorkspaceGitMergeMode.NEW_BRANCH and not git_branch:
            raise ValueError("git_branch is required when git_mode is NEW_BRANCH")
        try:
            resp = self._stub.MergeBackWorkspace(
                pb.MergeBackWorkspaceRequest(
                    base_ref=base_ref,
                    target_ref=target_ref,
                    host_dir=resolved_dir,
                    dry_run=dry_run,
                    drift_policy=cast(pb.WorkspaceDriftPolicy, int(drift_policy)),
                    git_mode=cast(pb.WorkspaceGitMergeMode, int(git_mode)),
                    git_branch=git_branch,
                    git_base_rev=git_base_rev,
                    git_allow_dirty=git_allow_dirty,
                    commit_message=commit_message,
                    author_name=author_name,
                    author_email=author_email,
                ),
                timeout=self.timeout,
            )
            return WorkspaceMergeBackResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def create_disk(
        self,
        disk_id: str,
        *,
        size_bytes: int,
        label: str = "",
    ) -> DiskInfo:
        if not disk_id or not disk_id.strip():
            raise ValueError("disk_id must not be empty")
        if size_bytes <= 0:
            raise ValueError(f"size_bytes must be > 0, got {size_bytes}")
        try:
            resp = self._stub.CreateDisk(
                pb.CreateDiskRequest(
                    id=disk_id,
                    size_bytes=size_bytes,
                    label=label,
                ),
                timeout=self.timeout,
            )
            return DiskInfo.from_proto(resp.disk)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def get_disk(self, disk_id: str) -> DiskInfo:
        if not disk_id or not disk_id.strip():
            raise ValueError("disk_id must not be empty")
        try:
            resp = self._stub.GetDisk(
                pb.GetDiskRequest(disk_id=disk_id),
                timeout=self.timeout,
            )
            return DiskInfo.from_proto(resp.disk)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def list_disks(self) -> builtins.list[DiskInfo]:
        try:
            resp = self._stub.ListDisks(pb.ListDisksRequest(), timeout=self.timeout)
            return [DiskInfo.from_proto(d) for d in resp.disks]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def delete_disk(self, disk_id: str) -> None:
        if not disk_id or not disk_id.strip():
            raise ValueError("disk_id must not be empty")
        try:
            self._stub.DeleteDisk(
                pb.DeleteDiskRequest(disk_id=disk_id),
                timeout=self.timeout,
            )
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def snapshot_disk(self, disk_id: str, snapshot_id: str) -> DiskSnapshotResult:
        if not disk_id or not disk_id.strip():
            raise ValueError("disk_id must not be empty")
        if not snapshot_id or not snapshot_id.strip():
            raise ValueError("snapshot_id must not be empty")
        try:
            resp = self._stub.SnapshotDisk(
                pb.SnapshotDiskRequest(disk_id=disk_id, snapshot_id=snapshot_id),
                timeout=self.timeout,
            )
            return DiskSnapshotResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def clone_disk(
        self,
        source_disk_id: str,
        new_disk_id: str,
        *,
        source_snapshot_id: str = "",
    ) -> DiskCloneResult:
        if not source_disk_id or not source_disk_id.strip():
            raise ValueError("source_disk_id must not be empty")
        if not new_disk_id or not new_disk_id.strip():
            raise ValueError("new_disk_id must not be empty")
        if source_snapshot_id and not source_snapshot_id.strip():
            raise ValueError("source_snapshot_id must not be whitespace")
        try:
            resp = self._stub.CloneDisk(
                pb.CloneDiskRequest(
                    source_disk_id=source_disk_id,
                    source_snapshot_id=source_snapshot_id,
                    new_disk_id=new_disk_id,
                ),
                timeout=self.timeout,
            )
            return DiskCloneResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def rollback_disk(self, disk_id: str, snapshot_id: str) -> DiskRollbackResult:
        if not disk_id or not disk_id.strip():
            raise ValueError("disk_id must not be empty")
        if not snapshot_id or not snapshot_id.strip():
            raise ValueError("snapshot_id must not be empty")
        try:
            resp = self._stub.RollbackDisk(
                pb.RollbackDiskRequest(disk_id=disk_id, snapshot_id=snapshot_id),
                timeout=self.timeout,
            )
            return DiskRollbackResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def promote_cache_base(self, source_disk_id: str, cache_key: str) -> CacheBaseInfo:
        if not source_disk_id or not source_disk_id.strip():
            raise ValueError("source_disk_id must not be empty")
        if not cache_key or not cache_key.strip():
            raise ValueError("cache_key must not be empty")
        try:
            resp = self._stub.PromoteCacheBase(
                pb.PromoteCacheBaseRequest(
                    source_disk_id=source_disk_id,
                    cache_key=cache_key,
                ),
                timeout=self.timeout,
            )
            if not resp.HasField("cache"):
                raise PumiceError("PromoteCacheBase response omitted cache metadata")
            return CacheBaseInfo.from_proto(resp.cache)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def list_cache_bases(self) -> builtins.list[CacheBaseInfo]:
        try:
            resp = self._stub.ListCacheBases(
                pb.ListCacheBasesRequest(),
                timeout=self.timeout,
            )
            return [CacheBaseInfo.from_proto(c) for c in resp.caches]
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def delete_cache_base(self, cache_key: str) -> bool:
        if not cache_key or not cache_key.strip():
            raise ValueError("cache_key must not be empty")
        try:
            resp = self._stub.DeleteCacheBase(
                pb.DeleteCacheBaseRequest(cache_key=cache_key),
                timeout=self.timeout,
            )
            return bool(resp.deleted)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def update_sandbox_network(
        self,
        sandbox_id: str,
        network: NetworkConfig | None = None,
        *,
        secret_placeholders: Sequence[SecretPlaceholderConfig] | None = None,
    ) -> SandboxInfo:
        if not sandbox_id or not sandbox_id.strip():
            raise ValueError("sandbox_id must not be empty")
        network_pb = resolve_network_config(network, secret_placeholders)
        if network_pb is None:
            raise ValueError("network or secret_placeholders must be provided")
        try:
            resp = self._stub.UpdateSandboxNetwork(
                pb.UpdateSandboxNetworkRequest(
                    sandbox_id=sandbox_id,
                    network=network_pb,
                ),
                timeout=self.timeout,
            )
            return SandboxInfo.from_proto(resp.sandbox)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

    def reload_secrets(
        self,
        sandbox_id: str,
        *,
        secrets: Sequence[SecretPlaceholderConfig] | None = None,
    ) -> ReloadSecretsResult:
        if not sandbox_id or not sandbox_id.strip():
            raise ValueError("sandbox_id must not be empty")
        seen: set[str] = set()
        secret_pbs: list[pb.SecretPlaceholderConfig] = []
        for secret in secrets or ():
            if secret.name in seen:
                raise ValueError(f"duplicate secret placeholder name {secret.name!r}")
            seen.add(secret.name)
            secret_pbs.append(secret.to_proto())
        try:
            resp = self._stub.ReloadSecrets(
                pb.ReloadSecretsRequest(
                    sandbox_id=sandbox_id,
                    secrets=secret_pbs,
                ),
                timeout=self.timeout,
            )
            return ReloadSecretsResult.from_proto(resp)
        except grpc.RpcError as err:
            raise_for_rpc_error(err)

from __future__ import annotations

import os
from pathlib import Path

import pytest

from pumice import (
    AsyncPumiceClient,
    AsyncSandbox,
    NetworkConfig,
    PersistentDiskConfig,
    PumiceClient,
    PumiceError,
    Sandbox,
    SecretPlaceholderConfig,
    WorkspaceConfig,
    WorkspaceDriftPolicy,
)

LIVE_SOCKET = os.environ.get("PUMICE_LIVE_SOCKET", "")
LIVE_CHECKPOINT = os.environ.get("PUMICE_LIVE_CHECKPOINT", "")
EXPECTED_ENV_KEY = os.environ.get("PUMICE_LIVE_ENV_KEY", "")
EXPECTED_ENV_VAL = os.environ.get("PUMICE_LIVE_ENV_VAL", "")
EXPECTED_WORKDIR = os.environ.get("PUMICE_LIVE_WORKDIR", "")
EXPECTED_TOOL = os.environ.get("PUMICE_LIVE_TOOL", "")

pytestmark = pytest.mark.skipif(
    not (LIVE_SOCKET and LIVE_CHECKPOINT),
    reason="set PUMICE_LIVE_SOCKET and PUMICE_LIVE_CHECKPOINT to run live KVM SDK test",
)


def test_live_kvm_sync_oci_metadata_copy_and_rollout_pool(tmp_path: Path) -> None:
    with PumiceClient(LIVE_SOCKET) as client:
        caps = client.capabilities()
        assert caps.kvm_available is True

        with client.fork(LIVE_CHECKPOINT, name="py-sync-check") as sb:
            if EXPECTED_WORKDIR:
                pwd = sb.run(["/bin/pwd"])
                assert pwd.ok, pwd.stderr
                assert pwd.stdout.strip() == EXPECTED_WORKDIR
            if EXPECTED_ENV_KEY:
                env_res = sb.run(["/bin/sh", "-c", f'printf "%s" "${{{EXPECTED_ENV_KEY}}}"'])
                assert env_res.ok, env_res.stderr
                assert env_res.stdout == EXPECTED_ENV_VAL
            if EXPECTED_TOOL:
                tool_res = sb.run([EXPECTED_TOOL])
                assert tool_res.ok, tool_res.stderr
                assert "oci-tool-ok" in tool_res.stdout

            sb.copy_in_bytes(b"hello-from-pumice-py\n", "/tmp/sdk-test.txt")
            assert sb.copy_out_bytes("/tmp/sdk-test.txt") == b"hello-from-pumice-py\n"

            src_dir = tmp_path / "dir-in"
            (src_dir / "nested").mkdir(parents=True)
            (src_dir / "nested" / "note.txt").write_text("dir-roundtrip-ok\n", encoding="utf-8")
            (src_dir / "link.txt").symlink_to("nested/note.txt")
            sb.copy_in(src_dir, "/tmp/sdk-dir")

            dst_dir = tmp_path / "dir-out"
            sb.copy_out("/tmp/sdk-dir", dst_dir)
            assert (dst_dir / "nested" / "note.txt").read_text(
                encoding="utf-8"
            ) == "dir-roundtrip-ok\n"
            assert (dst_dir / "link.txt").is_symlink()

            rb = sb.rollback()
            assert rb.epoch_id >= 1
            check = sb.run(
                [
                    "/bin/sh",
                    "-c",
                    "test ! -e /tmp/sdk-test.txt && test ! -e /tmp/sdk-dir && echo clean",
                ]
            )
            assert check.ok, check.stderr
            assert check.stdout.strip() == "clean"

        with client.rollout_pool(LIVE_CHECKPOINT, size=2) as pool:
            def eval_task(sb: Sandbox, task_id: int) -> tuple[int, str]:
                marker = "/tmp/task-marker"
                res = sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        f"test ! -e {marker} && echo task-{task_id} > {marker} && cat {marker}",
                    ]
                )
                assert res.ok, f"task {task_id} failed: {res.stderr}"
                return task_id, res.stdout.strip()

            out = pool.map(eval_task, range(6), rollback_between=True)
            assert out == [(i, f"task-{i}") for i in range(6)]


@pytest.mark.asyncio
async def test_live_kvm_async_rollout_pool() -> None:
    async with AsyncPumiceClient(LIVE_SOCKET) as client:
        async with client.rollout_pool(LIVE_CHECKPOINT, size=3) as pool:
            async def rollout(sb: AsyncSandbox, idx: int) -> tuple[int, str]:
                res = await sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        "test ! -e /tmp/async-dirty && "
                        f"echo a-{idx} > /tmp/async-dirty && cat /tmp/async-dirty",
                    ]
                )
                assert res.ok, f"async rollout {idx} failed: {res.stderr}"
                return idx, res.stdout.strip()

            results = await pool.map(rollout, range(9), rollback_between=True)
            assert results == [(i, f"a-{i}") for i in range(9)]


def test_live_kvm_multilevel_checkpoint_tree_c0_c1_c2() -> None:
    from pumice import PreconditionError

    with PumiceClient(LIVE_SOCKET) as client:
        with client.fork(LIVE_CHECKPOINT, name="tree-sb1") as sb1:
            r1 = sb1.run(["/bin/sh", "-c", "echo layer1 > /tmp/layer1.txt && cat /tmp/layer1.txt"])
            assert r1.ok and r1.stdout.strip() == "layer1"
            c1 = sb1.checkpoint(name="live-c1")
            assert c1.parent_checkpoint_id == LIVE_CHECKPOINT
            assert c1.depth >= 1

            r1b = sb1.run(["/bin/sh", "-c", "echo post-c1 > /tmp/post_c1.txt"])
            assert r1b.ok
            sb1.rollback()
            check_sb1 = sb1.run(
                [
                    "/bin/sh",
                    "-c",
                    "test ! -e /tmp/layer1.txt && test ! -e /tmp/post_c1.txt && echo c0-clean",
                ]
            )
            assert check_sb1.ok and check_sb1.stdout.strip() == "c0-clean"

        with client.fork(c1.id, name="tree-sb2") as sb2:
            r2 = sb2.run(
                [
                    "/bin/sh",
                    "-c",
                    "cat /tmp/layer1.txt && echo layer2 > /tmp/layer2.txt && cat /tmp/layer2.txt",
                ]
            )
            assert r2.ok and r2.stdout.splitlines() == ["layer1", "layer2"]
            c2 = sb2.checkpoint(name="live-c2")
            assert c2.parent_checkpoint_id == c1.id
            assert c2.depth == c1.depth + 1

            with pytest.raises(PreconditionError):
                client.remove_checkpoint(c1.id)
            with pytest.raises(PreconditionError):
                client.remove_checkpoint(c1.id, recursive=True)

            sb2.rollback()
            check_sb2 = sb2.run(
                [
                    "/bin/sh",
                    "-c",
                    "cat /tmp/layer1.txt && test ! -e /tmp/layer2.txt && echo c1-clean",
                ]
            )
            assert check_sb2.ok and check_sb2.stdout.splitlines() == ["layer1", "c1-clean"]

        with client.fork(c2.id, name="tree-sb3") as sb3:
            r3 = sb3.run(
                [
                    "/bin/sh",
                    "-c",
                    "cat /tmp/layer1.txt && cat /tmp/layer2.txt && echo layer3 > /tmp/layer3.txt",
                ]
            )
            assert r3.ok and r3.stdout.splitlines() == ["layer1", "layer2"]

            subtree = client.checkpoint_tree(ancestor_checkpoint_id=c1.id)
            assert len(subtree) == 1
            assert subtree[0].id == c1.id
            assert subtree[0].checkpoint.child_count == 1
            assert subtree[0].checkpoint.descendant_ref_count == 1
            assert len(subtree[0].children) == 1
            assert subtree[0].children[0].id == c2.id
            assert subtree[0].children[0].checkpoint.ref_count == 1

            sb3.rollback()
            check_sb3 = sb3.run(
                [
                    "/bin/sh",
                    "-c",
                    "cat /tmp/layer1.txt && cat /tmp/layer2.txt && "
                    "test ! -e /tmp/layer3.txt && echo c2-clean",
                ]
            )
            assert check_sb3.ok and check_sb3.stdout.splitlines() == [
                "layer1",
                "layer2",
                "c2-clean",
            ]

        with pytest.raises(PreconditionError):
            client.remove_checkpoint(c1.id)
        removed = client.remove_checkpoint(c1.id, recursive=True)
        assert removed == [c2.id, c1.id]


def test_live_kvm_path_b_network_secrets_and_workspace(tmp_path: Path) -> None:
    import uuid

    host_secret = "sk-live-zero-trust-never-in-guest"
    secret_file = tmp_path / "live_api_secret.txt"
    secret_file.write_text(host_secret, encoding="utf-8")
    secret_file.chmod(0o600)

    suffix = uuid.uuid4().hex[:8]
    base_branch = f"live-base-{suffix}"
    agent_branch = f"live-agent-{suffix}"

    repo_dir = tmp_path / "live-ws-repo"
    repo_dir.mkdir()
    (repo_dir / "hello.txt").write_text("from-host\n", encoding="utf-8")

    with PumiceClient(LIVE_SOCKET) as client:
        snap = client.workspace_snapshot(repo_dir, branch=base_branch, message="init")
        assert snap.file_count == 1
        client.workspace_branch(base_branch, agent_branch)
        try:
            with client.fork(
                LIVE_CHECKPOINT,
                name=f"py-path-b-live-{suffix}",
                network=NetworkConfig(enabled=True, allowed_hosts=["example.com:443"]),
                secret_placeholders=[
                    SecretPlaceholderConfig(
                        name="API_SECRET",
                        allowed_hosts=["example.com"],
                        host_file_path=str(secret_file),
                    )
                ],
                workspace=WorkspaceConfig(branch=agent_branch, mount_path="/workspace"),
            ) as sb:
                assert sb.network is not None and sb.network.enabled is True
                placeholder = sb.secret_placeholders["API_SECRET"]
                assert placeholder != host_secret

                env_check = sb.run(["/bin/sh", "-c", 'printf "%s" "$API_SECRET"'])
                assert env_check.ok and env_check.stdout == placeholder
                assert host_secret not in env_check.stdout

                edit = sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        "cat /workspace/hello.txt && echo from-guest > /workspace/out.txt",
                    ]
                )
                assert edit.ok and edit.stdout.strip() == "from-host"

                pull = sb.workspace_pull(agent_branch, guest_path="/workspace", message="guest-out")
                assert pull.file_count == 2

                push = sb.workspace_push(base_branch, guest_path="/workspace")
                assert push.branch == base_branch

            diff = client.workspace_diff(base_branch, agent_branch, include_patch=True)
            assert diff.stats.added == 1
            assert "out.txt" in diff.unified_patch

            merged = client.workspace_merge_back(
                base_branch,
                agent_branch,
                repo_dir,
                drift_policy=WorkspaceDriftPolicy.FAIL_ON_CONFLICT,
            )
            assert merged.applied is True
            assert (repo_dir / "out.txt").read_text(encoding="utf-8") == "from-guest\n"
        finally:
            for branch in (agent_branch, base_branch):
                try:
                    client.workspace_delete_branch(branch)
                except Exception:
                    pass


def test_live_kvm_persistent_disk_lifecycle() -> None:
    import uuid

    import grpc

    suffix = uuid.uuid4().hex[:8]
    disk_id = f"live-disk-{suffix}"

    with PumiceClient(LIVE_SOCKET) as client:
        try:
            disk = client.create_disk(
                disk_id, size_bytes=64 * 1024 * 1024, label="live-kvm-test"
            )
        except PumiceError as err:
            if err.code == grpc.StatusCode.UNIMPLEMENTED:
                pytest.skip("live pumiced does not implement Disk RPCs")
            raise
        assert disk.id == disk_id

        try:
            disk_cfg = PersistentDiskConfig(disk_id=disk_id, mount_path="/mnt/persist")
            with client.create(name=f"disk-sb1-{suffix}", disk=disk_cfg) as sb1:
                assert sb1.disk is not None and sb1.disk.disk_id == disk_id
                w = sb1.run(
                    ["/bin/sh", "-c", "echo v1-persistent > /mnt/persist/state.txt"]
                )
                assert w.ok, w.stderr

            snap = client.snapshot_disk(disk_id, "snap-v1")
            assert snap.snapshot_id == "snap-v1"

            with client.create(name=f"disk-sb2-{suffix}", disk=disk_cfg) as sb2:
                r = sb2.run(
                    [
                        "/bin/sh",
                        "-c",
                        "cat /mnt/persist/state.txt && "
                        "echo v2-dirty > /mnt/persist/state.txt && "
                        "echo extra > /mnt/persist/extra.txt",
                    ]
                )
                assert r.ok, r.stderr
                assert r.stdout.strip() == "v1-persistent"

            client.rollback_disk(disk_id, "snap-v1")
            with client.create(name=f"disk-sb3-{suffix}", disk=disk_cfg) as sb3:
                check = sb3.run(
                    [
                        "/bin/sh",
                        "-c",
                        "cat /mnt/persist/state.txt && "
                        "test ! -e /mnt/persist/extra.txt && echo rolled-back",
                    ]
                )
                assert check.ok, check.stderr
                assert check.stdout.splitlines() == ["v1-persistent", "rolled-back"]
        finally:
            try:
                client.delete_disk(disk_id)
            except Exception:
                pass


def test_live_kvm_interactive_pty_and_resize() -> None:
    with PumiceClient(LIVE_SOCKET) as client:
        caps = client.capabilities()
        if not caps.capabilities.interactive_pty:
            pytest.skip("live pumiced does not advertise interactive_pty capability")

        with client.fork(LIVE_CHECKPOINT, name="py-pty-live") as sb:
            with sb.open_pty(["/bin/sh"], cols=80, rows=24) as pty:
                pty.write("stty size\n")
                seen = bytearray()
                resized = False
                for ev in pty.events():
                    if ev.stdout:
                        seen.extend(ev.stdout)
                        text = seen.decode("utf-8", errors="replace")
                        if not resized and "24 80" in text:
                            resized = True
                            pty.resize(100, 35)
                            pty.write("stty size\nexit\n")
                    if ev.exit is not None:
                        assert ev.exit.exit_code == 0
                        break

                output = seen.decode("utf-8", errors="replace")
                assert "24 80" in output
                assert "35 100" in output


def test_live_kvm_named_persistent_pty_session() -> None:
    import time

    import grpc

    with PumiceClient(LIVE_SOCKET) as client:
        caps = client.capabilities()

        with client.fork(LIVE_CHECKPOINT, name="py-named-pty-live") as sb:
            try:
                initial_sessions = sb.list_pty_sessions()
            except PumiceError as err:
                if err.code == grpc.StatusCode.UNIMPLEMENTED:
                    pytest.skip("live pumiced does not implement ListPtySessions")
                raise
            assert caps.capabilities.interactive_pty is True
            assert initial_sessions == []

            with sb.open_pty(
                ["/bin/sh"],
                cols=80,
                rows=24,
                session_id="py-dev",
                detach_on_disconnect=True,
            ) as pty:
                pty.write("export PY_PERSIST=ok77; echo PY_BEFORE_DETACH\n")
                seen = bytearray()
                for ev in pty.events():
                    if ev.stdout:
                        seen.extend(ev.stdout)
                        text = seen.decode("utf-8", errors="replace")
                        if "\nPY_BEFORE_DETACH" in text or "\rPY_BEFORE_DETACH" in text:
                            break

            detached = None
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                sessions = sb.list_pty_sessions()
                if len(sessions) == 1 and sessions[0].alive and not sessions[0].attached:
                    detached = sessions[0]
                    break
                time.sleep(0.02)

            assert detached is not None, (
                f"named PTY session did not transition to Detached: {sb.list_pty_sessions()}"
            )
            assert detached.session_id == "py-dev"
            assert detached.sandbox_id == sb.id
            assert detached.cols == 80
            assert detached.rows == 24
            assert detached.buffered_bytes > 0
            assert detached.exit_code is None

            with sb.attach_pty("py-dev") as attached_pty:
                replayed = bytearray()
                checked_env = False
                exit_code: int | None = None
                for ev in attached_pty.events():
                    if ev.stdout:
                        replayed.extend(ev.stdout)
                        text = replayed.decode("utf-8", errors="replace")
                        if not checked_env and "PY_BEFORE_DETACH" in text:
                            checked_env = True
                            attached_pty.write('echo "$PY_PERSIST"; exit 0\n')
                    if ev.exit is not None:
                        exit_code = ev.exit.exit_code

                assert exit_code == 0
                full_output = replayed.decode("utf-8", errors="replace")
                assert "PY_BEFORE_DETACH" in full_output
                assert "ok77" in full_output

            assert sb.close_pty_session("py-dev") is True
            assert sb.list_pty_sessions() == []


def test_live_kvm_update_network_and_reload_secrets_with_active_pty(tmp_path: Path) -> None:
    import grpc

    secret_file = tmp_path / "live_hot_secret.txt"
    secret_file.write_text("sk-live-hot-v1-never-in-guest\n", encoding="utf-8")
    secret_file.chmod(0o600)

    with PumiceClient(LIVE_SOCKET) as client:
        with client.fork(
            LIVE_CHECKPOINT,
            name="py-hot-net-live",
            network=NetworkConfig(enabled=True, allowed_hosts=["example.com:443"]),
            secret_placeholders=[
                SecretPlaceholderConfig(
                    name="HOT_API_KEY",
                    allowed_hosts=["example.com"],
                    host_file_path=str(secret_file),
                )
            ],
        ) as sb:
            orig_ph = sb.secret_placeholders["HOT_API_KEY"]
            assert orig_ph != "sk-live-hot-v1-never-in-guest"

            with sb.open_pty(
                ["/bin/sh"],
                cols=80,
                rows=24,
                session_id="live-hot-pty",
                detach_on_disconnect=True,
            ) as pty:
                pty.write("export LIVE_PTY_MARKER=alive_before; echo READY_PTY\n")
                seen = bytearray()
                for ev in pty.events():
                    if ev.stdout:
                        seen.extend(ev.stdout)
                        if b"READY_PTY" in seen:
                            break

                try:
                    updated = sb.update_sandbox_network(
                        NetworkConfig(
                            enabled=True,
                            allowed_hosts=["example.com:443", "api.openai.com:443"],
                        ),
                        secret_placeholders=[
                            SecretPlaceholderConfig(
                                name="HOT_API_KEY",
                                allowed_hosts=["example.com", "api.openai.com"],
                                host_file_path=str(secret_file),
                            )
                        ],
                    )
                except PumiceError as err:
                    if err.code == grpc.StatusCode.UNIMPLEMENTED:
                        pytest.skip("live pumiced does not implement UpdateSandboxNetwork")
                    raise

                assert updated.network is not None
                assert updated.network.allowed_hosts == (
                    "example.com:443",
                    "api.openai.com:443",
                )
                assert sb.secret_placeholders["HOT_API_KEY"] == orig_ph

                secret_file.write_text("sk-live-hot-v2-rotated\n", encoding="utf-8")
                rel = sb.reload_secrets()
                assert rel.reloaded_secret_names == ("HOT_API_KEY",)
                assert sb.secret_placeholders["HOT_API_KEY"] == orig_ph

                pty.write('echo "$LIVE_PTY_MARKER:$HOT_API_KEY"; exit 0\n')
                res = pty.read_until_exit()
                assert res.ok, res.stderr
                assert f"alive_before:{orig_ph}" in res.stdout
                assert "sk-live-hot-v1" not in res.stdout
                assert "sk-live-hot-v2" not in res.stdout

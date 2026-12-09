# `pumice`

`pumice` is the synchronous and asynchronous Python gRPC SDK for `pumiced`, the Pumice microVM fork and rollback engine.

## Installation

Requires Python `>= 3.11` and a running `pumiced` daemon (or a `pumice-hub` instance when using `FleetClient`):

```bash
pip install pumice
```

Install an editable package from a local checkout:

```bash
cd sdk/python
uv pip install -e ".[dev]"
```

## Synchronous quick start for SWE-bench and RL rollouts

Fork a pool of sandboxes from a warm `C0` checkpoint and roll each sibling back in place (`<1 ms`) between patches:

```python
from pumice import PumiceClient

with PumiceClient() as client:
    # Fork from a warm C0 baseline (e.g. captured via `pumice image import <oci> --warm`)
    with client.rollout_pool(checkpoint_id="cp-...", size=8) as pool:
        def evaluate(sb, patch_bytes: bytes) -> bool:
            sb.copy_in_bytes(patch_bytes, "/testbed/patch.diff")
            sb.run(["git", "apply", "/testbed/patch.diff"])
            res = sb.run(["pytest", "-q"])
            return res.ok

        # Each sibling is rolled back in place (<1 ms VMM rollback) between patches
        passed = pool.map(evaluate, patches, rollback_between=True)
```

## Asynchronous quick start

Use `AsyncPumiceClient` to drive concurrent rollouts from an `asyncio` loop:

```python
import asyncio
from pumice import AsyncPumiceClient

async def main() -> None:
    async with AsyncPumiceClient() as client:
        async with client.rollout_pool("cp-...", size=16) as pool:
            async def rollout(sb, prompt_id: int) -> str:
                res = await sb.run(["/bin/echo", f"rollout-{prompt_id}"])
                return res.stdout.strip()

            outputs = await pool.map(rollout, range(64))
            print(len(outputs))

asyncio.run(main())
```

## TLS MITM proxy, persistent CoW disks, and interactive PTY

Attach a persistent CoW disk, inject host credentials through the TLS MITM proxy without exposing secrets to the guest, and open or reattach interactive PTY sessions:

```python
from pumice import (
    NetworkConfig,
    PersistentDiskConfig,
    ProxyUpstreamTlsMode,
    PumiceClient,
    SecretPlaceholderConfig,
)

with PumiceClient() as client:
    # 1. Persistent CoW disk CRUD + snapshot/clone/rollback
    disk = client.create_disk("build-cache", size_bytes=512 * 1024 * 1024, label="cache")

    # 2. HTTPS upstream TLS / opt-in MITM secret injection + disk attachment
    net = NetworkConfig(
        enabled=True,
        allowed_hosts=["api.openai.com:443"],
        upstream_tls_mode=ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
        enable_mitm=True,
        mitm_hosts=["api.openai.com"],
    )
    with client.fork(
        "cp-...",
        network=net,
        secret_placeholders=[
            SecretPlaceholderConfig(
                name="OPENAI_API_KEY",
                allowed_hosts=["api.openai.com"],
                host_env_var="HOST_OPENAI_KEY",
            )
        ],
        disk=PersistentDiskConfig(disk_id=disk.id, mount_path="/mnt/persist"),
    ) as sb:
        # 3. Interactive PTY session with resize & streaming events
        with sb.open_pty(["/bin/sh"], cols=100, rows=32) as pty:
            pty.write("stty size\n")
            pty.resize(120, 40)
            pty.write("stty size\nexit\n")
            pty.send_eof()
            res = pty.read_until_exit()
            print(res.stdout)

        # 4. Named persistent PTY session: detach -> list -> reattach (scrollback replay) -> close
        with sb.open_pty(
            ["/bin/sh"],
            session_id="dev",
            detach_on_disconnect=True,
        ) as pty:
            pty.write("export MY_VAR=ok; echo BEFORE_DETACH\n")
            for ev in pty.events():
                if ev.stdout and b"\nBEFORE_DETACH" in ev.stdout:
                    break
        sessions = sb.list_pty_sessions()
        with sb.attach_pty("dev", replay_bytes=4096) as attached:
            attached.write('echo "$MY_VAR"; exit 0\n')
            print(attached.read_until_exit().stdout)
        sb.close_pty_session("dev")

    client.snapshot_disk(disk.id, "clean")
    client.rollback_disk(disk.id, "clean")
    client.delete_disk(disk.id)
```

## Multi-host fleet with `FleetClient` and `AsyncFleetClient`

Connect to a [`pumice-hub` control plane](../../docs/fleet-self-hosted.md) configured with `PUMICE_HUB_URL` and `PUMICE_HUB_TOKEN` to lease sandboxes across multiple KVM hosts via direct lease tokens or the hub reverse proxy fallback:

```python
from pumice import FleetClient

with FleetClient() as fleet:
    with fleet.create_lease(repo="org/repo", arch="x86_64") as lease:
        lease.upload_file("/tmp/check.txt", "hello")
        res = lease.run(["/bin/cat", "/tmp/check.txt"])
        assert res.ok
        lease.rollback()
```

## Development and references

Regenerate protobuf stubs from the repository root:

```bash
sdk/python/scripts/gen_proto.sh
```

See [the end-to-end examples](../../examples/README.md) for runnable rollout, CAS branching, and SWE-bench scripts, and [the root Pumice README](../../README.md) for CLI and daemon setup.

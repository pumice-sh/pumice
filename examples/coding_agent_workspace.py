"""Coding-agent isolated workspace + zero-trust proxy example using the `pumice` Python SDK.

Demonstrates Layer B extensions (ADR-0001, ADR-0003, ADR-0004):
1. Snapshotting a host Git repository into `pumice-cas` and creating a zero-copy agent branch.
2. Forking a sandbox with default-deny egress (`NetworkConfig`), host-side secret placeholder
   injection (`SecretPlaceholderConfig`), and CAS workspace attachment (`WorkspaceConfig`).
3. Pulling guest edits back into CAS, computing a structured diff + unified patch, and performing
   a drift-checked merge-back onto an isolated Git review branch.

Usage:
    HOST_OPENAI_KEY=sk-demo python examples/coding_agent_workspace.py \
        --checkpoint <C0_ID> --repo /path/to/git/repo
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import uuid
from pathlib import Path


def _ensure_sdk_on_path() -> None:
    sdk_src = Path(__file__).resolve().parent.parent / "sdk" / "python" / "src"
    if sdk_src.is_dir() and str(sdk_src) not in sys.path:
        sys.path.insert(0, str(sdk_src))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--socket",
        default=os.environ.get("PUMICE_SOCKET", ""),
        help="Path to pumiced Unix socket (defaults to PUMICE_SOCKET / XDG_RUNTIME_DIR)",
    )
    parser.add_argument(
        "--checkpoint",
        default=os.environ.get("PUMICE_CHECKPOINT", ""),
        required=not bool(os.environ.get("PUMICE_CHECKPOINT")),
        help="Warm C0 checkpoint ID",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        required=True,
        help="Path to host Git repository to snapshot and merge back into",
    )
    parser.add_argument(
        "--git-branch",
        default="pumice/agent-proposal",
        help="Target Git branch created by drift-checked merge-back",
    )
    parser.add_argument(
        "--enable-mitm",
        action="store_true",
        help="Enable Wave 3 opt-in TLS MITM secret injection for api.openai.com",
    )
    parser.add_argument(
        "--disk-id",
        default="",
        help="Optional existing persistent disk ID to attach at /mnt/persist",
    )
    return parser.parse_args()


def main() -> int:
    _ensure_sdk_on_path()
    from pumice import (
        NetworkConfig,
        PersistentDiskConfig,
        ProxyUpstreamTlsMode,
        PumiceClient,
        SecretPlaceholderConfig,
        WorkspaceConfig,
        WorkspaceDriftPolicy,
        WorkspaceGitMergeMode,
    )

    args = parse_args()
    repo_dir = args.repo.resolve()
    socket_path = args.socket or None
    run_id = uuid.uuid4().hex[:8]
    base_branch = f"base-{run_id}"
    agent_branch = f"agent-work-{run_id}"

    temp_secret_file: Path | None = None
    if os.environ.get("HOST_OPENAI_KEY"):
        secret = SecretPlaceholderConfig(
            name="OPENAI_API_KEY",
            allowed_hosts=["api.openai.com"],
            host_env_var="HOST_OPENAI_KEY",
        )
    else:
        fd, raw_path = tempfile.mkstemp(prefix="pumice-example-secret-", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("sk-host-only-example-key")
        temp_secret_file = Path(raw_path)
        temp_secret_file.chmod(0o600)
        secret = SecretPlaceholderConfig(
            name="OPENAI_API_KEY",
            allowed_hosts=["api.openai.com"],
            host_file_path=str(temp_secret_file),
        )

    try:
        with PumiceClient(socket_path) as client:
            snap = client.workspace_snapshot(
                repo_dir,
                branch=base_branch,
                message="initial repo snapshot",
                git_repo=True,
            )
            print(
                f"Snapshotted {snap.file_count} files ({snap.total_bytes} bytes) "
                f"onto '{base_branch}' (git_branch={snap.git_branch or 'n/a'})"
            )
            client.workspace_branch(base_branch, agent_branch)

            try:
                network = NetworkConfig(
                    enabled=True,
                    allowed_hosts=["api.openai.com:443"],
                    upstream_tls_mode=ProxyUpstreamTlsMode.ALL_ALLOWLISTED,
                    enable_mitm=args.enable_mitm,
                    mitm_hosts=["api.openai.com"] if args.enable_mitm else (),
                )
                workspace = WorkspaceConfig(branch=agent_branch, mount_path="/workspace")
                disk = (
                    PersistentDiskConfig(disk_id=args.disk_id, mount_path="/mnt/persist")
                    if args.disk_id
                    else None
                )

                with client.fork(
                    args.checkpoint,
                    name="coding-agent",
                    network=network,
                    secret_placeholders=[secret],
                    workspace=workspace,
                    disk=disk,
                ) as sb:
                    print(f"Sandbox {sb.id} proxy={sb.network.proxy_url if sb.network else 'none'}")
                    if sb.network and sb.network.mitm_enabled:
                        print(f"MITM CA guest path: {sb.network.mitm_ca_guest_path}")
                    if sb.disk:
                        print(f"Attached persistent disk {sb.disk.disk_id} at {sb.disk.mount_path}")
                    print(f"Guest sees opaque placeholder only: {sb.secret_placeholders}")

                    edit = sb.run(
                        [
                            "/bin/sh",
                            "-c",
                            "echo '# generated by pumice coding agent' > /workspace/AGENT_NOTE.md",
                        ]
                    )
                    if not edit.ok:
                        raise RuntimeError(f"agent command failed: {edit.stderr}")

                    pull = sb.workspace_pull(
                        agent_branch, guest_path="/workspace", message="add note"
                    )
                    print(f"Pulled workspace: {pull.file_count} files")

                diff = client.workspace_diff(base_branch, agent_branch, include_patch=True)
                print(
                    f"Diff stats: +{diff.stats.added} -{diff.stats.deleted} "
                    f"~{diff.stats.modified}\n{diff.unified_patch}"
                )

                dry = client.workspace_merge_back(
                    base_branch,
                    agent_branch,
                    repo_dir,
                    dry_run=True,
                    drift_policy=WorkspaceDriftPolicy.FAIL_ON_CONFLICT,
                )
                print(f"Dry-run merge-back conflicts={len(dry.conflicting_drift)}")

                merged = client.workspace_merge_back(
                    base_branch,
                    agent_branch,
                    repo_dir,
                    drift_policy=WorkspaceDriftPolicy.FAIL_ON_CONFLICT,
                    git_mode=WorkspaceGitMergeMode.NEW_BRANCH,
                    git_branch=args.git_branch,
                    commit_message="Apply Pumice coding-agent proposal",
                )
                print(
                    f"Merged back: applied={merged.applied}, git_branch={merged.git_branch}, "
                    f"commit={merged.git_commit_oid}"
                )
            finally:
                for branch in (agent_branch, base_branch):
                    try:
                        client.workspace_delete_branch(branch)
                    except Exception:
                        pass
    finally:
        if temp_secret_file is not None:
            temp_secret_file.unlink(missing_ok=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

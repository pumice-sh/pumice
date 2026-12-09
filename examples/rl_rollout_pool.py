"""RL / SWE-bench rollout pool example using the `pumice` Python SDK.

Demonstrates:
1. Forking a pool of warm sibling microVMs from a `C0` checkpoint (`RolloutPool`).
2. Running parallel evaluations across siblings with `<1 ms` in-place rollback between tasks.
3. Capturing a child checkpoint (`C1`), inspecting `checkpoint_tree`, and cleaning up recursively.

Usage:
    python examples/rl_rollout_pool.py --checkpoint <C0_ID> [--pool-size 4] [--tasks 12]
"""

from __future__ import annotations

import argparse
import os
import sys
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
        help="Warm C0 checkpoint ID (e.g. from `pumice image import <oci> --warm`)",
    )
    parser.add_argument("--pool-size", type=int, default=4, help="Number of sibling sandboxes")
    parser.add_argument("--tasks", type=int, default=12, help="Total rollout tasks to evaluate")
    return parser.parse_args()


def main() -> int:
    _ensure_sdk_on_path()
    from pumice import PreconditionError, PumiceClient

    args = parse_args()
    socket_path = args.socket or None

    with PumiceClient(socket_path) as client:
        caps = client.capabilities()
        print(
            f"Connected to pumiced {caps.daemon_version} "
            f"(arch={caps.host_arch}, kvm={caps.kvm_available})"
        )

        with client.rollout_pool(args.checkpoint, size=args.pool_size) as pool:
            def evaluate_candidate(sb, task_id: int) -> tuple[int, str]:
                res = sb.run(
                    [
                        "/bin/sh",
                        "-c",
                        (
                            "test ! -e /tmp/candidate.txt && "
                            f"echo task-{task_id} > /tmp/candidate.txt && "
                            "cat /tmp/candidate.txt"
                        ),
                    ]
                )
                if not res.ok:
                    raise RuntimeError(f"candidate {task_id} failed: {res.stderr}")
                return task_id, res.stdout.strip()

            results = pool.map(evaluate_candidate, range(args.tasks), rollback_between=True)
            print(f"Evaluated {len(results)} tasks across {args.pool_size} rolled-back siblings:")
            for task_id, output in results[:4]:
                print(f"  task {task_id}: {output}")

        with client.fork(args.checkpoint, name="tree-parent") as sb_parent:
            prep = sb_parent.run(["/bin/sh", "-c", "echo shared-deps > /tmp/c1-layer.txt"])
            if not prep.ok:
                raise RuntimeError(prep.stderr)
            c1 = sb_parent.checkpoint(name="c1-branch")

        with client.fork(c1.id, name="tree-leaf") as sb_leaf:
            leaf = sb_leaf.run(["/bin/cat", "/tmp/c1-layer.txt"])
            if not leaf.ok:
                raise RuntimeError(f"leaf command failed: {leaf.stderr}")
            print(f"Leaf forked from C1 ({c1.id}) read: {leaf.stdout.strip()}")

        tree = client.checkpoint_tree(ancestor_checkpoint_id=args.checkpoint)
        print(f"Checkpoint subtree roots under {args.checkpoint}: {len(tree)}")

        try:
            removed = client.remove_checkpoint(c1.id, recursive=True)
            print(f"Removed checkpoints: {removed}")
        except PreconditionError as err:
            print(f"Skipped C1 cleanup (still referenced): {err}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

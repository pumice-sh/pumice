"""Parallel SWE-bench-style coding-agent evaluation loop using the `pumice` Python SDK.

Demonstrates:
1. Snapshotting a repository into `pumice-cas` (`workspace_snapshot`) and branching per
   candidate patch (`workspace_branch`).
2. Running candidate patch evaluation in parallel across warm sibling microVMs with
   `RolloutPool` and `<1 ms` in-place VMM rollbacks between candidates (`rollback_between=True`).
3. Syncing workspace trees into `/workspace` (`workspace_push`), applying candidate patches,
   running the test suite, pulling edits back to CAS (`workspace_pull`), and inspecting
   structured diffs (`workspace_diff`).
4. Optionally scraping `pumiced --metrics-addr` (`/metrics`) before and after evaluation to
   summarize Prometheus fork/rollback/spare-pool counters.

Usage:
    # Self-contained demo repository + synthetic candidate patches:
    python examples/swe_bench_eval_loop.py --checkpoint <C0_ID>

    # Real Git repository + patch files + Prometheus metrics summary:
    python examples/swe_bench_eval_loop.py \
        --checkpoint <C0_ID> \
        --repo /path/to/repo \
        --patch ./cand-1.diff --patch ./cand-2.diff \
        --test-cmd "pytest -q" \
        --metrics-addr 127.0.0.1:9100
"""

from __future__ import annotations

import argparse
import http.client
import os
import re
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pumice import PumiceClient, Sandbox


@dataclass(frozen=True, slots=True)
class CandidatePatch:
    candidate_id: str
    description: str
    patch: str


@dataclass(frozen=True, slots=True)
class CandidateEvalResult:
    candidate_id: str
    description: str
    branch: str
    apply_ok: bool
    passed: bool
    exit_code: int
    duration_ms: int
    files_changed: int
    added: int
    deleted: int
    modified: int
    unified_patch: str
    output_tail: str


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
    parser.add_argument(
        "--repo",
        type=Path,
        default=None,
        help="Optional host repository path; uses a self-contained demo repo when omitted",
    )
    parser.add_argument(
        "--patch",
        dest="patches",
        type=Path,
        action="append",
        default=[],
        help="Path to a unified diff patch file (repeatable)",
    )
    parser.add_argument(
        "--patches-dir",
        type=Path,
        default=None,
        help="Optional directory of *.patch / *.diff candidate files",
    )
    parser.add_argument(
        "--pool-size",
        type=int,
        default=4,
        help="Number of warm sibling sandboxes in RolloutPool (default: 4)",
    )
    parser.add_argument(
        "--test-cmd",
        default="",
        help="Shell command executed inside /workspace to evaluate each candidate",
    )
    parser.add_argument(
        "--apply-cmd",
        default=(
            "if command -v git >/dev/null 2>&1 && [ -d .git ]; then "
            "git apply /tmp/candidate.patch; "
            "else patch -p1 < /tmp/candidate.patch; fi"
        ),
        help="Shell command inside /workspace to apply /tmp/candidate.patch",
    )
    parser.add_argument(
        "--metrics-addr",
        default=os.environ.get("PUMICE_METRICS_ADDR", ""),
        help="Optional pumiced --metrics-addr (e.g. 127.0.0.1:9100) to summarize /metrics",
    )
    parser.add_argument(
        "--keep-branches",
        action="store_true",
        help="Keep temporary CAS branches after printing the summary",
    )
    args = parser.parse_args()
    if args.pool_size < 1:
        parser.error(f"--pool-size must be >= 1, got {args.pool_size}")
    return args


def create_demo_repo(root: Path) -> tuple[Path, list[CandidatePatch], str]:
    repo = root / "demo-swebench-repo"
    repo.mkdir(parents=True, exist_ok=True)

    (repo / "clamp.sh").write_text(
        "#!/bin/sh\n"
        "# Returns value clamped to [lo, hi]. Bug: upper bound uses '<' instead of '>'.\n"
        "val=\"$1\"\n"
        "lo=\"$2\"\n"
        "hi=\"$3\"\n"
        "if [ \"$val\" -lt \"$lo\" ]; then\n"
        "  echo \"$lo\"\n"
        "elif [ \"$val\" -lt \"$hi\" ]; then\n"
        "  echo \"$hi\"\n"
        "else\n"
        "  echo \"$val\"\n"
        "fi\n",
        encoding="utf-8",
    )
    (repo / "test_clamp.sh").write_text(
        "#!/bin/sh\n"
        "set -eu\n"
        "assert_eq() {\n"
        "  got=$(sh ./clamp.sh \"$1\" \"$2\" \"$3\")\n"
        "  if [ \"$got\" != \"$4\" ]; then\n"
        "    echo \"FAIL clamp($1,$2,$3): got=$got expected=$4\" >&2\n"
        "    exit 1\n"
        "  fi\n"
        "}\n"
        "assert_eq 5 0 10 5\n"
        "assert_eq -3 0 10 0\n"
        "assert_eq 25 0 10 10\n"
        "assert_eq 10 0 10 10\n"
        "echo \"ALL_TESTS_PASSED\"\n",
        encoding="utf-8",
    )
    os.chmod(repo / "clamp.sh", 0o755)
    os.chmod(repo / "test_clamp.sh", 0o755)

    candidates = [
        CandidatePatch(
            candidate_id="cand-01-wrong-gt",
            description="Only fixes lower bound, leaves upper bound broken",
            patch=(
                "--- a/clamp.sh\n"
                "+++ b/clamp.sh\n"
                "@@ -6,7 +6,7 @@\n"
                " if [ \"$val\" -lt \"$lo\" ]; then\n"
                "   echo \"$lo\"\n"
                "-elif [ \"$val\" -lt \"$hi\" ]; then\n"
                "+elif [ \"$val\" -le \"$hi\" ]; then\n"
                "   echo \"$hi\"\n"
                " else\n"
                "   echo \"$val\"\n"
                " fi\n"
            ),
        ),
        CandidatePatch(
            candidate_id="cand-02-correct",
            description="Fixes upper-bound comparison to -gt",
            patch=(
                "--- a/clamp.sh\n"
                "+++ b/clamp.sh\n"
                "@@ -6,7 +6,7 @@\n"
                " if [ \"$val\" -lt \"$lo\" ]; then\n"
                "   echo \"$lo\"\n"
                "-elif [ \"$val\" -lt \"$hi\" ]; then\n"
                "+elif [ \"$val\" -gt \"$hi\" ]; then\n"
                "   echo \"$hi\"\n"
                " else\n"
                "   echo \"$val\"\n"
                " fi\n"
            ),
        ),
        CandidatePatch(
            candidate_id="cand-03-invert-bounds",
            description="Returns lo instead of hi on upper overflow",
            patch=(
                "--- a/clamp.sh\n"
                "+++ b/clamp.sh\n"
                "@@ -6,7 +6,7 @@\n"
                " if [ \"$val\" -lt \"$lo\" ]; then\n"
                "   echo \"$lo\"\n"
                "-elif [ \"$val\" -lt \"$hi\" ]; then\n"
                "-  echo \"$hi\"\n"
                "+elif [ \"$val\" -gt \"$hi\" ]; then\n"
                "+  echo \"$lo\"\n"
                " else\n"
                "   echo \"$val\"\n"
                " fi\n"
            ),
        ),
        CandidatePatch(
            candidate_id="cand-04-bad-hunk",
            description="Stale hunk context that fails to apply cleanly",
            patch=(
                "--- a/clamp.sh\n"
                "+++ b/clamp.sh\n"
                "@@ -1,3 +1,3 @@\n"
                " #!/bin/sh\n"
                "-# non-matching context line\n"
                "+# replaced\n"
                " val=\"$1\"\n"
            ),
        ),
    ]
    return repo, candidates, "sh ./test_clamp.sh"


def _sanitize_branch_slug(raw: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", raw).strip("-_")
    if not slug:
        slug = "patch"
    return slug[:max_len].rstrip("-_") or "patch"


def load_patch_files(args: argparse.Namespace) -> list[CandidatePatch]:
    patch_paths: list[Path] = list(args.patches)
    if args.patches_dir is not None:
        if not args.patches_dir.is_dir():
            raise ValueError(f"--patches-dir does not exist: {args.patches_dir}")
        for pattern in ("*.patch", "*.diff"):
            patch_paths.extend(sorted(args.patches_dir.glob(pattern)))

    candidates: list[CandidatePatch] = []
    for idx, path in enumerate(patch_paths, start=1):
        resolved = path.resolve()
        if not resolved.is_file():
            raise ValueError(f"Patch file not found: {resolved}")
        slug = _sanitize_branch_slug(resolved.stem)
        candidates.append(
            CandidatePatch(
                candidate_id=f"cand-{idx:02d}-{slug}",
                description=str(resolved.name),
                patch=resolved.read_text(encoding="utf-8"),
            )
        )
    return candidates


def scrape_prometheus_metrics(metrics_addr: str) -> dict[str, float]:
    raw = metrics_addr.strip()
    parsed_url = urllib.parse.urlsplit(raw if "://" in raw else f"http://{raw}")
    if not parsed_url.netloc:
        raise ValueError(f"Invalid --metrics-addr: {metrics_addr!r}")
    request_path = parsed_url.path if parsed_url.path and parsed_url.path != "/" else "/metrics"
    conn = http.client.HTTPConnection(parsed_url.netloc, timeout=5.0)
    try:
        conn.request("GET", request_path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"GET {request_path} returned HTTP {resp.status}: {body[:200]}")
    finally:
        conn.close()

    parsed: dict[str, float] = {}
    for line in body.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        metric_name, raw_value = parts
        try:
            parsed[metric_name] = float(raw_value)
        except ValueError:
            continue
    return parsed


def evaluate_candidate(
    client: PumiceClient,
    sb: Sandbox,
    candidate: CandidatePatch,
    *,
    base_branch: str,
    run_id: str,
    apply_cmd: str,
    test_cmd: str,
    created_branches: list[str],
    branch_lock: threading.Lock,
) -> CandidateEvalResult:
    cand_branch = f"swe-{run_id}-{candidate.candidate_id}"
    client.workspace_branch(base_branch, cand_branch)
    with branch_lock:
        created_branches.append(cand_branch)

    sb.workspace_push(cand_branch, guest_path="/workspace", full_sync=True)
    sb.copy_in_bytes(candidate.patch.encode("utf-8"), "/tmp/candidate.patch")

    apply_res = sb.run(["/bin/sh", "-c", apply_cmd], cwd="/workspace")
    if not apply_res.ok:
        tail = (apply_res.stderr or apply_res.stdout).strip().splitlines()
        return CandidateEvalResult(
            candidate_id=candidate.candidate_id,
            description=candidate.description,
            branch=cand_branch,
            apply_ok=False,
            passed=False,
            exit_code=apply_res.exit_code,
            duration_ms=apply_res.duration_ms,
            files_changed=0,
            added=0,
            deleted=0,
            modified=0,
            unified_patch="",
            output_tail=tail[-1] if tail else "patch apply failed",
        )

    test_res = sb.run(["/bin/sh", "-c", test_cmd], cwd="/workspace")
    sb.workspace_pull(
        cand_branch,
        guest_path="/workspace",
        message=f"swe-bench eval {candidate.candidate_id}",
    )
    diff = client.workspace_diff(base_branch, cand_branch, include_patch=True)
    tail_lines = (test_res.stdout + "\n" + test_res.stderr).strip().splitlines()
    return CandidateEvalResult(
        candidate_id=candidate.candidate_id,
        description=candidate.description,
        branch=cand_branch,
        apply_ok=True,
        passed=test_res.ok,
        exit_code=test_res.exit_code,
        duration_ms=test_res.duration_ms,
        files_changed=len(diff.entries),
        added=diff.stats.added,
        deleted=diff.stats.deleted,
        modified=diff.stats.modified,
        unified_patch=diff.unified_patch,
        output_tail=tail_lines[-1] if tail_lines else "",
    )


def main() -> int:
    _ensure_sdk_on_path()
    from pumice import PumiceClient, PumiceError

    args = parse_args()
    socket_path = args.socket or None
    run_id = uuid.uuid4().hex[:8]
    base_branch = f"swe-base-{run_id}"
    created_branches: list[str] = []
    branch_lock = threading.Lock()

    metrics_before: dict[str, float] | None = None
    if args.metrics_addr:
        metrics_before = scrape_prometheus_metrics(args.metrics_addr)

    with tempfile.TemporaryDirectory(prefix="pumice-swebench-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        if args.repo is None:
            repo_dir, candidates, default_test_cmd = create_demo_repo(tmp_root)
            test_cmd = args.test_cmd or default_test_cmd
        else:
            repo_dir = args.repo.resolve()
            if not repo_dir.is_dir():
                raise ValueError(f"--repo does not exist: {repo_dir}")
            candidates = load_patch_files(args)
            if not candidates:
                raise ValueError("Pass at least one --patch or --patches-dir when using --repo")
            test_cmd = args.test_cmd or "pytest -q"

        is_git = (repo_dir / ".git").exists()
        with PumiceClient(socket_path) as client:
            caps = client.capabilities()
            print(
                f"Connected to pumiced {caps.daemon_version} "
                f"(arch={caps.host_arch}, kvm={caps.kvm_available})"
            )

            snap = client.workspace_snapshot(
                repo_dir,
                branch=base_branch,
                message="SWE-bench base snapshot",
                git_repo=is_git,
            )
            created_branches.append(base_branch)
            print(
                f"Snapshotted {snap.file_count} files ({snap.total_bytes} bytes) "
                f"onto CAS branch '{base_branch}'"
            )

            try:
                started = time.perf_counter()
                with client.rollout_pool(
                    args.checkpoint,
                    size=min(args.pool_size, len(candidates)),
                    name_prefix="swe-eval",
                    labels={"workload": "swe-bench"},
                ) as pool:
                    results = pool.map(
                        lambda sb, cand: evaluate_candidate(
                            client,
                            sb,
                            cand,
                            base_branch=base_branch,
                            run_id=run_id,
                            apply_cmd=args.apply_cmd,
                            test_cmd=test_cmd,
                            created_branches=created_branches,
                            branch_lock=branch_lock,
                        ),
                        candidates,
                        rollback_between=True,
                    )

                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    sibling_stats = [sb.refresh() for sb in pool.sandboxes]

                passed_count = sum(1 for r in results if r.passed)
                print(
                    f"\nEvaluated {len(results)} candidates across {len(sibling_stats)} siblings "
                    f"in {elapsed_ms:.1f} ms ({passed_count}/{len(results)} passed):"
                )
                for r in results:
                    status = "PASS" if r.passed else ("APPLY_ERR" if not r.apply_ok else "FAIL")
                    print(
                        f"  [{status:9s}] {r.candidate_id} "
                        f"(exit={r.exit_code}, exec={r.duration_ms}ms, "
                        f"diff=+{r.added}/-{r.deleted}/~{r.modified}) "
                        f"- {r.output_tail}"
                    )

                for info in sibling_stats:
                    print(
                        f"  sibling {info.name or info.id}: "
                        f"rollbacks={info.rollback_count}, "
                        f"last_rollback_us={info.last_rollback_us}"
                    )

                for winner in (r for r in results if r.passed and r.unified_patch):
                    print(f"\nWinning patch ({winner.candidate_id}):\n{winner.unified_patch}")
            finally:
                if not args.keep_branches:
                    for branch in reversed(created_branches):
                        try:
                            client.workspace_delete_branch(branch)
                        except PumiceError as err:
                            print(
                                f"warning: failed to delete CAS branch {branch}: {err}",
                                file=sys.stderr,
                            )

    if args.metrics_addr and metrics_before is not None:
        metrics_after = scrape_prometheus_metrics(args.metrics_addr)
        forks = int(
            metrics_after.get("pumice_fork_duration_seconds_count", 0.0)
            - metrics_before.get("pumice_fork_duration_seconds_count", 0.0)
        )
        rollbacks = int(
            metrics_after.get("pumice_rollback_duration_seconds_count", 0.0)
            - metrics_before.get("pumice_rollback_duration_seconds_count", 0.0)
        )
        rb_sum_ms = (
            metrics_after.get("pumice_rollback_duration_seconds_sum", 0.0)
            - metrics_before.get("pumice_rollback_duration_seconds_sum", 0.0)
        ) * 1000.0
        avg_rb_us = (rb_sum_ms * 1000.0 / rollbacks) if rollbacks > 0 else 0.0
        spare_hits = int(
            metrics_after.get("pumice_spare_pool_hits_total", 0.0)
            - metrics_before.get("pumice_spare_pool_hits_total", 0.0)
        )
        print(
            f"\nPrometheus /metrics delta ({args.metrics_addr}): "
            f"forks={forks}, rollbacks={rollbacks}, avg_rollback_us={avg_rb_us:.1f}, "
            f"spare_pool_hits={spare_hits}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

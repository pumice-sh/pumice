#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TAG=""
VERSION=""
GITHUB_OUTPUT_FILE=""

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Validate SemVer 2.0.0 manifest alignment and optional release tag/version metadata.

Options:
  --tag <vX.Y.Z...>       Validate release tag format, lockstep manifest equality,
                          and dated CHANGELOG.md heading (requires leading 'v').
  --version <X.Y.Z...>    Validate manifest alignment plus an explicit version/dry-run
                          label (optional leading 'v' stripped) against SemVer 2.0.0.
  --github-output <file>  Append 'version=<ver>' and 'prerelease=true|false' to <file>.
  -h, --help              Show this help and exit.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag)
            [[ $# -ge 2 ]] || { echo "ERROR: --tag requires a value" >&2; exit 2; }
            TAG="$2"
            shift 2
            ;;
        --version)
            [[ $# -ge 2 ]] || { echo "ERROR: --version requires a value" >&2; exit 2; }
            VERSION="$2"
            shift 2
            ;;
        --github-output)
            [[ $# -ge 2 ]] || { echo "ERROR: --github-output requires a file path" >&2; exit 2; }
            GITHUB_OUTPUT_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -n "${TAG}" && -n "${VERSION}" ]]; then
    echo "ERROR: --tag and --version are mutually exclusive" >&2
    exit 2
fi

python3 - "${REPO_ROOT}" "${TAG}" "${VERSION}" "${GITHUB_OUTPUT_FILE}" <<'PY'
import json
import pathlib
import re
import sys

SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$"
)


def parse_toml_doc(path: pathlib.Path) -> dict:
    text = path.read_text(encoding="utf-8")
    try:
        import tomllib

        return tomllib.loads(text)
    except ModuleNotFoundError:
        return _minimal_toml_sections(text)


def _minimal_toml_sections(text: str) -> dict:
    """Fallback parser covering [section] string and inline-table version entries."""
    root: dict = {}
    cur: dict = root
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            cur = root
            for part in line[1:-1].strip().split("."):
                cur = cur.setdefault(part.strip(), {})
            continue
        if "=" not in line:
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        if v.startswith('"') and v.endswith('"'):
            cur[k] = v[1:-1]
        elif v.startswith("{") and v.endswith("}"):
            tbl: dict = {}
            for item in v[1:-1].split(","):
                if "=" in item:
                    ik, iv = [x.strip() for x in item.split("=", 1)]
                    if iv.startswith('"') and iv.endswith('"'):
                        tbl[ik] = iv[1:-1]
            cur[k] = tbl
    return root


def validate_semver(label: str, val: str) -> re.Match[str]:
    m = SEMVER_RE.match(val)
    if not m:
        raise SystemExit(
            f"[check-semver] ERROR: {label} '{val}' is not valid SemVer 2.0.0 "
            "(expected MAJOR.MINOR.PATCH[-prerelease][+build])"
        )
    return m


def main() -> int:
    repo = pathlib.Path(sys.argv[1])
    tag = sys.argv[2]
    explicit_version = sys.argv[3]
    gh_output = sys.argv[4]

    cargo_toml = parse_toml_doc(repo / "Cargo.toml")
    ws_ver = cargo_toml.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(ws_ver, str) or not ws_ver:
        raise SystemExit("[check-semver] ERROR: missing [workspace.package].version in Cargo.toml")
    ws_match = validate_semver("Cargo.toml [workspace.package].version", ws_ver)

    ws_deps = cargo_toml.get("workspace", {}).get("dependencies", {})
    mismatches: list[str] = []
    checked_targets = [f"Cargo.toml={ws_ver}"]

    for name, spec in sorted(ws_deps.items()):
        if not name.startswith("pumice-") or not isinstance(spec, dict):
            continue
        path_val = spec.get("path", "")
        if not isinstance(path_val, str) or not path_val.startswith("crates/"):
            continue
        dep_ver = spec.get("version")
        if dep_ver != ws_ver:
            mismatches.append(f"Cargo.toml [workspace.dependencies].{name}={dep_ver!r}")
        else:
            checked_targets.append(f"{name}={dep_ver}")

    py_toml = parse_toml_doc(repo / "sdk/python/pyproject.toml")
    py_ver = py_toml.get("project", {}).get("version")
    if py_ver != ws_ver:
        mismatches.append(f"sdk/python/pyproject.toml={py_ver!r}")
    else:
        checked_targets.append(f"pyproject.toml={py_ver}")

    ts_pkg = json.loads((repo / "sdk/typescript/package.json").read_text(encoding="utf-8"))
    ts_ver = ts_pkg.get("version")
    if ts_ver != ws_ver:
        mismatches.append(f"sdk/typescript/package.json={ts_ver!r}")
    else:
        checked_targets.append(f"package.json={ts_ver}")

    if mismatches:
        raise SystemExit(
            f"[check-semver] ERROR: manifest version mismatch (expected {ws_ver}): "
            + ", ".join(mismatches)
        )

    if tag:
        if not tag.startswith("v"):
            raise SystemExit(
                f"[check-semver] ERROR: release tag '{tag}' must start with 'v' (e.g. v{ws_ver})"
            )
        raw_ver = tag[1:]
        match = validate_semver(f"release tag '{tag}'", raw_ver)
        if raw_ver != ws_ver:
            raise SystemExit(
                f"[check-semver] ERROR: release tag version '{raw_ver}' does not match "
                f"repository manifest version '{ws_ver}'"
            )
        changelog_path = repo / "CHANGELOG.md"
        changelog_text = changelog_path.read_text(encoding="utf-8")
        heading_re = re.compile(rf"^## \[{re.escape(raw_ver)}\] - \d{{4}}-\d{{2}}-\d{{2}}\s*$", re.MULTILINE)
        if not heading_re.search(changelog_text):
            raise SystemExit(
                f"[check-semver] ERROR: CHANGELOG.md missing dated heading "
                f"'## [{raw_ver}] - YYYY-MM-DD'"
            )
    elif explicit_version:
        raw_ver = explicit_version[1:] if explicit_version.startswith("v") else explicit_version
        match = validate_semver(f"--version '{explicit_version}'", raw_ver)
    else:
        raw_ver = ws_ver
        match = ws_match

    prerelease = "true" if match.group(4) is not None else "false"
    if gh_output:
        with pathlib.Path(gh_output).open("a", encoding="utf-8") as fh:
            fh.write(f"version={raw_ver}\n")
            fh.write(f"prerelease={prerelease}\n")

    print(
        f"[check-semver] OK: version={raw_ver} prerelease={prerelease} "
        f"({len(checked_targets)} manifest entries aligned at {ws_ver})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PY

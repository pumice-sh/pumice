#!/usr/bin/env bash
# Deterministic packager and verifier for prebuilt Pumice guest assets (`vmlinux` + rootfs).
# Produces:
#   <output-dir>/pumice-assets-<version>-linux-<arch>.tar.gz
#   <output-dir>/pumice-assets-<version>-linux-<arch>.tar.gz.sha256

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

DEFAULT_VERSION="$(awk '
    /^\[workspace\.package\]/ { in_section = 1; next }
    /^\[/ { in_section = 0 }
    in_section && /^version[[:space:]]*=/ {
        split($0, parts, "\"")
        print parts[2]
        exit
    }
' "${REPO_ROOT}/Cargo.toml")"
if [[ -z "${DEFAULT_VERSION}" ]]; then
    DEFAULT_VERSION="0.8.0"
fi

normalize_arch() {
    case "$1" in
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *) printf 'ERROR: unsupported architecture: %s\n' "$1" >&2; exit 1 ;;
    esac
}

DEFAULT_ARCH="$(normalize_arch "$(uname -m)")"
DEFAULT_OUTPUT_DIR="${REPO_ROOT}/build/release"

VERSION="${DEFAULT_VERSION}"
TARGET_ARCH="${DEFAULT_ARCH}"
ASSETS_DIR=""
OUTPUT_DIR="${DEFAULT_OUTPUT_DIR}"
VERIFY=0

STAGE_PARENT=""
VERIFY_DIR=""
TMP_TAR=""

cleanup() {
    if [[ -n "${TMP_TAR}" && -f "${TMP_TAR}" ]]; then
        rm -f "${TMP_TAR}"
    fi
    if [[ -n "${STAGE_PARENT}" && -d "${STAGE_PARENT}" ]]; then
        rm -rf "${STAGE_PARENT}"
    fi
    if [[ -n "${VERIFY_DIR}" && -d "${VERIFY_DIR}" ]]; then
        rm -rf "${VERIFY_DIR}"
    fi
}
trap cleanup EXIT

usage() {
    cat <<EOF
Usage: $(basename "$0") --assets-dir <dir> [OPTIONS]

Package and verify prebuilt offline Pumice guest assets into a deterministic tarball.

Options:
  --version <ver>      Release version label (default: ${DEFAULT_VERSION})
  --arch <arch>        Target architecture: x86_64 or aarch64 (default: ${DEFAULT_ARCH})
  --assets-dir <dir>   Directory containing vmlinux, manifest.json, and rootfs.ext4/rootfs.erofs
  --output-dir <dir>   Destination directory (default: ${DEFAULT_OUTPUT_DIR})
  --verify             Extract generated archive, check SHA256SUMS, and validate manifest + 2 MiB rootfs alignment
  -h, --help           Show this help and exit
EOF
}

log() {
    printf '[pumice-assets-pkg] %s\n' "$*"
}

die() {
    printf '[pumice-assets-pkg] ERROR: %s\n' "$*" >&2
    exit 1
}

require_arg() {
    local flag="$1"
    local val="${2:-}"
    [[ -n "${val}" ]] || die "Option ${flag} requires a non-empty argument"
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)
            require_arg "$1" "${2:-}"
            VERSION="$2"
            shift 2
            ;;
        --arch)
            require_arg "$1" "${2:-}"
            TARGET_ARCH="$(normalize_arch "$2")"
            shift 2
            ;;
        --assets-dir)
            require_arg "$1" "${2:-}"
            ASSETS_DIR="$2"
            shift 2
            ;;
        --output-dir)
            require_arg "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --verify)
            VERIFY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (use --help)"
            ;;
    esac
done

[[ -n "${ASSETS_DIR}" ]] || die "--assets-dir is required"
[[ -d "${ASSETS_DIR}" ]] || die "--assets-dir not found: ${ASSETS_DIR}"
ASSETS_DIR="$(cd "${ASSETS_DIR}" && pwd)"

if [[ ! "${VERSION}" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ || "${VERSION}" == *".."* ]]; then
    die "Invalid --version value: '${VERSION}'"
fi

require_cmd find
require_cmd gzip
require_cmd install
require_cmd python3
require_cmd sha256sum
require_cmd sort
require_cmd tar
require_cmd xargs

[[ -f "${ASSETS_DIR}/vmlinux" ]] || die "Missing vmlinux in ${ASSETS_DIR}"
[[ -f "${ASSETS_DIR}/manifest.json" ]] || die "Missing manifest.json in ${ASSETS_DIR}"
if [[ ! -f "${ASSETS_DIR}/rootfs.ext4" && ! -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
    die "Missing rootfs.ext4 or rootfs.erofs in ${ASSETS_DIR}"
fi

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    TAR_MTIME="${SOURCE_DATE_EPOCH}"
elif command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    TAR_MTIME="$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || printf '0')"
else
    TAR_MTIME="0"
fi

BUNDLE_NAME="pumice-assets-${VERSION}-linux-${TARGET_ARCH}"
STAGE_PARENT="$(mktemp -d /tmp/pumice-assets-stage.XXXXXX)"
BUNDLE_DIR="${STAGE_PARENT}/${BUNDLE_NAME}"
install -d -m 0755 "${BUNDLE_DIR}"

for f in vmlinux vmlinux.config rootfs.ext4 rootfs.erofs manifest.json; do
    if [[ -f "${ASSETS_DIR}/${f}" ]]; then
        install -m 0644 "${ASSETS_DIR}/${f}" "${BUNDLE_DIR}/${f}"
    fi
done

log "Generating deterministic SHA256SUMS for ${BUNDLE_NAME}..."
(
    cd "${BUNDLE_DIR}"
    find . -type f ! -name 'SHA256SUMS' -print0 \
        | LC_ALL=C sort -z \
        | xargs -0 sha256sum \
        | sed 's| \./| |' > SHA256SUMS
)
chmod 0644 "${BUNDLE_DIR}/SHA256SUMS"

mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd "${OUTPUT_DIR}" && pwd)"
TARBALL_PATH="${OUTPUT_DIR}/${BUNDLE_NAME}.tar.gz"
TARBALL_SHA_PATH="${TARBALL_PATH}.sha256"

log "Creating deterministic archive: ${TARBALL_PATH}..."
TMP_TAR="${TARBALL_PATH}.tmp.$$"
tar -C "${STAGE_PARENT}" \
    --sort=name \
    --mtime="@${TAR_MTIME}" \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -cf - -- "${BUNDLE_NAME}" \
    | gzip -n > "${TMP_TAR}"
mv "${TMP_TAR}" "${TARBALL_PATH}"
TMP_TAR=""

(
    cd "${OUTPUT_DIR}"
    sha256sum "$(basename "${TARBALL_PATH}")" > "$(basename "${TARBALL_SHA_PATH}")"
)

log "Created ${TARBALL_PATH}"
log "Created ${TARBALL_SHA_PATH}"

if [[ "${VERIFY}" -eq 1 ]]; then
    log "Verifying ${TARBALL_PATH}..."
    VERIFY_DIR="$(mktemp -d /tmp/pumice-assets-verify.XXXXXX)"
    EXTRACT_DIR="${VERIFY_DIR}/extract"
    mkdir -p "${EXTRACT_DIR}"

    (
        cd "${OUTPUT_DIR}"
        sha256sum -c "$(basename "${TARBALL_SHA_PATH}")"
    )

    tar -xzf "${TARBALL_PATH}" -C "${EXTRACT_DIR}"
    EXTRACTED_DIR="${EXTRACT_DIR}/${BUNDLE_NAME}"
    [[ -d "${EXTRACTED_DIR}" ]] || die "Expected bundle directory missing: ${EXTRACTED_DIR}"

    (
        cd "${EXTRACTED_DIR}"
        sha256sum -c SHA256SUMS
    )

    python3 - "${EXTRACTED_DIR}" "${TARGET_ARCH}" <<'PY'
import hashlib
import json
import pathlib
import sys

bundle_dir = pathlib.Path(sys.argv[1])
expected_arch = sys.argv[2]
pmem_align = 2 * 1024 * 1024

manifest_path = bundle_dir / "manifest.json"
data = json.loads(manifest_path.read_text(encoding="utf-8"))
if data.get("arch") != expected_arch:
    raise SystemExit(f"manifest.json arch={data.get('arch')!r}, expected {expected_arch!r}")

sha_map = data.get("sha256")
if not isinstance(sha_map, dict) or "vmlinux" not in sha_map:
    raise SystemExit("manifest.json missing sha256 map with vmlinux entry")

for name, expected_hex in sha_map.items():
    target = bundle_dir / name
    if not target.is_file():
        raise SystemExit(f"manifest references missing file: {name}")
    actual_hex = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual_hex != expected_hex:
        raise SystemExit(f"SHA256 mismatch for {name}: {actual_hex} != {expected_hex}")

found_rootfs = False
for rootfs_name in ("rootfs.ext4", "rootfs.erofs"):
    p = bundle_dir / rootfs_name
    if p.is_file():
        found_rootfs = True
        sz = p.stat().st_size
        if sz == 0 or (sz % pmem_align) != 0:
            raise SystemExit(f"{rootfs_name} size {sz} is not a positive multiple of {pmem_align}")

if not found_rootfs:
    raise SystemExit("Neither rootfs.ext4 nor rootfs.erofs found in verified bundle")
PY
    log "Verification passed for ${BUNDLE_NAME}."
fi

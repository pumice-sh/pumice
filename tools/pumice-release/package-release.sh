#!/usr/bin/env bash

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
    DEFAULT_VERSION="0.1.0"
fi
DEFAULT_ARCH="x86_64"
DEFAULT_OUTPUT_DIR="${REPO_ROOT}/build/release"

VERSION="${DEFAULT_VERSION}"
TARGET_ARCH="${DEFAULT_ARCH}"
OUTPUT_DIR="${DEFAULT_OUTPUT_DIR}"
ASSETS_DIR=""
SKIP_BUILD=0
SKIP_PYTHON=0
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
Usage: $(basename "$0") [OPTIONS]

Build and package a self-verifying Pumice release tarball.

Options:
  --version <ver>      Release version label (default: ${DEFAULT_VERSION})
  --arch <arch>        Target architecture: x86_64 (default) or aarch64
  --output-dir <dir>   Output directory (default: ${DEFAULT_OUTPUT_DIR})
  --assets-dir <dir>   Optional directory containing vmlinux, rootfs.ext4 / rootfs.erofs,
                       and manifest.json to bundle into assets/
  --skip-build         Skip cargo build and locate existing release artifacts
  --skip-python        Skip uv build of sdk/python (pumice wheel + sdist)
  --verify             Extract generated tarball, verify SHA256SUMS, check binaries,
                       and run packaged install.sh --prefix <tmp> --no-systemd
  -h, --help           Show this help and exit
EOF
}

log() {
    printf '[pumice-release] %s\n' "$*"
}

die() {
    printf '[pumice-release] ERROR: %s\n' "$*" >&2
    exit 1
}

require_arg() {
    local flag="$1"
    local val="${2:-}"
    if [[ -z "${val}" ]]; then
        die "Option ${flag} requires an argument"
    fi
}

require_cmd() {
    local cmd="$1"
    command -v "${cmd}" >/dev/null 2>&1 || die "Required command not found: ${cmd}"
}

normalize_arch() {
    case "$1" in
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *) die "Unsupported architecture '$1' (expected: x86_64 or aarch64)" ;;
    esac
}

verify_elf_arch() {
    local bin_path="$1"
    local expected_arch="$2"
    [[ -f "${bin_path}" ]] || return 1
    local magic machine
    magic="$(od -An -tx1 -N4 "${bin_path}" | tr -d ' \n')"
    [[ "${magic}" == "7f454c46" ]] || return 1
    machine="$(od -An -tx1 -j18 -N2 "${bin_path}" | tr -d ' \n')"
    case "${expected_arch}" in
        x86_64) [[ "${machine}" == "3e00" ]] ;;
        aarch64) [[ "${machine}" == "b700" ]] ;;
        *) return 1 ;;
    esac
}

verify_static_elf() {
    local bin_path="$1"
    verify_elf_arch "${bin_path}" "${TARGET_ARCH}" || return 1
    python3 - "${bin_path}" <<'PY'
import struct
import sys

PT_INTERP = 3
path = sys.argv[1]
with open(path, "rb") as f:
    hdr = f.read(64)
if len(hdr) < 64 or hdr[:4] != b"\x7fELF" or hdr[4] != 2 or hdr[5] != 1:
    sys.exit(1)
e_phoff = struct.unpack_from("<Q", hdr, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
if e_phoff == 0 or e_phentsize < 4 or e_phnum == 0 or e_phnum > 1024:
    sys.exit(1)
with open(path, "rb") as f:
    for i in range(e_phnum):
        f.seek(e_phoff + i * e_phentsize)
        p_type = struct.unpack("<I", f.read(4))[0]
        if p_type == PT_INTERP:
            sys.exit(1)
PY
}

find_musl_bin() {
    local name="$1"
    local require_static="${2:-0}"
    local candidate
    local candidates=(
        "${TARGET_BASE}/${MUSL_TARGET}/release/${name}"
        "${REPO_ROOT}/target/${MUSL_TARGET}/release/${name}"
    )
    if [[ "${name}" == "pumice-agent" && "${SKIP_BUILD}" -eq 1 && -n "${PUMICE_AGENT_BIN:-}" ]]; then
        candidates=("${PUMICE_AGENT_BIN}" "${candidates[@]}")
    fi
    for candidate in "${candidates[@]}"; do
        if [[ -x "${candidate}" ]] && verify_elf_arch "${candidate}" "${TARGET_ARCH}"; then
            if [[ "${require_static}" -eq 1 ]]; then
                if verify_static_elf "${candidate}"; then
                    printf '%s' "${candidate}"
                    return 0
                fi
            else
                printf '%s' "${candidate}"
                return 0
            fi
        fi
    done
    return 1
}

find_release_bin() {
    local name="$1"
    local candidate
    local candidates=(
        "${TARGET_BASE}/release/${name}"
        "${TARGET_BASE}/${TARGET_ARCH}-unknown-linux-gnu/release/${name}"
        "${TARGET_BASE}/${MUSL_TARGET}/release/${name}"
        "${REPO_ROOT}/target/release/${name}"
        "${REPO_ROOT}/target/${TARGET_ARCH}-unknown-linux-gnu/release/${name}"
        "${REPO_ROOT}/target/${MUSL_TARGET}/release/${name}"
    )
    for candidate in "${candidates[@]}"; do
        if [[ -x "${candidate}" ]] && verify_elf_arch "${candidate}" "${TARGET_ARCH}"; then
            printf '%s' "${candidate}"
            return 0
        fi
    done
    return 1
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
        --output-dir)
            require_arg "$1" "${2:-}"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --assets-dir)
            require_arg "$1" "${2:-}"
            ASSETS_DIR="$2"
            shift 2
            ;;
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --skip-python)
            SKIP_PYTHON=1
            shift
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

if [[ ! "${VERSION}" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ || "${VERSION}" == *".."* ]]; then
    die "Invalid --version value: '${VERSION}'"
fi

require_cmd awk
require_cmd find
require_cmd gzip
require_cmd install
require_cmd od
require_cmd python3
require_cmd sha256sum
require_cmd sort
require_cmd tar
require_cmd xargs

HOST_ARCH="$(normalize_arch "$(uname -m)")"
MUSL_TARGET="${TARGET_ARCH}-unknown-linux-musl"
TARGET_BASE="${CARGO_TARGET_DIR:-${REPO_ROOT}/build/cargo_target}"
if [[ "${TARGET_BASE}" != /* ]]; then
    TARGET_BASE="${REPO_ROOT}/${TARGET_BASE}"
fi

INSTALLER_SRC="${SCRIPT_DIR}/install.sh"
SYSTEMD_TEMPLATE_SRC="${SCRIPT_DIR}/systemd/pumiced.service.template"
HUB_SYSTEMD_TEMPLATE_SRC="${SCRIPT_DIR}/systemd/pumice-hub.service.template"
LICENSE_SRC="${REPO_ROOT}/LICENSE"
PUMICE_DOC_SRC="${REPO_ROOT}/README.md"

[[ -f "${INSTALLER_SRC}" ]] || die "Missing installer script: ${INSTALLER_SRC}"
[[ -f "${SYSTEMD_TEMPLATE_SRC}" ]] || die "Missing systemd template: ${SYSTEMD_TEMPLATE_SRC}"
[[ -f "${HUB_SYSTEMD_TEMPLATE_SRC}" ]] || die "Missing hub systemd template: ${HUB_SYSTEMD_TEMPLATE_SRC}"
[[ -f "${LICENSE_SRC}" ]] || die "Missing LICENSE: ${LICENSE_SRC}"
[[ -f "${PUMICE_DOC_SRC}" ]] || die "Missing README.md: ${PUMICE_DOC_SRC}"

if [[ -n "${ASSETS_DIR}" ]]; then
    [[ -d "${ASSETS_DIR}" ]] || die "--assets-dir not found: ${ASSETS_DIR}"
    ASSETS_DIR="$(cd "${ASSETS_DIR}" && pwd)"
    [[ -f "${ASSETS_DIR}/vmlinux" ]] || die "Missing vmlinux in --assets-dir: ${ASSETS_DIR}"
    [[ -f "${ASSETS_DIR}/manifest.json" ]] || die "Missing manifest.json in --assets-dir: ${ASSETS_DIR}"
    if [[ ! -f "${ASSETS_DIR}/rootfs.ext4" && ! -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
        die "Missing rootfs.ext4 or rootfs.erofs in --assets-dir: ${ASSETS_DIR}"
    fi
fi

if [[ "${SKIP_BUILD}" -eq 0 ]]; then
    require_cmd cargo
    log "Building static musl pumice-vmm and pumice-agent (${MUSL_TARGET})..."
    (
        cd "${REPO_ROOT}"
        cargo build --release --target "${MUSL_TARGET}" -p pumice-vmm -p pumice-agent
    )

    log "Building release pumiced, pumice, pumice-hub, and pumice-bench (${TARGET_ARCH})..."
    if [[ "${TARGET_ARCH}" == "${HOST_ARCH}" ]]; then
        (
            cd "${REPO_ROOT}"
            cargo build --release -p pumice-daemon -p pumice-cli -p pumice-hub -p pumice-bench
        )
    else
        (
            cd "${REPO_ROOT}"
            cargo build --release --target "${TARGET_ARCH}-unknown-linux-gnu" -p pumice-daemon -p pumice-cli -p pumice-hub -p pumice-bench
        )
    fi
else
    log "Skipping cargo build (--skip-build); locating existing release artifacts..."
fi

VMM_BIN="$(find_musl_bin pumice-vmm 1)" || die "Could not locate static musl release ${MUSL_TARGET} pumice-vmm binary (run without --skip-build)"
AGENT_BIN="$(find_musl_bin pumice-agent 1)" || die "Could not locate static musl release pumice-agent binary for ${TARGET_ARCH} (run without --skip-build)"
PUMICED_BIN="$(find_release_bin pumiced)" || die "Could not locate release pumiced binary for ${TARGET_ARCH}"
PUMICE_BIN="$(find_release_bin pumice)" || die "Could not locate release pumice binary for ${TARGET_ARCH}"
HUB_BIN="$(find_release_bin pumice-hub)" || die "Could not locate release pumice-hub binary for ${TARGET_ARCH}"
BENCH_BIN="$(find_release_bin pumice-bench)" || die "Could not locate release pumice-bench binary for ${TARGET_ARCH}"

log "Using pumice-vmm  : ${VMM_BIN}"
log "Using pumiced     : ${PUMICED_BIN}"
log "Using pumice      : ${PUMICE_BIN}"
log "Using pumice-hub  : ${HUB_BIN}"
log "Using pumice-bench: ${BENCH_BIN}"
log "Using pumice-agent: ${AGENT_BIN} (static ELF verified)"

BUNDLE_NAME="pumice-${VERSION}-linux-${TARGET_ARCH}"
STAGE_PARENT="$(mktemp -d /tmp/pumice-release-stage.XXXXXX)"
BUNDLE_DIR="${STAGE_PARENT}/${BUNDLE_NAME}"

install -d -m 0755 "${BUNDLE_DIR}/bin" "${BUNDLE_DIR}/systemd"
install -m 0755 "${VMM_BIN}" "${BUNDLE_DIR}/bin/pumice-vmm"
install -m 0755 "${PUMICED_BIN}" "${BUNDLE_DIR}/bin/pumiced"
install -m 0755 "${PUMICE_BIN}" "${BUNDLE_DIR}/bin/pumice"
install -m 0755 "${HUB_BIN}" "${BUNDLE_DIR}/bin/pumice-hub"
install -m 0755 "${BENCH_BIN}" "${BUNDLE_DIR}/bin/pumice-bench"
install -m 0755 "${AGENT_BIN}" "${BUNDLE_DIR}/bin/pumice-agent"

install -m 0644 "${SYSTEMD_TEMPLATE_SRC}" "${BUNDLE_DIR}/systemd/pumiced.service.template"
install -m 0644 "${HUB_SYSTEMD_TEMPLATE_SRC}" "${BUNDLE_DIR}/systemd/pumice-hub.service.template"
install -m 0755 "${INSTALLER_SRC}" "${BUNDLE_DIR}/install.sh"
install -m 0644 "${LICENSE_SRC}" "${BUNDLE_DIR}/LICENSE"
install -m 0644 "${PUMICE_DOC_SRC}" "${BUNDLE_DIR}/README.md"

if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
    TAR_MTIME="${SOURCE_DATE_EPOCH}"
elif command -v git >/dev/null 2>&1 && git -C "${REPO_ROOT}" rev-parse --git-dir >/dev/null 2>&1; then
    TAR_MTIME="$(git -C "${REPO_ROOT}" log -1 --format=%ct 2>/dev/null || printf '0')"
else
    TAR_MTIME="0"
fi

if [[ "${SKIP_PYTHON}" -eq 0 ]]; then
    require_cmd uv
    install -d -m 0755 "${BUNDLE_DIR}/python"
    log "Building pumice Python SDK wheel + sdist via uv build..."
    SOURCE_DATE_EPOCH="${TAR_MTIME}" uv build --no-create-gitignore --out-dir "${BUNDLE_DIR}/python" "${REPO_ROOT}/sdk/python"
else
    log "Skipping Python SDK build (--skip-python)"
fi

if [[ -n "${ASSETS_DIR}" ]]; then
    install -d -m 0755 "${BUNDLE_DIR}/assets"
    log "Bundling offline assets from ${ASSETS_DIR}..."
    for asset_file in vmlinux vmlinux.config rootfs.ext4 rootfs.erofs manifest.json; do
        if [[ -f "${ASSETS_DIR}/${asset_file}" ]]; then
            install -m 0644 "${ASSETS_DIR}/${asset_file}" "${BUNDLE_DIR}/assets/${asset_file}"
        fi
    done
fi

log "Generating deterministic SHA256SUMS..."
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
    log "Running end-to-end release verification (--verify)..."
    VERIFY_DIR="$(mktemp -d /tmp/pumice-release-verify.XXXXXX)"
    EXTRACT_DIR="${VERIFY_DIR}/extract"
    INSTALL_PREFIX="${VERIFY_DIR}/prefix"
    DRY_PREFIX="${VERIFY_DIR}/dry-prefix"
    mkdir -p "${EXTRACT_DIR}"

    (
        cd "${OUTPUT_DIR}"
        sha256sum -c "$(basename "${TARBALL_SHA_PATH}")"
    )

    tar -xzf "${TARBALL_PATH}" -C "${EXTRACT_DIR}"
    EXTRACTED_BUNDLE="${EXTRACT_DIR}/${BUNDLE_NAME}"
    [[ -d "${EXTRACTED_BUNDLE}" ]] || die "Expected bundle directory missing after extraction: ${EXTRACTED_BUNDLE}"

    (
        cd "${EXTRACTED_BUNDLE}"
        sha256sum -c SHA256SUMS
    )

    grep -q '^Delegate=yes$' "${EXTRACTED_BUNDLE}/systemd/pumiced.service.template" \
        || die "systemd template missing Delegate=yes"
    grep -q 'PUMICE_STRICT_DISK_CHECKPOINT' "${EXTRACTED_BUNDLE}/systemd/pumiced.service.template" \
        || die "systemd template missing PUMICE_STRICT_DISK_CHECKPOINT"
    grep -q 'ExecStart="__BIN_DIR__/pumice-hub"' "${EXTRACTED_BUNDLE}/systemd/pumice-hub.service.template" \
        || die "hub systemd template missing ExecStart=__BIN_DIR__/pumice-hub"

    if [[ "${SKIP_PYTHON}" -eq 0 ]]; then
        compgen -G "${EXTRACTED_BUNDLE}/python/*.whl" >/dev/null || die "Missing Python wheel in extracted bundle"
        compgen -G "${EXTRACTED_BUNDLE}/python/*.tar.gz" >/dev/null || die "Missing Python sdist in extracted bundle"
    fi

    if [[ -n "${ASSETS_DIR}" ]]; then
        [[ -f "${EXTRACTED_BUNDLE}/assets/vmlinux" ]] || die "Missing assets/vmlinux in extracted bundle"
        [[ -f "${EXTRACTED_BUNDLE}/assets/manifest.json" ]] || die "Missing assets/manifest.json in extracted bundle"
        if [[ ! -f "${EXTRACTED_BUNDLE}/assets/rootfs.ext4" && ! -f "${EXTRACTED_BUNDLE}/assets/rootfs.erofs" ]]; then
            die "Missing rootfs image in extracted bundle assets/"
        fi
    fi

    verify_static_elf "${EXTRACTED_BUNDLE}/bin/pumice-vmm" || die "Packaged pumice-vmm is not a static ELF"
    verify_static_elf "${EXTRACTED_BUNDLE}/bin/pumice-agent" || die "Packaged pumice-agent is not a static ELF"
    if [[ "${TARGET_ARCH}" == "${HOST_ARCH}" ]]; then
        "${EXTRACTED_BUNDLE}/bin/pumice-vmm" --version >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice-vmm" --help >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumiced" --version >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumiced" --help >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice" --version >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice" --help >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice-hub" --version >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice-hub" --help >/dev/null
        "${EXTRACTED_BUNDLE}/bin/pumice-bench" --help >/dev/null

        set +e
        agent_out="$("${EXTRACTED_BUNDLE}/bin/pumice-agent" --help 2>&1)"
        agent_rc=$?
        set -e
        if [[ "${agent_rc}" -ne 2 || "${agent_out}" != *"unknown argument"* ]]; then
            die "Unexpected pumice-agent --help check result (rc=${agent_rc}, out=${agent_out})"
        fi
    else
        for b in pumice-vmm pumiced pumice pumice-hub pumice-bench; do
            verify_elf_arch "${EXTRACTED_BUNDLE}/bin/${b}" "${TARGET_ARCH}" \
                || die "ELF arch check failed for ${b}"
        done
        log "Cross-arch bundle (${TARGET_ARCH} on ${HOST_ARCH}): ELF checks passed; skipping native execution"
    fi

    "${EXTRACTED_BUNDLE}/install.sh" --prefix "${DRY_PREFIX}" --no-systemd --dry-run >/dev/null
    [[ ! -e "${DRY_PREFIX}" ]] || die "install.sh --dry-run created ${DRY_PREFIX}"

    "${EXTRACTED_BUNDLE}/install.sh" --prefix "${INSTALL_PREFIX}" --no-systemd

    for b in pumice-vmm pumiced pumice pumice-hub pumice-bench pumice-agent; do
        [[ -x "${INSTALL_PREFIX}/bin/${b}" ]] || die "Installed binary missing or not executable: ${INSTALL_PREFIX}/bin/${b}"
    done
    if [[ "${TARGET_ARCH}" == "${HOST_ARCH}" ]]; then
        "${INSTALL_PREFIX}/bin/pumice" --version >/dev/null
        "${INSTALL_PREFIX}/bin/pumiced" --version >/dev/null
        "${INSTALL_PREFIX}/bin/pumice-hub" --version >/dev/null
    fi
    if [[ -n "${ASSETS_DIR}" ]]; then
        [[ -f "${INSTALL_PREFIX}/share/pumice/assets/default/manifest.json" ]] \
            || die "Installed manifest.json missing under ${INSTALL_PREFIX}/share/pumice/assets/default"
    fi
    if [[ "${SKIP_PYTHON}" -eq 0 ]]; then
        compgen -G "${INSTALL_PREFIX}/share/pumice/python/*.whl" >/dev/null \
            || die "Installed Python wheel missing under ${INSTALL_PREFIX}/share/pumice/python"
    fi

    log "Verification passed."
fi

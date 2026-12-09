#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

ASSETS_DIR="${PUMICE_ASSETS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pumice/assets/default}"
VMM_BIN=""
ROOTFS_FS="auto"
TIMEOUT_SEC=15

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Verify manifest digests, 2 MiB alignment, and real pumice-vmm /dev/kvm boot over
read-only virtio-pmem + DAX + overlayfs (ext4, EROFS, or both).

Options:
  --assets-dir <dir>    Directory containing vmlinux, rootfs image(s), manifest.json (default: ${ASSETS_DIR})
  --rootfs-fs <fs>      Rootfs filesystem(s) to boot: auto (default, picks manifest rootfs or both when present), ext4, erofs, or both
  --vmm-bin <path>      Path to pumice-vmm binary (auto-detected if omitted)
  --timeout <sec>       Boot timeout in seconds per filesystem (default: ${TIMEOUT_SEC})
  -h, --help            Show this help message
EOF
}

die() {
    printf '[smoke-boot] ERROR: %s\n' "$*" >&2
    exit 1
}

require_arg() {
    [[ $# -ge 2 && -n "$2" ]] || die "Missing value for $1 (use --help)"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --assets-dir) require_arg "$1" "${2:-}"; ASSETS_DIR="$2"; shift 2 ;;
        --rootfs-fs) require_arg "$1" "${2:-}"; ROOTFS_FS="$2"; shift 2 ;;
        --vmm-bin) require_arg "$1" "${2:-}"; VMM_BIN="$2"; shift 2 ;;
        --timeout) require_arg "$1" "${2:-}"; TIMEOUT_SEC="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1" ;;
    esac
done

case "${ROOTFS_FS}" in
    auto|ext4|erofs|both) ;;
    *) die "Unsupported --rootfs-fs '${ROOTFS_FS}' (expected: auto, ext4, erofs, or both)" ;;
esac

ASSETS_DIR="$(cd "${ASSETS_DIR}" && pwd)"
VMLINUX="${ASSETS_DIR}/vmlinux"
MANIFEST="${ASSETS_DIR}/manifest.json"
VMLINUX_CFG="${ASSETS_DIR}/vmlinux.config"

[[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm is not readable/writable"
[[ -f "${VMLINUX}" ]] || die "Missing vmlinux: ${VMLINUX}"
[[ -f "${MANIFEST}" ]] || die "Missing manifest.json: ${MANIFEST}"

MANIFEST_ARCH="x86_64"
if command -v jq >/dev/null 2>&1; then
    MANIFEST_ARCH="$(jq -r '.arch // "x86_64"' "${MANIFEST}")"
elif grep -qE '"arch"[[:space:]]*:[[:space:]]*"aarch64"' "${MANIFEST}"; then
    MANIFEST_ARCH="aarch64"
fi

FRAGMENT_FILE="${SCRIPT_DIR}/kernel.fragment"
if [[ "${MANIFEST_ARCH}" == "aarch64" && -f "${SCRIPT_DIR}/kernel-aarch64.fragment" ]]; then
    FRAGMENT_FILE="${SCRIPT_DIR}/kernel-aarch64.fragment"
fi

FS_LIST=()
if [[ "${ROOTFS_FS}" == "both" ]]; then
    FS_LIST=(ext4 erofs)
elif [[ "${ROOTFS_FS}" == "erofs" ]]; then
    FS_LIST=(erofs)
elif [[ "${ROOTFS_FS}" == "ext4" ]]; then
    FS_LIST=(ext4)
else
    if command -v jq >/dev/null 2>&1; then
        HAS_EXT4_SHA="$(jq -r '(.sha256["rootfs.ext4"] // (if .assets.rootfs.filename == "rootfs.ext4" then .assets.rootfs.sha256 else empty end)) // empty' "${MANIFEST}")"
        HAS_EROFS_SHA="$(jq -r '(.sha256["rootfs.erofs"] // (if .assets.rootfs.filename == "rootfs.erofs" then .assets.rootfs.sha256 else (.assets.rootfs_erofs.sha256 // empty) end)) // empty' "${MANIFEST}")"
        if [[ -n "${HAS_EXT4_SHA}" && -n "${HAS_EROFS_SHA}" \
            && -f "${ASSETS_DIR}/rootfs.ext4" && -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
            FS_LIST=(ext4 erofs)
        else
            MANIFEST_ROOTFS="$(jq -r '.assets.rootfs.filename // "rootfs.ext4"' "${MANIFEST}")"
            if [[ "${MANIFEST_ROOTFS}" == *.erofs || ( ! -f "${ASSETS_DIR}/rootfs.ext4" && -f "${ASSETS_DIR}/rootfs.erofs" ) ]]; then
                FS_LIST=(erofs)
            else
                FS_LIST=(ext4)
            fi
        fi
    elif [[ -f "${ASSETS_DIR}/rootfs.ext4" && -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
        FS_LIST=(ext4 erofs)
    elif grep -qE '"filename"[[:space:]]*:[[:space:]]*"rootfs\.erofs"' "${MANIFEST}" \
        || [[ ! -f "${ASSETS_DIR}/rootfs.ext4" && -f "${ASSETS_DIR}/rootfs.erofs" ]]; then
        FS_LIST=(erofs)
    else
        FS_LIST=(ext4)
    fi
fi

if [[ -z "${VMM_BIN}" ]]; then
    HOST_ARCH="$(uname -m)"
    for candidate in \
        "${REPO_ROOT}/build/cargo_target/${HOST_ARCH}-unknown-linux-musl/release/pumice-vmm" \
        "${REPO_ROOT}/build/cargo_target/release/pumice-vmm" \
        "${REPO_ROOT}/build/cargo_target/debug/pumice-vmm" \
        "$(command -v pumice-vmm 2>/dev/null || true)"; do
        if [[ -n "${candidate}" && -x "${candidate}" ]]; then
            VMM_BIN="${candidate}"
            break
        fi
    done
fi
[[ -n "${VMM_BIN}" && -x "${VMM_BIN}" ]] || die "pumice-vmm binary not found (pass --vmm-bin)"

TMP_BASE="$(mktemp -d /tmp/pumice-smoke-boot.XXXXXX)"
trap 'rm -rf "${TMP_BASE}"' EXIT

smoke_boot_one() {
    local expected_fs="$1"
    local rootfs_name="rootfs.${expected_fs}"
    local rootfs="${ASSETS_DIR}/${rootfs_name}"
    [[ -f "${rootfs}" ]] || die "Missing ${rootfs_name}: ${rootfs}"

    if command -v jq >/dev/null 2>&1; then
        local expected_vmlinux_sha expected_rootfs_sha actual_vmlinux_sha actual_rootfs_sha
        expected_vmlinux_sha="$(jq -r '.assets.vmlinux.sha256' "${MANIFEST}")"
        expected_rootfs_sha="$(jq -r --arg name "${rootfs_name}" '.sha256[$name] // (if .assets.rootfs.filename == $name then .assets.rootfs.sha256 else empty end)' "${MANIFEST}")"
        actual_vmlinux_sha="$(sha256sum "${VMLINUX}" | awk '{print $1}')"
        actual_rootfs_sha="$(sha256sum "${rootfs}" | awk '{print $1}')"
        [[ "${expected_vmlinux_sha}" == "${actual_vmlinux_sha}" ]] || die "vmlinux SHA-256 mismatch"
        [[ -n "${expected_rootfs_sha}" ]] || die "manifest.json has no SHA-256 entry for ${rootfs_name}"
        [[ "${expected_rootfs_sha}" == "${actual_rootfs_sha}" ]] || die "${rootfs_name} SHA-256 mismatch"
        printf '[smoke-boot] Verified manifest.json SHA-256 digests (%s)\n' "${rootfs_name}"
    fi

    local rootfs_size pmem_alignment
    rootfs_size="$(stat -c '%s' "${rootfs}")"
    pmem_alignment=$((2 * 1024 * 1024))
    [[ $(( rootfs_size % pmem_alignment )) -eq 0 ]] || die "${rootfs_name} (${rootfs_size}B) is not 2 MiB aligned"
    if [[ "${expected_fs}" == "erofs" ]]; then
        local sb_magic blkszbits_hex feature_incompat
        sb_magic="$(od -An -tx1 -j1024 -N4 "${rootfs}" | tr -d ' \n')"
        [[ "${sb_magic}" == "e2e1f5e0" ]] || die "${rootfs_name} is not a valid EROFS image (magic=${sb_magic})"
        blkszbits_hex="$(od -An -tx1 -j1036 -N1 "${rootfs}" | tr -d ' \n')"
        [[ $(( 1 << 16#${blkszbits_hex} )) -eq 4096 ]] || die "${rootfs_name} block size is not 4096B (required for DAX)"
        feature_incompat="$(od -An -tu4 -j1104 -N4 "${rootfs}" | tr -d ' \n')"
        [[ $(( feature_incompat & 0x04 )) -ne 0 ]] || die "${rootfs_name} lacks EROFS_FEATURE_INCOMPAT_CHUNKED_FILE (feature_incompat=${feature_incompat})"
        [[ $(( feature_incompat & 0x32 )) -eq 0 ]] || die "${rootfs_name} has compressed incompat features incompatible with FS_DAX (feature_incompat=${feature_incompat})"
    fi

    if [[ -f "${VMLINUX_CFG}" ]]; then
        local erofs_missing=()
        local line
        while IFS= read -r line; do
            line="${line%%#*}"
            line="$(printf '%s' "${line}" | tr -d '[:space:]')"
            [[ -n "${line}" ]] || continue
            if ! grep -qxF "${line}" "${VMLINUX_CFG}"; then
                if [[ "${expected_fs}" == "ext4" && "${line}" == CONFIG_EROFS_FS* ]]; then
                    erofs_missing+=("${line}")
                else
                    die "Missing mandatory config in ${VMLINUX_CFG}: ${line}"
                fi
            fi
        done < "${FRAGMENT_FILE}"
        if [[ ${#erofs_missing[@]} -gt 0 ]]; then
            printf '[smoke-boot] WARNING: Pre-EROFS ext4 kernel config lacks (%s); rebuild vmlinux for EROFS support\n' "${erofs_missing[*]}"
        else
            printf '[smoke-boot] Verified all mandatory CONFIG_* flags in vmlinux.config (%s)\n' "${expected_fs}"
        fi
    fi

    local run_dir="${TMP_BASE}/${expected_fs}"
    mkdir -p "${run_dir}"

    local cfg_json="${run_dir}/vm-config.json"
    local console_raw="${run_dir}/console.raw"
    local console_log="${run_dir}/console.log"
    local vmm_log="${run_dir}/pumice-vmm.log"

    cat > "${cfg_json}" <<EOF
{
  "boot-source": {
    "kernel_image_path": "${VMLINUX}",
    "boot_args": "console=ttyS0 reboot=k panic=1 pci=off rootflags=dax init=/sbin/pumice-smoke-init pumice_smoke_poweroff=1"
  },
  "machine-config": {
    "vcpu_count": 1,
    "mem_size_mib": 128,
    "smt": false
  },
  "drives": [],
  "pmem": [
    {
      "id": "rootfs",
      "path_on_host": "${rootfs}",
      "root_device": true,
      "read_only": true
    }
  ],
  "entropy": {}
}
EOF

    printf '[smoke-boot] Booting pumice-vmm (%s) with %s over RO virtio-pmem + DAX...\n' "${VMM_BIN}" "${rootfs_name}"
    set +e
    timeout "${TIMEOUT_SEC}" "${VMM_BIN}" \
        --no-api \
        --config-file "${cfg_json}" \
        --log-path "${vmm_log}" \
        </dev/null >"${console_raw}" 2>&1
    local rc=$?
    set -e

    tr -d '\r' < "${console_raw}" > "${console_log}"

    if [[ "${rc}" -ne 0 ]]; then
        printf '[smoke-boot] pumice-vmm (%s) exited with code %d. VMM log:\n' "${expected_fs}" "${rc}" >&2
        tail -n 30 "${vmm_log}" >&2 || true
        printf '[smoke-boot] Console tail:\n' >&2
        tail -n 60 "${console_log}" >&2
        exit 1
    fi

    grep -q '^PUMICE_SMOKE_BOOT_OK$' "${console_log}" || {
        printf '[smoke-boot] Missing PUMICE_SMOKE_BOOT_OK in serial output (%s):\n' "${expected_fs}" >&2
        cat "${console_log}" >&2
        exit 1
    }
    grep -q '^PUMICE_SMOKE_OVERLAY_WRITE=ok$' "${console_log}" || die "Overlayfs write check failed (${expected_fs})"
    grep -q '^PUMICE_SMOKE_LOWER_RO=ok$' "${console_log}" || die "Lower rootfs RO check failed (${expected_fs})"
    grep -E "^PUMICE_SMOKE_PMEM_MOUNT=.*\b${expected_fs}\b.*\bro\b.*\bdax" "${console_log}" >/dev/null || {
        printf '[smoke-boot] Root pmem mount did not report %s + ro + dax:\n' "${expected_fs}" >&2
        grep '^PUMICE_SMOKE_' "${console_log}" >&2
        exit 1
    }
    if grep -qiE 'Kernel panic|DAX unsupported' "${console_log}"; then
        printf '[smoke-boot] Detected kernel panic or DAX error (%s):\n' "${expected_fs}" >&2
        cat "${console_log}" >&2
        exit 1
    fi

    printf '[smoke-boot] PASS (%s)! Serial boot summary:\n' "${expected_fs}"
    grep '^PUMICE_SMOKE_' "${console_log}"
}

for fs in "${FS_LIST[@]}"; do
    smoke_boot_one "${fs}"
done

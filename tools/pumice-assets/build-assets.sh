#!/usr/bin/env bash
# Reproducible offline base asset builder for Pumice MVP 1.
# Produces:
#   - vmlinux        (uncompressed x86_64 ELF or aarch64 PE Image with verified CONFIG_* flags)
#   - vmlinux.config (exact .config used to build/verify vmlinux)
#   - rootfs.ext4    (4 KiB block-size RO ext4 image padded to an exact 2 MiB multiple; default)
#   - rootfs.erofs   (optional 4 KiB chunk-deduped RO EROFS DAX image aligned to 2 MiB; --rootfs-fs erofs|both)
#   - manifest.json  (asset version, kernel cmdline, sizes, and SHA-256 digests)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
FRAGMENT_FILE="${SCRIPT_DIR}/kernel.fragment"
SMOKE_INIT_FILE="${SCRIPT_DIR}/smoke-init.sh"

PMEM_ALIGNMENT=$((2 * 1024 * 1024)) # 2 MiB (Pmem::ALIGNMENT in Firecracker)
EXT4_BLOCK_SIZE=4096               # Required by ext4 FS_DAX on 4 KiB PAGE_SIZE (x86_64 & arm64 4K)
EROFS_BLOCK_SIZE=4096              # Required by EROFS FS_DAX on 4 KiB PAGE_SIZE (x86_64 & arm64 4K)
EROFS_CHUNK_SIZE=4096              # 4 KiB chunk-based layout for EROFS S_DAX + content-addressed block dedup

DEFAULT_OUTPUT_DIR="${PUMICE_ASSETS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/pumice/assets/default}"
DEFAULT_CACHE_DIR="${PUMICE_ASSETS_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/pumice-assets}"
DEFAULT_ARCH="x86_64"
DEFAULT_KERNEL_VERSION="6.18.65"
DEFAULT_ALPINE_VERSION="3.24.4"
DEFAULT_ASSET_VERSION="mvp1-v1"
DEFAULT_KERNEL_CMDLINE="console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet cryptomgr.notests=1"

OUTPUT_DIR="${DEFAULT_OUTPUT_DIR}"
CACHE_DIR="${DEFAULT_CACHE_DIR}"
TARGET_ARCH="${DEFAULT_ARCH}"
KERNEL_VERSION="${DEFAULT_KERNEL_VERSION}"
ALPINE_VERSION="${DEFAULT_ALPINE_VERSION}"
ASSET_VERSION="${DEFAULT_ASSET_VERSION}"
BASE_CONFIG=""
KERNEL_SRC=""
PREBUILT_VMLINUX=""
PREBUILT_CONFIG=""
SKIP_KERNEL=0
AGENT_BIN=""
ROOTFS_SIZE_MB=""
ROOTFS_FS="ext4"
USE_DOCKER=1
JOBS="$(nproc)"

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build and verify Pumice MVP 1 offline base assets (vmlinux, 2 MiB-aligned RO rootfs, manifest.json).

Options:
  --arch <arch>            Target guest architecture: x86_64 (default) or aarch64
  --output-dir <dir>       Output directory (default: ${DEFAULT_OUTPUT_DIR})
  --cache-dir <dir>        Build/download cache directory (default: ${DEFAULT_CACHE_DIR})
  --kernel-version <ver>   Linux kernel version to build (default: ${DEFAULT_KERNEL_VERSION})
  --base-config <path>     Base kernel config (default: matching Firecracker CI config)
  --kernel-src <dir>       Existing unpacked Linux source tree (skip download)
  --vmlinux <path>         Use existing vmlinux (still verifies --kernel-config against arch fragment)
  --kernel-config <path>   Kernel .config accompanying --vmlinux (default: <vmlinux>.config)
  --skip-kernel            Reuse existing vmlinux + vmlinux.config in --output-dir (still verifies .config)
  --alpine-version <ver>   Alpine version for rootfs (default: ${DEFAULT_ALPINE_VERSION})
  --rootfs-fs <fs>         Rootfs filesystem format: ext4 (default), erofs, or both
  --rootfs-size-mb <mb>    Override rootfs image size in MiB (rounded up to exact 2 MiB multiple)
  --agent-bin <path>       Embed static target-arch pumice-agent binary at /sbin/pumice-agent
  --no-docker              Build rootfs without Docker (uses alpine-minirootfs + fakeroot + host mkfs)
  --asset-version <ver>    Asset version recorded in manifest.json (default: ${DEFAULT_ASSET_VERSION})
  --jobs <n>               Parallel make jobs (default: ${JOBS})
  -h, --help               Show this help message
EOF
}

log() {
    printf '[pumice-assets] %s\n' "$*"
}

die() {
    printf '[pumice-assets] ERROR: %s\n' "$*" >&2
    exit 1
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

require_arg() {
    [[ $# -ge 2 && -n "$2" ]] || die "Missing value for $1 (use --help)"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --arch) require_arg "$1" "${2:-}"; TARGET_ARCH="$2"; shift 2 ;;
        --output-dir) require_arg "$1" "${2:-}"; OUTPUT_DIR="$2"; shift 2 ;;
        --cache-dir) require_arg "$1" "${2:-}"; CACHE_DIR="$2"; shift 2 ;;
        --kernel-version) require_arg "$1" "${2:-}"; KERNEL_VERSION="$2"; shift 2 ;;
        --base-config) require_arg "$1" "${2:-}"; BASE_CONFIG="$2"; shift 2 ;;
        --kernel-src) require_arg "$1" "${2:-}"; KERNEL_SRC="$2"; shift 2 ;;
        --vmlinux) require_arg "$1" "${2:-}"; PREBUILT_VMLINUX="$2"; shift 2 ;;
        --kernel-config) require_arg "$1" "${2:-}"; PREBUILT_CONFIG="$2"; shift 2 ;;
        --skip-kernel) SKIP_KERNEL=1; shift ;;
        --alpine-version) require_arg "$1" "${2:-}"; ALPINE_VERSION="$2"; shift 2 ;;
        --rootfs-fs) require_arg "$1" "${2:-}"; ROOTFS_FS="$2"; shift 2 ;;
        --rootfs-size-mb) require_arg "$1" "${2:-}"; ROOTFS_SIZE_MB="$2"; shift 2 ;;
        --agent-bin) require_arg "$1" "${2:-}"; AGENT_BIN="$2"; shift 2 ;;
        --no-docker) USE_DOCKER=0; shift ;;
        --asset-version) require_arg "$1" "${2:-}"; ASSET_VERSION="$2"; shift 2 ;;
        --jobs) require_arg "$1" "${2:-}"; JOBS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1 (use --help)" ;;
    esac
done

case "${TARGET_ARCH}" in
    x86_64)
        FRAGMENT_FILE="${SCRIPT_DIR}/kernel.fragment"
        KERNEL_MAKE_ARCH="x86_64"
        KERNEL_IMAGE_TARGET="vmlinux"
        KERNEL_IMAGE_REL_PATH="vmlinux"
        KERNEL_RELEASE_PREFIX="^# Linux/x86 "
        DEFAULT_KERNEL_CMDLINE="console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet cryptomgr.notests=1"
        ;;
    aarch64)
        FRAGMENT_FILE="${SCRIPT_DIR}/kernel-aarch64.fragment"
        KERNEL_MAKE_ARCH="arm64"
        KERNEL_IMAGE_TARGET="Image"
        KERNEL_IMAGE_REL_PATH="arch/arm64/boot/Image"
        KERNEL_RELEASE_PREFIX="^# Linux/arm64 "
        DEFAULT_KERNEL_CMDLINE="console=ttyAMA0 panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet cryptomgr.notests=1"
        ;;
    *)
        die "Unsupported --arch '${TARGET_ARCH}' (expected: x86_64 or aarch64)"
        ;;
esac

case "${ROOTFS_FS}" in
    ext4|erofs|both) ;;
    *) die "Unsupported --rootfs-fs '${ROOTFS_FS}' (expected: ext4, erofs, or both)" ;;
esac
[[ -f "${FRAGMENT_FILE}" ]] || die "Missing kernel fragment: ${FRAGMENT_FILE}"
[[ -f "${SMOKE_INIT_FILE}" ]] || die "Missing smoke init script: ${SMOKE_INIT_FILE}"

require_cmd sha256sum
require_cmd stat
require_cmd awk
require_cmd grep

mkdir -p "${OUTPUT_DIR}" "${CACHE_DIR}"
OUTPUT_DIR="$(cd "${OUTPUT_DIR}" && pwd)"
CACHE_DIR="$(cd "${CACHE_DIR}" && pwd)"

if [[ -n "${AGENT_BIN}" ]]; then
    [[ -f "${AGENT_BIN}" ]] || die "--agent-bin file not found: ${AGENT_BIN}"
    AGENT_BIN="$(cd "$(dirname "${AGENT_BIN}")" && pwd)/$(basename "${AGENT_BIN}")"
    # Verify ELF magic bytes (7f 45 4c 46) and target e_machine (LE: 3e00=x86_64, b700=aarch64)
    ELF_MAGIC="$(od -An -tx1 -N4 "${AGENT_BIN}" | tr -d ' \n')"
    [[ "${ELF_MAGIC}" == "7f454c46" ]] || die "--agent-bin is not an ELF binary: ${AGENT_BIN}"
    ELF_MACHINE="$(od -An -tx1 -j18 -N2 "${AGENT_BIN}" | tr -d ' \n')"
    if [[ "${TARGET_ARCH}" == "x86_64" && "${ELF_MACHINE}" != "3e00" ]]; then
        die "--agent-bin ELF e_machine=${ELF_MACHINE} does not match --arch x86_64 (expected 3e00): ${AGENT_BIN}"
    elif [[ "${TARGET_ARCH}" == "aarch64" && "${ELF_MACHINE}" != "b700" ]]; then
        die "--agent-bin ELF e_machine=${ELF_MACHINE} does not match --arch aarch64 (expected b700): ${AGENT_BIN}"
    fi
fi

# Verify every mandatory CONFIG_*=y symbol in kernel.fragment is enabled in the target .config.
# Pass require_erofs=0 when reusing a prebuilt kernel solely for an ext4 rootfs rebuild so older
# pre-EROFS ext4 assets remain usable while newly built kernels and EROFS builds strictly require EROFS.
verify_kernel_config() {
    local cfg="$1"
    local require_erofs="${2:-1}"
    [[ -f "${cfg}" ]] || die "Kernel config not found: ${cfg}"

    local missing=()
    local erofs_missing=()
    local line
    while IFS= read -r line; do
        # Strip comments and blank lines
        line="${line%%#*}"
        line="$(printf '%s' "${line}" | tr -d '[:space:]')"
        [[ -n "${line}" ]] || continue
        if ! grep -qxF "${line}" "${cfg}"; then
            if [[ "${require_erofs}" -eq 0 && "${line}" == CONFIG_EROFS_FS* ]]; then
                erofs_missing+=("${line}")
            else
                missing+=("${line}")
            fi
        fi
    done < "${FRAGMENT_FILE}"

    if [[ ${#missing[@]} -gt 0 ]]; then
        printf '[pumice-assets] ERROR: Kernel config %s is missing mandatory symbols:\n' "${cfg}" >&2
        printf '  - %s\n' "${missing[@]}" >&2
        exit 1
    fi

    if [[ ${#erofs_missing[@]} -gt 0 ]]; then
        log "WARNING: Reused ext4-only kernel config ${cfg} lacks EROFS symbols (${erofs_missing[*]}); rebuild vmlinux before using --rootfs-fs erofs|both"
    else
        local count
        count="$(grep -cE '^CONFIG_[A-Z0-9_]+=' "${FRAGMENT_FILE}")"
        log "Verified all ${count} mandatory CONFIG_* symbols in ${cfg}"
    fi
}

resolve_base_config() {
    if [[ -n "${BASE_CONFIG}" ]]; then
        [[ -f "${BASE_CONFIG}" ]] || die "Base kernel config not found: ${BASE_CONFIG}"
        printf '%s' "${BASE_CONFIG}"
        return
    fi

    local major_minor
    major_minor="$(printf '%s' "${KERNEL_VERSION}" | awk -F. '{print $1 "." $2}')"
    local candidate="${REPO_ROOT}/resources/guest_configs/microvm-kernel-ci-${TARGET_ARCH}-${major_minor}.config"
    if [[ -f "${candidate}" ]]; then
        printf '%s' "${candidate}"
        return
    fi

    # Fallback to latest Firecracker CI config for target arch
    candidate="${REPO_ROOT}/resources/guest_configs/microvm-kernel-ci-${TARGET_ARCH}-6.18.config"
    [[ -f "${candidate}" ]] || die "Could not locate Firecracker ${TARGET_ARCH} base kernel config"
    printf '%s' "${candidate}"
}

build_or_verify_kernel() {
    local out_vmlinux="${OUTPUT_DIR}/vmlinux"
    local out_config="${OUTPUT_DIR}/vmlinux.config"

    local require_erofs_prebuilt=1
    if [[ "${ROOTFS_FS}" == "ext4" ]]; then
        require_erofs_prebuilt=0
    fi

    if [[ -n "${PREBUILT_VMLINUX}" ]]; then
        [[ -f "${PREBUILT_VMLINUX}" ]] || die "--vmlinux not found: ${PREBUILT_VMLINUX}"
        local cfg="${PREBUILT_CONFIG:-${PREBUILT_VMLINUX}.config}"
        verify_kernel_config "${cfg}" "${require_erofs_prebuilt}"
        if [[ "$(realpath "${PREBUILT_VMLINUX}")" != "$(realpath -m "${out_vmlinux}")" ]]; then
            cp -f "${PREBUILT_VMLINUX}" "${out_vmlinux}"
        fi
        if [[ "$(realpath "${cfg}")" != "$(realpath -m "${out_config}")" ]]; then
            cp -f "${cfg}" "${out_config}"
        fi
        BUILT_KERNEL_RELEASE="$(grep -m1 "${KERNEL_RELEASE_PREFIX}" "${out_config}" | awk '{print $3}' || true)"
        BUILT_KERNEL_RELEASE="${BUILT_KERNEL_RELEASE:-${KERNEL_VERSION}}"
        log "Using verified prebuilt vmlinux: ${out_vmlinux} (${BUILT_KERNEL_RELEASE})"
        return
    fi

    if [[ "${SKIP_KERNEL}" -eq 1 ]]; then
        [[ -f "${out_vmlinux}" ]] || die "--skip-kernel specified, but ${out_vmlinux} does not exist"
        [[ -f "${out_config}" ]] || die "--skip-kernel specified, but ${out_config} does not exist"
        verify_kernel_config "${out_config}" "${require_erofs_prebuilt}"
        BUILT_KERNEL_RELEASE="$(grep -m1 "${KERNEL_RELEASE_PREFIX}" "${out_config}" | awk '{print $3}' || true)"
        BUILT_KERNEL_RELEASE="${BUILT_KERNEL_RELEASE:-${KERNEL_VERSION}}"
        log "Reusing verified vmlinux in ${out_vmlinux} (${BUILT_KERNEL_RELEASE})"
        return
    fi

    for cmd in gcc make bc flex bison perl tar xz curl; do
        require_cmd "${cmd}"
    done

    local make_arch_args=("ARCH=${KERNEL_MAKE_ARCH}")
    local host_arch
    host_arch="$(uname -m)"
    if [[ "${host_arch}" != "${TARGET_ARCH}" ]]; then
        local default_cross="${TARGET_ARCH}-linux-gnu-"
        local cross="${CROSS_COMPILE:-${default_cross}}"
        require_cmd "${cross}gcc"
        make_arch_args+=("CROSS_COMPILE=${cross}")
    fi

    local base_cfg
    base_cfg="$(resolve_base_config)"
    log "Building Linux ${KERNEL_VERSION} for ${TARGET_ARCH} (base config: ${base_cfg})"

    local src_dir="${KERNEL_SRC}"
    if [[ -z "${src_dir}" ]]; then
        local major="${KERNEL_VERSION%%.*}"
        local tarball="${CACHE_DIR}/linux-${KERNEL_VERSION}.tar.xz"
        local url="https://cdn.kernel.org/pub/linux/kernel/v${major}.x/linux-${KERNEL_VERSION}.tar.xz"
        if [[ ! -f "${tarball}" ]]; then
            log "Downloading ${url}"
            curl -fL --retry 3 --retry-delay 2 -o "${tarball}.part" "${url}"
            mv -f "${tarball}.part" "${tarball}"
        fi
        src_dir="${CACHE_DIR}/linux-${KERNEL_VERSION}"
        if [[ ! -f "${src_dir}/Makefile" ]]; then
            log "Extracting ${tarball} to ${CACHE_DIR}"
            rm -rf "${src_dir}"
            tar -C "${CACHE_DIR}" -xf "${tarball}"
        fi
    fi

    local build_dir="${CACHE_DIR}/build-${TARGET_ARCH}-${KERNEL_VERSION}"
    mkdir -p "${build_dir}"

    # Concatenate base config and mandatory fragment; later values override earlier ones.
    awk 1 "${base_cfg}" "${FRAGMENT_FILE}" > "${build_dir}/.config"
    make -C "${src_dir}" O="${build_dir}" "${make_arch_args[@]}" olddefconfig

    # Fail fast before compilation if Kconfig dropped any required option.
    verify_kernel_config "${build_dir}/.config"

    log "Compiling ${KERNEL_IMAGE_TARGET} (${TARGET_ARCH}) with -j${JOBS}..."
    make -C "${src_dir}" O="${build_dir}" "${make_arch_args[@]}" -j"${JOBS}" "${KERNEL_IMAGE_TARGET}"

    verify_kernel_config "${build_dir}/.config"

    cp -f "${build_dir}/${KERNEL_IMAGE_REL_PATH}" "${out_vmlinux}"
    cp -f "${build_dir}/.config" "${out_config}"
    if [[ -f "${build_dir}/include/config/kernel.release" ]]; then
        BUILT_KERNEL_RELEASE="$(cat "${build_dir}/include/config/kernel.release")"
    else
        BUILT_KERNEL_RELEASE="${KERNEL_VERSION}"
    fi
    log "Built vmlinux (${BUILT_KERNEL_RELEASE}): ${out_vmlinux}"
}

build_rootfs_docker() {
    local alpine_branch
    alpine_branch="$(printf '%s' "${ALPINE_VERSION}" | awk -F. '{print $1 "." $2}')"
    local image="alpine:${alpine_branch}"

    log "Building Alpine ${alpine_branch} RO rootfs (${ROOTFS_FS}) via Docker (${image})"

    local docker_args=(
        run --rm -i
        -e "PUMICE_TARGET_ARCH=${TARGET_ARCH}"
        -e "PUMICE_ROOTFS_FS=${ROOTFS_FS}"
        -e "PUMICE_ROOTFS_SIZE_MB=${ROOTFS_SIZE_MB}"
        -e "PUMICE_PMEM_ALIGNMENT=${PMEM_ALIGNMENT}"
        -e "PUMICE_EXT4_BLOCK_SIZE=${EXT4_BLOCK_SIZE}"
        -e "PUMICE_EROFS_BLOCK_SIZE=${EROFS_BLOCK_SIZE}"
        -e "PUMICE_EROFS_CHUNK_SIZE=${EROFS_CHUNK_SIZE}"
        -e "PUMICE_HOST_UID=$(id -u)"
        -e "PUMICE_HOST_GID=$(id -g)"
        -v "${OUTPUT_DIR}:/out"
        -v "${SMOKE_INIT_FILE}:/in/smoke-init.sh:ro"
    )
    if [[ "${TARGET_ARCH}" == "aarch64" && "$(uname -m)" != "aarch64" ]]; then
        docker_args+=(--platform linux/arm64)
    elif [[ "${TARGET_ARCH}" == "x86_64" && "$(uname -m)" != "x86_64" ]]; then
        docker_args+=(--platform linux/amd64)
    fi
    if [[ -n "${AGENT_BIN}" ]]; then
        docker_args+=(-v "${AGENT_BIN}:/in/pumice-agent:ro")
    fi

    docker "${docker_args[@]}" "${image}" /bin/sh -eu <<'DOCKER_EOF'
MKFS_PKGS=""
case "${PUMICE_ROOTFS_FS}" in
    ext4) MKFS_PKGS="e2fsprogs" ;;
    erofs) MKFS_PKGS="erofs-utils" ;;
    both) MKFS_PKGS="e2fsprogs erofs-utils" ;;
esac
# shellcheck disable=SC2086
apk add --no-cache ${MKFS_PKGS} >/dev/null

ROOTFS=/tmp/pumice-rootfs
rm -rf "${ROOTFS}"
mkdir -p "${ROOTFS}"

# Install minimal Alpine base + coding-agent toolchain into clean target root
apk --root "${ROOTFS}" \
    --initdb \
    --arch "${PUMICE_TARGET_ARCH}" \
    --keys-dir /etc/apk/keys \
    --repositories-file /etc/apk/repositories \
    add --no-cache \
    alpine-baselayout \
    busybox \
    busybox-binsh \
    coreutils \
    diffutils \
    patch \
    tar \
    gzip \
    git \
    ca-certificates >/dev/null

# Ensure standard mount points and Pumice overlay directories exist
mkdir -p \
    "${ROOTFS}/dev" \
    "${ROOTFS}/dev/pts" \
    "${ROOTFS}/proc" \
    "${ROOTFS}/sys" \
    "${ROOTFS}/tmp" \
    "${ROOTFS}/run" \
    "${ROOTFS}/mnt/rw" \
    "${ROOTFS}/mnt/merged" \
    "${ROOTFS}/workspace" \
    "${ROOTFS}/root" \
    "${ROOTFS}/sbin"
chmod 1777 "${ROOTFS}/tmp"

printf 'pumice\n' > "${ROOTFS}/etc/hostname"
cat > "${ROOTFS}/etc/hosts" <<'HOSTS'
127.0.0.1 localhost pumice
::1       localhost pumice
HOSTS

# Install smoke-test init script (always available at /sbin/pumice-smoke-init)
install -m 0755 /in/smoke-init.sh "${ROOTFS}/sbin/pumice-smoke-init"

if [ -f /in/pumice-agent ]; then
    install -m 0755 /in/pumice-agent "${ROOTFS}/sbin/pumice-agent"
    ln -sf /sbin/pumice-agent "${ROOTFS}/sbin/init"
else
    ln -sf /sbin/pumice-smoke-init "${ROOTFS}/sbin/init"
    ln -sf /sbin/pumice-smoke-init "${ROOTFS}/sbin/pumice-agent"
fi

# Strip apk caches to keep the RO rootfs compact
rm -rf "${ROOTFS}/var/cache/apk/"* "${ROOTFS}/tmp/"*

if [ "${PUMICE_ROOTFS_FS}" = "ext4" ] || [ "${PUMICE_ROOTFS_FS}" = "both" ]; then
    CONTENT_KB="$(du -sk "${ROOTFS}" | awk '{print $1}')"
    if [ -n "${PUMICE_ROOTFS_SIZE_MB}" ]; then
        SIZE_BYTES=$(( PUMICE_ROOTFS_SIZE_MB * 1024 * 1024 ))
    else
        PADDED_KB=$(( CONTENT_KB + (CONTENT_KB * 35 / 100) + 32768 ))
        if [ "${PADDED_KB}" -lt 65536 ]; then
            PADDED_KB=65536
        fi
        SIZE_BYTES=$(( PADDED_KB * 1024 ))
    fi
    ALIGNED_BYTES=$(( ((SIZE_BYTES + PUMICE_PMEM_ALIGNMENT - 1) / PUMICE_PMEM_ALIGNMENT) * PUMICE_PMEM_ALIGNMENT ))

    TMP_IMG="/out/.rootfs.ext4.tmp"
    rm -f "${TMP_IMG}"
    truncate -s "${ALIGNED_BYTES}" "${TMP_IMG}"

    # 4 KiB block size is mandatory for ext4 FS_DAX on x86_64; ^has_journal keeps RO pmem mounts clean.
    mkfs.ext4 -q -F \
        -b "${PUMICE_EXT4_BLOCK_SIZE}" \
        -L pumice-rootfs \
        -O ^has_journal \
        -d "${ROOTFS}" \
        "${TMP_IMG}"

    e2fsck -fn "${TMP_IMG}" >/dev/null
    chown "${PUMICE_HOST_UID}:${PUMICE_HOST_GID}" "${TMP_IMG}"
    mv -f "${TMP_IMG}" /out/rootfs.ext4
fi

if [ "${PUMICE_ROOTFS_FS}" = "erofs" ] || [ "${PUMICE_ROOTFS_FS}" = "both" ]; then
    TMP_EROFS="/out/.rootfs.erofs.tmp"
    rm -f "${TMP_EROFS}"
    ALIGN_BLKS=$(( PUMICE_PMEM_ALIGNMENT / PUMICE_EROFS_BLOCK_SIZE ))
    EXTRA_OPTS=""
    if mkfs.erofs --help 2>&1 | grep -q -- '--fsalignblks'; then
        EXTRA_OPTS="--fsalignblks=${ALIGN_BLKS}"
    fi
    # Uncompressed 4 KiB block + 4 KiB chunk-based layout with noinline_data guarantees
    # EROFS_INODE_CHUNK_BASED so Linux sets S_DAX on all regular files while deduplicating
    # identical 4 KiB blocks.
    # shellcheck disable=SC2086
    mkfs.erofs -d 1 \
        -b "${PUMICE_EROFS_BLOCK_SIZE}" \
        -L pumice-rootfs \
        --chunksize="${PUMICE_EROFS_CHUNK_SIZE}" \
        -E noinline_data \
        ${EXTRA_OPTS} \
        "${TMP_EROFS}" "${ROOTFS}"

    ACTUAL_BYTES="$(stat -c '%s' "${TMP_EROFS}")"
    TARGET_BYTES="${ACTUAL_BYTES}"
    if [ -n "${PUMICE_ROOTFS_SIZE_MB}" ]; then
        REQ_BYTES=$(( PUMICE_ROOTFS_SIZE_MB * 1024 * 1024 ))
        if [ "${REQ_BYTES}" -lt "${ACTUAL_BYTES}" ]; then
            echo "ERROR: --rootfs-size-mb (${REQ_BYTES}B) is smaller than built EROFS image (${ACTUAL_BYTES}B)" >&2
            exit 1
        fi
        TARGET_BYTES="${REQ_BYTES}"
    fi
    ALIGNED_BYTES=$(( ((TARGET_BYTES + PUMICE_PMEM_ALIGNMENT - 1) / PUMICE_PMEM_ALIGNMENT) * PUMICE_PMEM_ALIGNMENT ))
    if [ "${ACTUAL_BYTES}" -ne "${ALIGNED_BYTES}" ]; then
        truncate -s "${ALIGNED_BYTES}" "${TMP_EROFS}"
    fi

    fsck.erofs "${TMP_EROFS}" >/dev/null
    chown "${PUMICE_HOST_UID}:${PUMICE_HOST_GID}" "${TMP_EROFS}"
    mv -f "${TMP_EROFS}" /out/rootfs.erofs
fi
DOCKER_EOF
}

build_rootfs_nodocker() {
    for cmd in curl tar truncate; do
        require_cmd "${cmd}"
    done
    if [[ "${ROOTFS_FS}" == "ext4" || "${ROOTFS_FS}" == "both" ]]; then
        require_cmd mkfs.ext4
        require_cmd e2fsck
    fi
    if [[ "${ROOTFS_FS}" == "erofs" || "${ROOTFS_FS}" == "both" ]]; then
        require_cmd mkfs.erofs
    fi

    local alpine_branch
    alpine_branch="$(printf '%s' "${ALPINE_VERSION}" | awk -F. '{print $1 "." $2}')"
    local tarball_name="alpine-minirootfs-${ALPINE_VERSION}-${TARGET_ARCH}.tar.gz"
    local tarball="${CACHE_DIR}/${tarball_name}"
    local url="https://dl-cdn.alpinelinux.org/alpine/v${alpine_branch}/releases/${TARGET_ARCH}/${tarball_name}"

    if [[ ! -f "${tarball}" ]]; then
        log "Downloading ${url}"
        curl -fL --retry 3 --retry-delay 2 -o "${tarball}.part" "${url}"
        mv -f "${tarball}.part" "${tarball}"
    fi

    local work_dir
    work_dir="$(mktemp -d "${CACHE_DIR}/rootfs-staging.XXXXXX")"
    trap 'rm -rf "${work_dir:-}"; trap - RETURN' RETURN

    local rootfs="${work_dir}/rootfs"
    mkdir -p "${rootfs}"

    local fakeroot_prefix=()
    if [[ "$(id -u)" -ne 0 ]]; then
        require_cmd fakeroot
        fakeroot_prefix=(fakeroot)
    fi

    local tmp_ext4="${OUTPUT_DIR}/.rootfs.ext4.tmp"
    local tmp_erofs="${OUTPUT_DIR}/.rootfs.erofs.tmp"
    rm -f "${tmp_ext4}" "${tmp_erofs}"

    "${fakeroot_prefix[@]}" /bin/sh -eu -s -- \
        "${tarball}" "${rootfs}" "${SMOKE_INIT_FILE}" "${AGENT_BIN}" \
        "${ROOTFS_FS}" "${tmp_ext4}" "${tmp_erofs}" \
        "${ROOTFS_SIZE_MB}" "${PMEM_ALIGNMENT}" "${EXT4_BLOCK_SIZE}" \
        "${EROFS_BLOCK_SIZE}" "${EROFS_CHUNK_SIZE}" <<'STAGE_EOF'
TARBALL="$1"
ROOTFS="$2"
SMOKE_INIT="$3"
AGENT_BIN="$4"
ROOTFS_FS="$5"
TMP_EXT4="$6"
TMP_EROFS="$7"
ROOTFS_SIZE_MB="$8"
PMEM_ALIGNMENT="$9"
shift 9
EXT4_BLOCK_SIZE="$1"
EROFS_BLOCK_SIZE="$2"
EROFS_CHUNK_SIZE="$3"

tar -xzf "${TARBALL}" -C "${ROOTFS}"
mkdir -p \
    "${ROOTFS}/dev" \
    "${ROOTFS}/dev/pts" \
    "${ROOTFS}/proc" \
    "${ROOTFS}/sys" \
    "${ROOTFS}/tmp" \
    "${ROOTFS}/run" \
    "${ROOTFS}/mnt/rw" \
    "${ROOTFS}/mnt/merged" \
    "${ROOTFS}/workspace" \
    "${ROOTFS}/root" \
    "${ROOTFS}/sbin"
chmod 1777 "${ROOTFS}/tmp"

printf 'pumice\n' > "${ROOTFS}/etc/hostname"
cat > "${ROOTFS}/etc/hosts" <<'HOSTS'
127.0.0.1 localhost pumice
::1       localhost pumice
HOSTS

install -m 0755 "${SMOKE_INIT}" "${ROOTFS}/sbin/pumice-smoke-init"
if [ -n "${AGENT_BIN}" ]; then
    install -m 0755 "${AGENT_BIN}" "${ROOTFS}/sbin/pumice-agent"
    ln -sf /sbin/pumice-agent "${ROOTFS}/sbin/init"
else
    ln -sf /sbin/pumice-smoke-init "${ROOTFS}/sbin/init"
    ln -sf /sbin/pumice-smoke-init "${ROOTFS}/sbin/pumice-agent"
fi

if [ "${ROOTFS_FS}" = "ext4" ] || [ "${ROOTFS_FS}" = "both" ]; then
    CONTENT_KB="$(du -sk "${ROOTFS}" | awk '{print $1}')"
    if [ -n "${ROOTFS_SIZE_MB}" ]; then
        SIZE_BYTES=$(( ROOTFS_SIZE_MB * 1024 * 1024 ))
    else
        PADDED_KB=$(( CONTENT_KB + (CONTENT_KB * 35 / 100) + 32768 ))
        if [ "${PADDED_KB}" -lt 65536 ]; then
            PADDED_KB=65536
        fi
        SIZE_BYTES=$(( PADDED_KB * 1024 ))
    fi
    ALIGNED_BYTES=$(( ((SIZE_BYTES + PMEM_ALIGNMENT - 1) / PMEM_ALIGNMENT) * PMEM_ALIGNMENT ))

    truncate -s "${ALIGNED_BYTES}" "${TMP_EXT4}"
    mkfs.ext4 -q -F \
        -b "${EXT4_BLOCK_SIZE}" \
        -L pumice-rootfs \
        -O ^has_journal \
        -d "${ROOTFS}" \
        "${TMP_EXT4}"
fi

if [ "${ROOTFS_FS}" = "erofs" ] || [ "${ROOTFS_FS}" = "both" ]; then
    ALIGN_BLKS=$(( PMEM_ALIGNMENT / EROFS_BLOCK_SIZE ))
    EXTRA_OPTS=""
    if mkfs.erofs --help 2>&1 | grep -q -- '--fsalignblks'; then
        EXTRA_OPTS="--fsalignblks=${ALIGN_BLKS}"
    fi
    # shellcheck disable=SC2086
    mkfs.erofs -d 1 \
        -b "${EROFS_BLOCK_SIZE}" \
        -L pumice-rootfs \
        --chunksize="${EROFS_CHUNK_SIZE}" \
        -E noinline_data \
        ${EXTRA_OPTS} \
        "${TMP_EROFS}" "${ROOTFS}"

    ACTUAL_BYTES="$(stat -c '%s' "${TMP_EROFS}")"
    TARGET_BYTES="${ACTUAL_BYTES}"
    if [ -n "${ROOTFS_SIZE_MB}" ]; then
        REQ_BYTES=$(( ROOTFS_SIZE_MB * 1024 * 1024 ))
        if [ "${REQ_BYTES}" -lt "${ACTUAL_BYTES}" ]; then
            echo "ERROR: --rootfs-size-mb (${REQ_BYTES}B) is smaller than built EROFS image (${ACTUAL_BYTES}B)" >&2
            exit 1
        fi
        TARGET_BYTES="${REQ_BYTES}"
    fi
    ALIGNED_BYTES=$(( ((TARGET_BYTES + PMEM_ALIGNMENT - 1) / PMEM_ALIGNMENT) * PMEM_ALIGNMENT ))
    if [ "${ACTUAL_BYTES}" -ne "${ALIGNED_BYTES}" ]; then
        truncate -s "${ALIGNED_BYTES}" "${TMP_EROFS}"
    fi
fi
STAGE_EOF

    if [[ "${ROOTFS_FS}" == "ext4" || "${ROOTFS_FS}" == "both" ]]; then
        e2fsck -fn "${tmp_ext4}" >/dev/null
        mv -f "${tmp_ext4}" "${OUTPUT_DIR}/rootfs.ext4"
    fi
    if [[ "${ROOTFS_FS}" == "erofs" || "${ROOTFS_FS}" == "both" ]]; then
        if command -v fsck.erofs >/dev/null 2>&1; then
            fsck.erofs "${tmp_erofs}" >/dev/null
        fi
        mv -f "${tmp_erofs}" "${OUTPUT_DIR}/rootfs.erofs"
    fi
}

verify_rootfs_ext4() {
    local rootfs="$1"
    [[ -f "${rootfs}" ]] || die "rootfs.ext4 was not created: ${rootfs}"

    local size_bytes
    size_bytes="$(stat -c '%s' "${rootfs}")"
    [[ "${size_bytes}" -gt 0 ]] || die "rootfs.ext4 is empty"
    if [[ $(( size_bytes % PMEM_ALIGNMENT )) -ne 0 ]]; then
        die "rootfs.ext4 size (${size_bytes}) is not an exact multiple of 2 MiB (${PMEM_ALIGNMENT})"
    fi

    if command -v dumpe2fs >/dev/null 2>&1; then
        local blk_size
        blk_size="$(dumpe2fs -h "${rootfs}" 2>/dev/null | awk -F: '/^Block size:/ {gsub(/[[:space:]]/, "", $2); print $2}')"
        [[ "${blk_size}" == "${EXT4_BLOCK_SIZE}" ]] || die "rootfs.ext4 block size is ${blk_size}, expected ${EXT4_BLOCK_SIZE} for DAX"
    fi

    if command -v e2fsck >/dev/null 2>&1; then
        e2fsck -fn "${rootfs}" >/dev/null || die "e2fsck failed on ${rootfs}"
    fi

    log "Verified rootfs.ext4: ${size_bytes} bytes ($(( size_bytes / 1048576 )) MiB, 2 MiB-aligned, 4096B blocks)"
}

verify_rootfs_erofs() {
    local rootfs="$1"
    [[ -f "${rootfs}" ]] || die "rootfs.erofs was not created: ${rootfs}"

    local size_bytes
    size_bytes="$(stat -c '%s' "${rootfs}")"
    [[ "${size_bytes}" -gt 0 ]] || die "rootfs.erofs is empty"
    if [[ $(( size_bytes % PMEM_ALIGNMENT )) -ne 0 ]]; then
        die "rootfs.erofs size (${size_bytes}) is not an exact multiple of 2 MiB (${PMEM_ALIGNMENT})"
    fi

    # Verify EROFS superblock magic (0xE0F5E1E2 LE at offset 1024), blkszbits == 12 (4096B at
    # offset 1036), and DAX-compatible uncompressed chunked layout in feature_incompat (offset 1104):
    # CHUNKED_FILE (0x04) set and no compression incompat flags (COMPR_CFGS 0x02 | ZTAILPACKING 0x10 | FRAGMENTS 0x20).
    local sb_magic blkszbits_hex blk_size feature_incompat
    sb_magic="$(od -An -tx1 -j1024 -N4 "${rootfs}" | tr -d ' \n')"
    [[ "${sb_magic}" == "e2e1f5e0" ]] || die "rootfs.erofs superblock magic mismatch (got ${sb_magic}, expected e2e1f5e0)"
    blkszbits_hex="$(od -An -tx1 -j1036 -N1 "${rootfs}" | tr -d ' \n')"
    blk_size=$(( 1 << 16#${blkszbits_hex} ))
    [[ "${blk_size}" -eq "${EROFS_BLOCK_SIZE}" ]] || die "rootfs.erofs block size is ${blk_size}, expected ${EROFS_BLOCK_SIZE} for DAX"
    feature_incompat="$(od -An -tu4 -j1104 -N4 "${rootfs}" | tr -d ' \n')"
    [[ $(( feature_incompat & 0x04 )) -ne 0 ]] || die "rootfs.erofs lacks EROFS_FEATURE_INCOMPAT_CHUNKED_FILE (feature_incompat=${feature_incompat})"
    [[ $(( feature_incompat & 0x32 )) -eq 0 ]] || die "rootfs.erofs has compressed incompat features incompatible with FS_DAX (feature_incompat=${feature_incompat})"

    if command -v dump.erofs >/dev/null 2>&1; then
        local dump_out dump_blk
        dump_out="$(dump.erofs -s "${rootfs}" 2>/dev/null)" || die "dump.erofs failed on ${rootfs}"
        dump_blk="$(printf '%s\n' "${dump_out}" | awk -F: '/^Filesystem blocksize:/ {gsub(/[[:space:]]/, "", $2); print $2}')"
        if [[ -n "${dump_blk}" ]]; then
            [[ "${dump_blk}" == "${EROFS_BLOCK_SIZE}" ]] || die "dump.erofs block size is ${dump_blk}, expected ${EROFS_BLOCK_SIZE}"
        fi
    fi

    if command -v fsck.erofs >/dev/null 2>&1; then
        fsck.erofs "${rootfs}" >/dev/null || die "fsck.erofs failed on ${rootfs}"
    fi

    log "Verified rootfs.erofs: ${size_bytes} bytes ($(( size_bytes / 1048576 )) MiB, 2 MiB-aligned, 4096B blocks/chunks, DAX-ready)"
}

write_manifest() {
    local out_vmlinux="${OUTPUT_DIR}/vmlinux"
    local out_config="${OUTPUT_DIR}/vmlinux.config"
    local out_manifest="${OUTPUT_DIR}/manifest.json"

    local primary_rootfs_name primary_fs_type primary_block_size
    if [[ "${ROOTFS_FS}" == "erofs" ]]; then
        primary_rootfs_name="rootfs.erofs"
        primary_fs_type="erofs"
        primary_block_size="${EROFS_BLOCK_SIZE}"
    else
        primary_rootfs_name="rootfs.ext4"
        primary_fs_type="ext4"
        primary_block_size="${EXT4_BLOCK_SIZE}"
    fi
    local out_rootfs="${OUTPUT_DIR}/${primary_rootfs_name}"

    local vmlinux_sha config_sha rootfs_sha
    vmlinux_sha="$(sha256sum "${out_vmlinux}" | awk '{print $1}')"
    config_sha="$(sha256sum "${out_config}" | awk '{print $1}')"
    rootfs_sha="$(sha256sum "${out_rootfs}" | awk '{print $1}')"

    local vmlinux_size config_size rootfs_size
    vmlinux_size="$(stat -c '%s' "${out_vmlinux}")"
    config_size="$(stat -c '%s' "${out_config}")"
    rootfs_size="$(stat -c '%s' "${out_rootfs}")"

    local erofs_extra_asset=""
    local erofs_extra_sha=""
    if [[ "${ROOTFS_FS}" == "both" ]]; then
        local out_erofs="${OUTPUT_DIR}/rootfs.erofs"
        local erofs_sha erofs_size
        erofs_sha="$(sha256sum "${out_erofs}" | awk '{print $1}')"
        erofs_size="$(stat -c '%s' "${out_erofs}")"
        erofs_extra_asset=",
    \"rootfs_erofs\": {
      \"filename\": \"rootfs.erofs\",
      \"fs_type\": \"erofs\",
      \"size_bytes\": ${erofs_size},
      \"block_size\": ${EROFS_BLOCK_SIZE},
      \"chunk_size\": ${EROFS_CHUNK_SIZE},
      \"aligned_2mib\": true,
      \"dax_compatible\": true,
      \"sha256\": \"${erofs_sha}\"
    }"
        erofs_extra_sha=",
    \"rootfs.erofs\": \"${erofs_sha}\""
    fi

    local primary_chunk_field=""
    if [[ "${primary_fs_type}" == "erofs" ]]; then
        primary_chunk_field="      \"chunk_size\": ${EROFS_CHUNK_SIZE},
"
    fi

    local agent_embedded="false"
    local init_mode="smoke"
    if [[ -n "${AGENT_BIN}" ]]; then
        agent_embedded="true"
        init_mode="agent"
    fi

    local built_at
    built_at="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

    cat > "${out_manifest}.tmp" <<EOF
{
  "schema_version": 1,
  "asset_version": "${ASSET_VERSION}",
  "arch": "${TARGET_ARCH}",
  "kernel_version": "${BUILT_KERNEL_RELEASE}",
  "kernel_cmdline": "${DEFAULT_KERNEL_CMDLINE}",
  "pmem_alignment_bytes": ${PMEM_ALIGNMENT},
  "agent_embedded": ${agent_embedded},
  "init_mode": "${init_mode}",
  "built_at_utc": "${built_at}",
  "assets": {
    "vmlinux": {
      "filename": "vmlinux",
      "size_bytes": ${vmlinux_size},
      "sha256": "${vmlinux_sha}"
    },
    "kernel_config": {
      "filename": "vmlinux.config",
      "size_bytes": ${config_size},
      "sha256": "${config_sha}"
    },
    "rootfs": {
      "filename": "${primary_rootfs_name}",
      "fs_type": "${primary_fs_type}",
      "size_bytes": ${rootfs_size},
      "block_size": ${primary_block_size},
${primary_chunk_field}      "aligned_2mib": true,
      "dax_compatible": true,
      "sha256": "${rootfs_sha}"
    }${erofs_extra_asset}
  },
  "sha256": {
    "vmlinux": "${vmlinux_sha}",
    "vmlinux.config": "${config_sha}",
    "${primary_rootfs_name}": "${rootfs_sha}"${erofs_extra_sha}
  }
}
EOF

    mv -f "${out_manifest}.tmp" "${out_manifest}"
    log "Wrote manifest: ${out_manifest}"
}

main() {
    build_or_verify_kernel

    if [[ "${USE_DOCKER}" -eq 1 ]] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        build_rootfs_docker
    else
        if [[ "${USE_DOCKER}" -eq 1 ]]; then
            log "Docker unavailable; falling back to alpine-minirootfs + fakeroot"
        fi
        build_rootfs_nodocker
    fi

    local outputs=("${OUTPUT_DIR}/vmlinux" "${OUTPUT_DIR}/vmlinux.config")
    if [[ "${ROOTFS_FS}" == "ext4" || "${ROOTFS_FS}" == "both" ]]; then
        verify_rootfs_ext4 "${OUTPUT_DIR}/rootfs.ext4"
        outputs+=("${OUTPUT_DIR}/rootfs.ext4")
    fi
    if [[ "${ROOTFS_FS}" == "erofs" || "${ROOTFS_FS}" == "both" ]]; then
        verify_rootfs_erofs "${OUTPUT_DIR}/rootfs.erofs"
        outputs+=("${OUTPUT_DIR}/rootfs.erofs")
    fi

    write_manifest
    outputs+=("${OUTPUT_DIR}/manifest.json")

    log "Done. Assets ready in ${OUTPUT_DIR}:"
    ls -lh "${outputs[@]}"
}

main

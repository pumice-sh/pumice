#!/bin/sh
# Zero-root bootstrap installer for Pumice.
# Downloads release bundles from https://github.com/pumice-sh/pumice/releases,
# verifies SHA256SUMS, and installs to a user-local prefix without root.

set -eu

REPO_SLUG="pumice-sh/pumice"
RELEASES_BASE="${PUMICE_RELEASES_BASE:-https://github.com/${REPO_SLUG}/releases}"
API_LATEST_URL="${PUMICE_API_LATEST_URL:-https://api.github.com/repos/${REPO_SLUG}/releases/latest}"
DEFAULT_PREFIX="${HOME}/.local"

PREFIX="${DEFAULT_PREFIX}"
VERSION=""
DRY_RUN=0
WITH_ASSETS=0
ASSETS_DIR=""
TMP_DIR=""

cleanup() {
    if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
        rm -rf "${TMP_DIR}"
    fi
}
trap cleanup EXIT INT TERM

log() {
    printf '[pumice-install] %s\n' "$*"
}

warn() {
    printf '[pumice-install] WARN: %s\n' "$*" >&2
}

die() {
    printf '[pumice-install] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<EOF
Usage: pumice-install [OPTIONS]

Zero-root installer for Pumice release tarballs.
Pulls from ${RELEASES_BASE} and verifies SHA256SUMS before installing.

Options:
  --version <ver>      Release version or tag (e.g. 0.8.0 or v0.8.0; default: latest)
  --prefix <dir>       Install prefix (default: ${DEFAULT_PREFIX})
                       Binaries install to <prefix>/bin
  --with-assets        Also download and verify prebuilt Linux guest assets (vmlinux + rootfs)
  --assets-dir <dir>   Guest assets destination (default: <prefix>/share/pumice/assets/default)
  --dry-run            Resolve target OS/arch/URLs and print planned actions only
  -h, --help           Show this help and exit

Platform note:
  Local microVM execution requires a Linux host with /dev/kvm (x86_64 or aarch64).
  On macOS, Pumice runs as a remote control CLI targeting a Linux /dev/kvm host.
EOF
}

require_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        die "Required command not found: $1"
    fi
}

detect_os() {
    raw_os="$(uname -s)"
    case "${raw_os}" in
        Linux) printf 'linux' ;;
        Darwin) printf 'darwin' ;;
        *)
            die "Unsupported operating system: ${raw_os}. Pumice microVMs require Linux (/dev/kvm); macOS is supported as a remote control CLI."
            ;;
    esac
}

detect_arch() {
    raw_arch="$(uname -m)"
    case "${raw_arch}" in
        x86_64|amd64) printf 'x86_64' ;;
        aarch64|arm64) printf 'aarch64' ;;
        *)
            die "Unsupported CPU architecture: ${raw_arch} (expected x86_64 or aarch64)"
            ;;
    esac
}

normalize_version() {
    v="$1"
    v="${v#v}"
    if [ -z "${v}" ]; then
        die "Version must not be empty"
    fi
    case "${v}" in
        *..*|*[!A-Za-z0-9._+-]*)
            die "Invalid --version value: ${1}"
            ;;
        [A-Za-z0-9]*)
            ;;
        *)
            die "Invalid --version value: ${1}"
            ;;
    esac
    printf '%s' "${v}"
}

verify_sha256_file() {
    checksum_file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum -c "${checksum_file}"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 -c "${checksum_file}"
    else
        die "Neither sha256sum nor shasum was found; cannot verify checksums"
    fi
}

print_missing_release_guidance() {
    target_os="$1"
    target_arch="$2"
    requested_tag="$3"
    tarball_url="$4"

    printf '\n' >&2
    if [ -n "${tarball_url}" ]; then
        warn "No prebuilt release tarball found at:"
        warn "  ${tarball_url}"
    else
        warn "No published GitHub release was found at ${RELEASES_BASE}."
    fi
    if [ -n "${requested_tag}" ]; then
        warn "Requested tag: ${requested_tag} (target: ${target_os}-${target_arch})"
    else
        warn "Target platform: ${target_os}-${target_arch}"
    fi
    printf '\n' >&2
    printf 'What to do next:\n' >&2
    printf '  1. Check available release tags and assets:\n' >&2
    printf '     %s\n' "${RELEASES_BASE}" >&2
    if [ "${target_os}" = "darwin" ]; then
        printf '  2. macOS note: local microVM execution requires a Linux /dev/kvm host.\n' >&2
        printf '     On macOS, install only the remote control CLI (pumice) from source:\n' >&2
        printf '     cargo install --git https://github.com/%s pumice-cli\n' "${REPO_SLUG}" >&2
        printf '     Then connect to your Linux /dev/kvm machine with:\n' >&2
        # shellcheck disable=SC2016
        printf '     pumice remote add home --url https://kvm-box:8443 --token "$PUMICE_OP_TOKEN" --use\n' >&2
    else
        printf '  2. Or build and install a self-verifying bundle from source on Linux:\n' >&2
        printf '     git clone https://github.com/%s.git\n' "${REPO_SLUG}" >&2
        printf '     cd pumice && ./tools/pumice-release/package-release.sh --verify\n' >&2
        printf '  3. Check your host KVM readiness after installation:\n' >&2
        printf '     pumice doctor\n' >&2
    fi
}

resolve_latest_tag() {
    effective_url=""
    if command -v curl >/dev/null 2>&1; then
        effective_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "${RELEASES_BASE}/latest" 2>/dev/null || true)"
    fi
    case "${effective_url}" in
        */releases/tag/*)
            tag="${effective_url##*/releases/tag/}"
            tag="${tag%%[\?#]*}"
            if [ -n "${tag}" ]; then
                printf '%s' "${tag}"
                return 0
            fi
            ;;
    esac

    api_body=""
    if command -v curl >/dev/null 2>&1; then
        api_body="$(curl -fsSL -H 'Accept: application/vnd.github+json' "${API_LATEST_URL}" 2>/dev/null || true)"
    elif command -v wget >/dev/null 2>&1; then
        api_body="$(wget -qO- --header='Accept: application/vnd.github+json' "${API_LATEST_URL}" 2>/dev/null || true)"
    else
        die "Neither curl nor wget is installed"
    fi

    if [ -z "${api_body}" ]; then
        return 1
    fi

    tag="$(printf '%s\n' "${api_body}" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    if [ -z "${tag}" ]; then
        return 1
    fi
    printf '%s' "${tag}"
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        http_code="$(curl -sSL -o "${dest}" -w '%{http_code}' "${url}" 2>/dev/null)" || http_code="000"
        case "${http_code}" in
            200|206) return 0 ;;
            *) return 1 ;;
        esac
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "${dest}" "${url}"
    else
        die "Neither curl nor wget is installed"
    fi
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "Option --version requires a non-empty argument"
            VERSION="$2"
            shift 2
            ;;
        --prefix)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "Option --prefix requires a non-empty argument"
            PREFIX="$2"
            shift 2
            ;;
        --with-assets)
            WITH_ASSETS=1
            shift
            ;;
        --assets-dir)
            [ "$#" -ge 2 ] && [ -n "$2" ] || die "Option --assets-dir requires a non-empty argument"
            ASSETS_DIR="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1 (run with --help)"
            ;;
    esac
done

[ -n "${PREFIX}" ] || die "--prefix must not be empty"

OS="$(detect_os)"
ARCH="$(detect_arch)"

if [ "${OS}" = "darwin" ]; then
    warn "macOS detected: local /dev/kvm microVMs only run on Linux."
    warn "This platform uses Pumice as a remote control CLI (pumice remote / workspace / mcp)."
fi

if [ -n "${VERSION}" ]; then
    CLEAN_VER="$(normalize_version "${VERSION}")"
    TAG="v${CLEAN_VER}"
else
    if [ "${DRY_RUN}" -eq 1 ]; then
        TAG="$(resolve_latest_tag || true)"
        if [ -z "${TAG}" ]; then
            warn "No published release resolved from ${RELEASES_BASE}; previewing v0.8.0 target layout"
            TAG="v0.8.0"
        fi
        CLEAN_VER="$(normalize_version "${TAG}")"
    else
        TAG="$(resolve_latest_tag || true)"
        if [ -z "${TAG}" ]; then
            print_missing_release_guidance "${OS}" "${ARCH}" "" ""
            exit 1
        fi
        CLEAN_VER="$(normalize_version "${TAG}")"
    fi
fi

BUNDLE_NAME="pumice-${CLEAN_VER}-${OS}-${ARCH}"
TARBALL_NAME="${BUNDLE_NAME}.tar.gz"
TARBALL_URL="${RELEASES_BASE}/download/${TAG}/${TARBALL_NAME}"
TARBALL_SHA_URL="${TARBALL_URL}.sha256"

if [ -z "${ASSETS_DIR}" ]; then
    ASSETS_DIR="${PREFIX}/share/pumice/assets/default"
fi
ASSETS_BUNDLE_NAME="pumice-assets-${CLEAN_VER}-${OS}-${ARCH}"
ASSETS_TARBALL_NAME="${ASSETS_BUNDLE_NAME}.tar.gz"
ASSETS_URL="${RELEASES_BASE}/download/${TAG}/${ASSETS_TARBALL_NAME}"
ASSETS_SHA_URL="${ASSETS_URL}.sha256"

if [ "${DRY_RUN}" -eq 1 ]; then
    log "Dry-run mode: no files will be downloaded or modified."
    printf '  OS / Arch       : %s / %s\n' "${OS}" "${ARCH}"
    printf '  Release tag     : %s\n' "${TAG}"
    printf '  Tarball URL     : %s\n' "${TARBALL_URL}"
    printf '  Checksum URL    : %s\n' "${TARBALL_SHA_URL}"
    printf '  Install prefix  : %s (binaries -> %s/bin)\n' "${PREFIX}" "${PREFIX}"
    if [ "${WITH_ASSETS}" -eq 1 ]; then
        if [ "${OS}" = "linux" ]; then
            printf '  Assets URL      : %s\n' "${ASSETS_URL}"
            printf '  Assets Checksum : %s\n' "${ASSETS_SHA_URL}"
            printf '  Assets Dir      : %s\n' "${ASSETS_DIR}"
        else
            printf '  Assets          : skipped (macOS CLI only; guest assets apply to Linux hosts)\n'
        fi
    fi
    printf '  Verification    : verify tarball .sha256 (when present) and bundle SHA256SUMS\n'
    exit 0
fi

require_cmd tar
require_cmd mktemp
require_cmd install

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TMP_DIR="$(mktemp -d "${TMP_BASE}/pumice-install.XXXXXX")"
TARBALL_PATH="${TMP_DIR}/${TARBALL_NAME}"
TARBALL_SHA_PATH="${TMP_DIR}/${TARBALL_NAME}.sha256"
EXTRACT_DIR="${TMP_DIR}/extract"

log "Downloading ${TARBALL_URL}..."
if ! download_file "${TARBALL_URL}" "${TARBALL_PATH}"; then
    print_missing_release_guidance "${OS}" "${ARCH}" "${TAG}" "${TARBALL_URL}"
    exit 1
fi

if download_file "${TARBALL_SHA_URL}" "${TARBALL_SHA_PATH}"; then
    log "Verifying ${TARBALL_NAME}.sha256..."
    (
        cd "${TMP_DIR}"
        verify_sha256_file "${TARBALL_NAME}.sha256"
    ) || die "Tarball checksum verification failed for ${TARBALL_NAME}"
else
    warn "No standalone ${TARBALL_NAME}.sha256 sidecar published; continuing to inner SHA256SUMS verification"
fi

mkdir -p "${EXTRACT_DIR}"
tar -xzf "${TARBALL_PATH}" -C "${EXTRACT_DIR}"

BUNDLE_DIR="${EXTRACT_DIR}/${BUNDLE_NAME}"
if [ ! -d "${BUNDLE_DIR}" ]; then
    die "Unexpected archive layout: missing ${BUNDLE_NAME}/ inside ${TARBALL_NAME}"
fi

if [ ! -f "${BUNDLE_DIR}/SHA256SUMS" ]; then
    die "Release bundle ${BUNDLE_NAME} is missing SHA256SUMS; aborting installation"
fi

log "Verifying bundle SHA256SUMS..."
(
    cd "${BUNDLE_DIR}"
    verify_sha256_file "SHA256SUMS"
) || die "Bundle SHA256SUMS verification failed; aborting installation"

if [ -x "${BUNDLE_DIR}/install.sh" ]; then
    log "Running bundled zero-root installer for prefix ${PREFIX}..."
    "${BUNDLE_DIR}/install.sh" --prefix "${PREFIX}" --no-systemd
else
    log "Installing binaries to ${PREFIX}/bin..."
    install -d -m 0755 "${PREFIX}/bin"
    for bin_name in pumice pumiced pumice-vmm pumice-bench pumice-agent; do
        if [ -f "${BUNDLE_DIR}/bin/${bin_name}" ]; then
            install -m 0755 "${BUNDLE_DIR}/bin/${bin_name}" "${PREFIX}/bin/${bin_name}"
        elif [ -f "${BUNDLE_DIR}/${bin_name}" ]; then
            install -m 0755 "${BUNDLE_DIR}/${bin_name}" "${PREFIX}/bin/${bin_name}"
        fi
    done
    [ -x "${PREFIX}/bin/pumice" ] || die "Expected binary 'pumice' was not found in ${BUNDLE_NAME}"
    log "Installed binaries to ${PREFIX}/bin"
fi

if [ "${WITH_ASSETS}" -eq 1 ]; then
    if [ "${OS}" != "linux" ]; then
        warn "Skipping --with-assets on ${OS}: prebuilt guest kernel/rootfs assets only run on Linux /dev/kvm hosts"
    else
        ASSETS_TARBALL_PATH="${TMP_DIR}/${ASSETS_TARBALL_NAME}"
        ASSETS_SHA_PATH="${TMP_DIR}/${ASSETS_TARBALL_NAME}.sha256"
        ASSETS_EXTRACT_DIR="${TMP_DIR}/assets-extract"

        log "Downloading guest assets ${ASSETS_URL}..."
        download_file "${ASSETS_URL}" "${ASSETS_TARBALL_PATH}" || die "Failed downloading guest assets from ${ASSETS_URL}"
        download_file "${ASSETS_SHA_URL}" "${ASSETS_SHA_PATH}" || die "Failed downloading guest assets checksum from ${ASSETS_SHA_URL}"

        log "Verifying ${ASSETS_TARBALL_NAME}.sha256..."
        (
            cd "${TMP_DIR}"
            verify_sha256_file "${ASSETS_TARBALL_NAME}.sha256"
        ) || die "Guest assets tarball checksum verification failed for ${ASSETS_TARBALL_NAME}"

        mkdir -p "${ASSETS_EXTRACT_DIR}"
        tar -xzf "${ASSETS_TARBALL_PATH}" -C "${ASSETS_EXTRACT_DIR}"
        ASSETS_BUNDLE_DIR="${ASSETS_EXTRACT_DIR}/${ASSETS_BUNDLE_NAME}"
        [ -d "${ASSETS_BUNDLE_DIR}" ] || die "Missing ${ASSETS_BUNDLE_NAME}/ inside ${ASSETS_TARBALL_NAME}"
        [ -f "${ASSETS_BUNDLE_DIR}/SHA256SUMS" ] || die "Guest assets bundle ${ASSETS_BUNDLE_NAME} is missing SHA256SUMS"

        log "Verifying guest assets SHA256SUMS..."
        (
            cd "${ASSETS_BUNDLE_DIR}"
            verify_sha256_file "SHA256SUMS"
        ) || die "Guest assets SHA256SUMS verification failed"

        install -d -m 0755 "${ASSETS_DIR}"
        for asset_file in vmlinux vmlinux.config rootfs.ext4 rootfs.erofs manifest.json; do
            if [ -f "${ASSETS_BUNDLE_DIR}/${asset_file}" ]; then
                install -m 0644 "${ASSETS_BUNDLE_DIR}/${asset_file}" "${ASSETS_DIR}/${asset_file}"
            fi
        done
        [ -f "${ASSETS_DIR}/vmlinux" ] || die "Installed assets missing vmlinux in ${ASSETS_DIR}"
        [ -f "${ASSETS_DIR}/manifest.json" ] || die "Installed assets missing manifest.json in ${ASSETS_DIR}"
        log "Installed verified guest assets to ${ASSETS_DIR}"
    fi
fi

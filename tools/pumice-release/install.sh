#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_DIR="${SCRIPT_DIR}"

DEFAULT_PREFIX="${HOME}/.local"
PREFIX="${DEFAULT_PREFIX}"
ASSETS_DIR_ARG=""
ASSETS_SRC_ARG=""
INSTALL_SYSTEMD=0
INSTALL_HUB_SYSTEMD=0
DRY_RUN=0

BINARIES=(
    "pumice-vmm"
    "pumiced"
    "pumice"
    "pumice-hub"
    "pumice-bench"
    "pumice-agent"
)

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Install Pumice binaries, optional guest assets, and optional systemd user service
without root privileges.

Options:
  --prefix <dir>        Install prefix (default: ${DEFAULT_PREFIX})
                        Binaries install to <prefix>/bin
  --assets-dir <dir>    Assets install directory (default: <prefix>/share/pumice/assets/default),
                        or source directory of prebuilt assets when the bundle omits assets/
  --assets-src <dir>    Explicit source directory containing prebuilt offline assets
                        (vmlinux, manifest.json, rootfs.ext4 / rootfs.erofs)
  --install-systemd     Install and enable systemd --user unit (pumiced.service)
  --install-hub-systemd Install and enable systemd --user unit (pumice-hub.service)
  --no-systemd          Do not install or touch systemd user units (default)
  --dry-run             Verify SHA256SUMS and print planned actions without making changes
  -h, --help            Show this help and exit
EOF
}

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

abs_path_lex() {
    local p="$1"
    if command -v realpath >/dev/null 2>&1; then
        realpath -m -- "${p}"
        return 0
    fi
    case "${p}" in
        /*) ;;
        *) p="$(pwd)/${p}" ;;
    esac
    while [[ "${p}" == *"//"* ]]; do
        p="${p//\/\//\/}"
    done
    while [[ "${p}" != "/" && ( "${p}" == */ || "${p}" == */. ) ]]; do
        p="${p%/}"
        p="${p%/.}"
        [[ -z "${p}" ]] && p="/"
    done
    printf '%s' "${p}"
}

run_or_dry() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

replace_literal() {
    local haystack="$1"
    local needle="$2"
    local replacement="$3"
    local out=""
    while [[ "${haystack}" == *"${needle}"* ]]; do
        out+="${haystack%%"${needle}"*}${replacement}"
        haystack="${haystack#*"${needle}"}"
    done
    printf '%s%s' "${out}" "${haystack}"
}

escape_systemd_value() {
    local s="$1"
    local bs=$'\\'
    s="$(replace_literal "${s}" "${bs}" "${bs}${bs}")"
    s="$(replace_literal "${s}" '"' "${bs}\"")"
    s="$(replace_literal "${s}" '%' '%%')"
    printf '%s' "${s}"
}

render_systemd_unit() {
    local template_path="$1"
    local bin_dir
    local assets_dir
    local line
    bin_dir="$(escape_systemd_value "$2")"
    assets_dir="$(escape_systemd_value "$3")"
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="$(replace_literal "${line}" "__BIN_DIR__" "${bin_dir}")"
        line="$(replace_literal "${line}" "__ASSETS_DIR__" "${assets_dir}")"
        printf '%s\n' "${line}"
    done < "${template_path}"
}

resolve_bundle_bin() {
    local name="$1"
    if [[ -f "${BUNDLE_DIR}/bin/${name}" ]]; then
        printf '%s' "${BUNDLE_DIR}/bin/${name}"
    elif [[ -f "${BUNDLE_DIR}/${name}" ]]; then
        printf '%s' "${BUNDLE_DIR}/${name}"
    else
        return 1
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            require_arg "$1" "${2:-}"
            PREFIX="$2"
            shift 2
            ;;
        --assets-dir)
            require_arg "$1" "${2:-}"
            ASSETS_DIR_ARG="$2"
            shift 2
            ;;
        --assets-src)
            require_arg "$1" "${2:-}"
            ASSETS_SRC_ARG="$2"
            shift 2
            ;;
        --install-systemd)
            INSTALL_SYSTEMD=1
            shift
            ;;
        --install-hub-systemd)
            INSTALL_HUB_SYSTEMD=1
            shift
            ;;
        --no-systemd)
            INSTALL_SYSTEMD=0
            INSTALL_HUB_SYSTEMD=0
            shift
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
            die "Unknown option: $1 (use --help)"
            ;;
    esac
done

require_cmd sha256sum
require_cmd install
require_cmd mkdir

PREFIX="$(abs_path_lex "${PREFIX}")"
BIN_DIR="${PREFIX}/bin"
DEFAULT_ASSETS_DEST="${PREFIX}/share/pumice/assets/default"
SHARE_PYTHON_DIR="${PREFIX}/share/pumice/python"
SHARE_DOC_DIR="${PREFIX}/share/doc/pumice"

[[ -f "${BUNDLE_DIR}/SHA256SUMS" ]] || die "Missing SHA256SUMS in ${BUNDLE_DIR}; run install.sh from an extracted release tarball"
log "Verifying SHA256SUMS in ${BUNDLE_DIR}..."
(
    cd "${BUNDLE_DIR}"
    sha256sum -c SHA256SUMS
) || die "SHA256SUMS verification failed; aborting installation"

declare -A BIN_SOURCES=()
for bin_name in "${BINARIES[@]}"; do
    src_path="$(resolve_bundle_bin "${bin_name}")" || die "Missing required binary '${bin_name}' in bundle ${BUNDLE_DIR}"
    BIN_SOURCES["${bin_name}"]="${src_path}"
done

ASSETS_SRC=""
ASSETS_DEST="${DEFAULT_ASSETS_DEST}"

if [[ -n "${ASSETS_SRC_ARG}" ]]; then
    ASSETS_SRC="$(abs_path_lex "${ASSETS_SRC_ARG}")"
    [[ -d "${ASSETS_SRC}" ]] || die "--assets-src directory not found: ${ASSETS_SRC}"
    if [[ -n "${ASSETS_DIR_ARG}" ]]; then
        ASSETS_DEST="$(abs_path_lex "${ASSETS_DIR_ARG}")"
    fi
elif [[ -d "${BUNDLE_DIR}/assets" && -f "${BUNDLE_DIR}/assets/manifest.json" ]]; then
    ASSETS_SRC="${BUNDLE_DIR}/assets"
    if [[ -n "${ASSETS_DIR_ARG}" ]]; then
        ASSETS_DEST="$(abs_path_lex "${ASSETS_DIR_ARG}")"
    fi
elif [[ -n "${ASSETS_DIR_ARG}" ]]; then
    candidate_assets="$(abs_path_lex "${ASSETS_DIR_ARG}")"
    if [[ -f "${candidate_assets}/vmlinux" && -f "${candidate_assets}/manifest.json" ]]; then
        ASSETS_SRC="${candidate_assets}"
    else
        die "Bundle has no embedded assets/ and --assets-dir (${candidate_assets}) does not contain vmlinux + manifest.json"
    fi
fi

if [[ -n "${ASSETS_SRC}" ]]; then
    [[ -f "${ASSETS_SRC}/vmlinux" ]] || die "Missing vmlinux in assets source: ${ASSETS_SRC}"
    [[ -f "${ASSETS_SRC}/manifest.json" ]] || die "Missing manifest.json in assets source: ${ASSETS_SRC}"
    if [[ ! -f "${ASSETS_SRC}/rootfs.ext4" && ! -f "${ASSETS_SRC}/rootfs.erofs" ]]; then
        die "Missing rootfs.ext4 or rootfs.erofs in assets source: ${ASSETS_SRC}"
    fi
fi

log "Installing binaries to ${BIN_DIR}..."
run_or_dry install -d -m 0755 "${BIN_DIR}"
for bin_name in "${BINARIES[@]}"; do
    run_or_dry install -m 0755 "${BIN_SOURCES[${bin_name}]}" "${BIN_DIR}/${bin_name}"
done

ASSETS_INSTALLED=0
if [[ -n "${ASSETS_SRC}" ]]; then
    if [[ "${ASSETS_SRC}" == "${ASSETS_DEST}" ]] || { [[ -d "${ASSETS_DEST}" ]] && [[ "${ASSETS_SRC}" -ef "${ASSETS_DEST}" ]]; }; then
        log "Offline assets already present at ${ASSETS_DEST}"
        ASSETS_INSTALLED=1
    else
        log "Installing offline assets from ${ASSETS_SRC} to ${ASSETS_DEST}..."
        run_or_dry install -d -m 0755 "${ASSETS_DEST}"
        for asset_file in vmlinux vmlinux.config rootfs.ext4 rootfs.erofs manifest.json; do
            if [[ -f "${ASSETS_SRC}/${asset_file}" ]]; then
                run_or_dry install -m 0644 "${ASSETS_SRC}/${asset_file}" "${ASSETS_DEST}/${asset_file}"
            fi
        done
        ASSETS_INSTALLED=1
    fi
else
    log "No offline assets bundled or specified; skipping asset installation"
fi

PYTHON_INSTALLED=0
if [[ -d "${BUNDLE_DIR}/python" ]]; then
    shopt -s nullglob
    py_artifacts=("${BUNDLE_DIR}/python"/*.whl "${BUNDLE_DIR}/python"/*.tar.gz)
    shopt -u nullglob
    if [[ ${#py_artifacts[@]} -gt 0 ]]; then
        log "Copying Python SDK distributions to ${SHARE_PYTHON_DIR}..."
        run_or_dry install -d -m 0755 "${SHARE_PYTHON_DIR}"
        for py_art in "${py_artifacts[@]}"; do
            run_or_dry install -m 0644 "${py_art}" "${SHARE_PYTHON_DIR}/$(basename "${py_art}")"
        done
        PYTHON_INSTALLED=1
    fi
fi

if [[ -f "${BUNDLE_DIR}/LICENSE" || -f "${BUNDLE_DIR}/README.md" ]]; then
    run_or_dry install -d -m 0755 "${SHARE_DOC_DIR}"
    for doc_file in LICENSE README.md; do
        if [[ -f "${BUNDLE_DIR}/${doc_file}" ]]; then
            run_or_dry install -m 0644 "${BUNDLE_DIR}/${doc_file}" "${SHARE_DOC_DIR}/${doc_file}"
        fi
    done
fi

if [[ -f "${BUNDLE_DIR}/systemd/pumice-hub.service.template" ]]; then
    run_or_dry install -d -m 0755 "${PREFIX}/share/pumice/systemd"
    run_or_dry install -m 0644 "${BUNDLE_DIR}/systemd/pumice-hub.service.template" \
        "${PREFIX}/share/pumice/systemd/pumice-hub.service.template"
fi

install_systemd_user_unit() {
    local unit_name="$1"
    local template_rel="$2"
    local template_path="${BUNDLE_DIR}/${template_rel}"
    local unit_path="${SYSTEMD_USER_DIR}/${unit_name}"
    [[ -f "${template_path}" ]] || die "Missing systemd template: ${template_path}"

    log "Installing systemd user service to ${unit_path}..."
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] install -d -m 0755 %q\n' "${SYSTEMD_USER_DIR}"
        printf '[dry-run] write rendered unit %q (ExecStart=%q/%s)\n' \
            "${unit_path}" "${BIN_DIR}" "${unit_name%.service}"
        printf '[dry-run] systemctl --user daemon-reload\n'
        printf '[dry-run] systemctl --user enable --now %s\n' "${unit_name}"
        return 0
    fi

    install -d -m 0755 "${SYSTEMD_USER_DIR}"
    local tmp_unit enable_out
    tmp_unit="$(mktemp "${SYSTEMD_USER_DIR}/.${unit_name}.XXXXXX")"
    render_systemd_unit "${template_path}" "${BIN_DIR}" "${ASSETS_DEST}" > "${tmp_unit}"
    chmod 0644 "${tmp_unit}"
    mv "${tmp_unit}" "${unit_path}"

    if command -v systemctl >/dev/null 2>&1; then
        if systemctl --user daemon-reload >/dev/null 2>&1; then
            if enable_out="$(systemctl --user enable --now "${unit_name}" 2>&1)"; then
                log "Enabled and started systemd --user unit: ${unit_name}"
            else
                warn "systemctl --user enable --now ${unit_name} failed: ${enable_out}"
                warn "Run manually once user session is active: systemctl --user enable --now ${unit_name}"
            fi
        else
            warn "systemd --user bus unavailable; unit written to ${unit_path}. Run:"
            warn "  systemctl --user daemon-reload && systemctl --user enable --now ${unit_name}"
        fi
    else
        warn "systemctl not found; unit written to ${unit_path}"
    fi
}

SYSTEMD_INSTALLED=0
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
if [[ "${INSTALL_SYSTEMD}" -eq 1 ]]; then
    install_systemd_user_unit "pumiced.service" "systemd/pumiced.service.template"
    SYSTEMD_INSTALLED=1
fi
if [[ "${INSTALL_HUB_SYSTEMD}" -eq 1 ]]; then
    install_systemd_user_unit "pumice-hub.service" "systemd/pumice-hub.service.template"
fi

log "Installation $( [[ "${DRY_RUN}" -eq 1 ]] && printf 'dry-run ' )complete."
printf '\nNext steps:\n'
if [[ ":${PATH}:" != *":${BIN_DIR}:"* ]]; then
    printf '  1. Add binaries to PATH:\n'
    # shellcheck disable=SC2016
    printf '     export PATH="%s:$PATH"\n' "${BIN_DIR}"
fi
DEFAULT_RUNTIME_ASSETS="${PUMICE_ASSETS_DIR:-${XDG_DATA_HOME:-${HOME}/.local/share}/pumice/assets/default}"
if [[ "${ASSETS_INSTALLED}" -eq 1 && "${ASSETS_DEST}" != "${DEFAULT_RUNTIME_ASSETS}" ]]; then
    printf '  - Verify host & custom assets:\n'
    printf '    PUMICE_ASSETS_DIR=%q pumice doctor\n' "${ASSETS_DEST}"
else
    printf '  - Verify host, KVM, pumice-vmm, and assets:\n'
    printf '    pumice doctor\n'
fi
if [[ "${ASSETS_INSTALLED}" -eq 0 ]]; then
    printf '  - Build or install offline guest assets (vmlinux + rootfs.ext4/erofs + manifest.json) into:\n'
    printf '    %s\n' "${ASSETS_DEST}"
fi
if [[ "${SYSTEMD_INSTALLED}" -eq 0 ]]; then
    printf '  - Install/enable the hardened systemd --user service (or start manually):\n'
    printf '    pumice daemon install\n'
    printf '    # or: pumice daemon start\n'
else
    printf '  - Check user service status:\n'
    printf '    systemctl --user status pumiced.service\n'
fi
if [[ "${PYTHON_INSTALLED}" -eq 1 ]]; then
    printf '  - Install Python SDK (pumice) into your environment:\n'
    printf '    uv pip install "%s/"pumice-*.whl\n' "${SHARE_PYTHON_DIR}"
fi

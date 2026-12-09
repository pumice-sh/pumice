#!/bin/sh

set -eu

mountpoint_or_mount() {
    fstype="$1"
    src="$2"
    target="$3"
    opts="${4:-}"
    mkdir -p "$target"
    if [ -n "$opts" ]; then
        mount -t "$fstype" -o "$opts" "$src" "$target" 2>/dev/null || true
    else
        mount -t "$fstype" "$src" "$target" 2>/dev/null || true
    fi
}

mountpoint_or_mount devtmpfs devtmpfs /dev
mountpoint_or_mount proc proc /proc
mountpoint_or_mount sysfs sysfs /sys
mountpoint_or_mount devpts devpts /dev/pts

exec 0</dev/console 1>/dev/console 2>&1

echo "PUMICE_SMOKE_START pid=$$"
echo "PUMICE_SMOKE_KERNEL=$(uname -r)"

PMEM_LINE="$(grep -E '^(/dev/root|/dev/pmem0) / ' /proc/mounts | head -n 1 || true)"
echo "PUMICE_SMOKE_PMEM_MOUNT=${PMEM_LINE}"

mkdir -p /mnt/rw /mnt/merged
mount -t tmpfs -o size=75% tmpfs /mnt/rw
mkdir -p /mnt/rw/upper /mnt/rw/work
mount -t overlay overlay -o lowerdir=/,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work /mnt/merged

OVERLAY_LINE="$(grep ' /mnt/merged overlay ' /proc/mounts | head -n 1 || true)"
echo "PUMICE_SMOKE_OVERLAY_MOUNT=${OVERLAY_LINE}"

mkdir -p /mnt/merged/tmp
echo "pumice-overlay-ok" > /mnt/merged/tmp/smoke-check
CHECK_VAL="$(cat /mnt/merged/tmp/smoke-check)"
if [ "$CHECK_VAL" = "pumice-overlay-ok" ]; then
    echo "PUMICE_SMOKE_OVERLAY_WRITE=ok"
else
    echo "PUMICE_SMOKE_OVERLAY_WRITE=fail"
    exit 1
fi

if (echo "nope" > /pumice-ro-probe) 2>/dev/null; then
    echo "PUMICE_SMOKE_LOWER_RO=fail"
    exit 1
else
    echo "PUMICE_SMOKE_LOWER_RO=ok"
fi

TOOLS_FOUND=""
for t in sh ls diff patch tar gzip git; do
    if command -v "$t" >/dev/null 2>&1; then
        TOOLS_FOUND="${TOOLS_FOUND} ${t}"
    fi
done
echo "PUMICE_SMOKE_TOOLS=${TOOLS_FOUND# }"

VPORTS="$(ls /dev/vport* 2>/dev/null | tr '\n' ' ' || true)"
echo "PUMICE_SMOKE_VPORTS=${VPORTS:-none}"

echo "PUMICE_SMOKE_UPTIME=$(cut -d' ' -f1 /proc/uptime)"
echo "PUMICE_SMOKE_BOOT_OK"

if grep -qw 'pumice_smoke_poweroff=1' /proc/cmdline; then
    echo "PUMICE_SMOKE_SHUTDOWN=reboot"
    sync || true
    exec /sbin/reboot -f
fi

# Keep PID 1 alive so the kernel does not panic on init exit.
while true; do
    sleep 3600
done

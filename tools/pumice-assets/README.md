# Pumice offline base assets in `tools/pumice-assets`

This directory contains the reproducible build and verification scripts for `x86_64` offline microVM assets:

- **`vmlinux`.** Uncompressed `x86_64` Linux kernel built from Firecracker's CI microVM base config and [`kernel.fragment`](./kernel.fragment). The build verifies every mandatory `CONFIG_*` symbol in [`kernel.fragment`](./kernel.fragment) against `.config`, including `VIRTIO_PMEM`, `DAX`, `FS_DAX`, `VIRTIO_CONSOLE`, `OVERLAY_FS`, `TMPFS`, `EXT4_FS`, and `EROFS_FS`, before writing `manifest.json`.
- **`rootfs.ext4` and `rootfs.erofs`.** Minimal read-only Alpine rootfs images (`rootfs.ext4` by default, or `rootfs.erofs` with `--rootfs-fs erofs` or `--rootfs-fs both`). Both include `busybox`, `coreutils`, `diffutils`, `patch`, `tar`, `gzip`, `git`, and `ca-certificates`. Images use `4096`-byte blocks for `FS_DAX` on `x86_64` and align to an exact multiple of `2 MiB` (`Pmem::ALIGNMENT`). The `ext4` build disables journaling with `^has_journal`. The `erofs` build uses uncompressed `4096`-byte chunks with `-E noinline_data` so Linux enables `S_DAX` on regular files and deduplicates identical 4 KiB blocks.
- **`manifest.json`.** Asset metadata, canonical kernel cmdline, file sizes, and SHA-256 digests. The cmdline sets `console=ttyS0 reboot=k panic=1 pci=off root=/dev/pmem0 ro rootflags=dax init=/sbin/pumice-agent quiet cryptomgr.notests=1`.

## Default asset resolution order

Pumice checks these locations in order:

1. `$PUMICE_ASSETS_DIR`
2. `$XDG_DATA_HOME/pumice/assets/default`
3. `~/.local/share/pumice/assets/default`

## Usage

### Build the kernel and read-only rootfs

```bash
./tools/pumice-assets/build-assets.sh
```

### Embed the `pumice-agent` PID 1 binary

```bash
./tools/pumice-assets/build-assets.sh \
  --skip-kernel \
  --agent-bin build/cargo_target/x86_64-unknown-linux-musl/release/pumice-agent
```

### Build an EROFS DAX rootfs or both formats

```bash
./tools/pumice-assets/build-assets.sh --rootfs-fs erofs --output-dir /tmp/pumice-erofs-assets
./tools/pumice-assets/build-assets.sh --rootfs-fs both --output-dir /tmp/pumice-both-assets
```

### Build rootfs without Docker

If Docker is unavailable, pass `--no-docker` to fall back to `alpine-minirootfs`, `fakeroot`, and host `mkfs.ext4` or `mkfs.erofs`:

```bash
./tools/pumice-assets/build-assets.sh --no-docker
```

### Verify with a real Firecracker `/dev/kvm` boot

```bash
./tools/pumice-assets/smoke-boot.sh \
  --assets-dir ~/.local/share/pumice/assets/default \
  --vmm-bin build/cargo_target/debug/pumice-vmm
```

`smoke-boot.sh` verifies `manifest.json` SHA-256 digests, `2 MiB` alignment, and every `CONFIG_*` entry in `kernel.fragment`. It then boots a microVM with `virtio-pmem` (`root_device: true`, `read_only: true`) and `rootflags=dax`. The script asserts that `/dev/pmem0` mounts with `ro` and `dax`, the lower layer rejects writes, and the RAM-backed `tmpfs` and `overlayfs` upper layer is writable.

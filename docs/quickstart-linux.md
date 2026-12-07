# Local Linux KVM quickstart

This guide covers running `pumiced` and `pumice-vmm` directly on a Linux host with `/dev/kvm`. No root privileges or `CAP_NET_ADMIN` are required for normal execution.

## 1. Provision offline assets and check `/dev/kvm`

Install verified kernel and rootfs assets (`vmlinux`, `rootfs.ext4` or `rootfs.erofs`, `manifest.json`) and start `pumiced`:

```bash
# Bootstrap binaries and prebuilt verified Linux guest assets together (x86_64 or aarch64):
curl -fsSL https://pumice.sh/install.sh | sh -s -- --with-assets

# Or install/verify guest assets via `pumice setup`:
pumice setup --from-dir /path/to/assets --start-daemon
# Or from a verified release tarball / HTTPS URL:
pumice setup --from-tarball /path/to/pumice-assets.tar.gz --sha256 <hex> --start-daemon
pumice setup --from-url https://.../pumice-assets.tar.gz --sha256 <hex> --start-daemon
```

`pumice` resolves assets in order: `$PUMICE_ASSETS_DIR`, `$XDG_DATA_HOME/pumice/assets/default`, then `~/.local/share/pumice/assets/default`.

Run `pumice doctor` to verify `/dev/kvm` (`KVM_CREATE_VM`), `pumice-vmm`, 2 MiB-aligned `rootfs.*`, `RLIMIT_NOFILE` (`>= 4096`), `vm.max_map_count` (`>= 65530`), cgroup v2, and daemon health:

```bash
pumice doctor
```

If you built from source instead of installing a release bundle, see [tools/pumice-assets/README.md](../tools/pumice-assets/README.md) and [tools/pumice-release/README.md](../tools/pumice-release/README.md).

## 2. Import an OCI image and capture a warm `C0` checkpoint

Pumice flattens OCI images offline into a 2 MiB-aligned read-only DAX rootfs (`ext4` by default, or `--fs erofs`) with the static musl `pumice-agent` PID 1 baked in. No OCI runtime runs inside the microVM.

```bash
pumice image import alpine:3.21 --warm
pumice image ls
pumice checkpoint ls --tree
```

`pumice image import` also accepts an OCI layout directory or a `.tar` / `.tar.gz` archive. Passing `--warm` immediately boots the imported image and saves a reusable `C0` baseline checkpoint.

## 3. Fork, execute, and roll back in `<1 ms`

Fork a sibling microVM from a warm `C0` checkpoint, optionally snapshotting a local directory into host CAS (`-v` maps it into `/workspace` with no guest FUSE):

```bash
pumice sandbox fork <checkpoint-id> -v ./my-repo:/workspace
pumice sandbox run <sandbox-id> -- /bin/sh -c "echo dirty > /tmp/x"
pumice sandbox rollback <sandbox-id>
```

`pumice sandbox rollback` drops dirty guest RAM pages in place via `process_madvise(MADV_DONTNEED)` and advances the `VirtioConsole` `rollback_epoch` without rebooting the kernel or reconnecting sockets.

## 4. Egress allowlists and zero-trust secrets

Networking is off by default. Passing `--allow-host` or `--secret` enables `pumice-proxy` over `VirtioConsole` Port 1 (`127.0.0.1:3128` inside the guest):

```bash
pumice sandbox fork <checkpoint-id> \
  --allow-host api.openai.com:443 \
  --deny-connect \
  --secret OPENAI_API_KEY=env:HOST_OPENAI_KEY@api.openai.com \
  -v ./my-repo:/workspace
```

Inside the guest, `OPENAI_API_KEY` contains a generated placeholder token (`pumice_secret_...`). `pumice-proxy` swaps in the real secret from `HOST_OPENAI_KEY` only on outbound requests to `api.openai.com` and scrubs echoed secrets from responses.

To replace the running sandbox's network policy without restarting it, use `update-network` (pass the full set of `--allow-host` and `--secret` flags you want active), or use `reload-secrets` to re-read or swap secret bindings in place:

```bash
pumice sandbox update-network <sandbox-id> \
  --allow-host api.openai.com:443 \
  --allow-host api.anthropic.com:443
pumice sandbox reload-secrets <sandbox-id> \
  --secret ANTHROPIC_API_KEY=env:HOST_ANTHROPIC_KEY@api.anthropic.com
```

## 5. Persistent named PTY sessions

Attach an interactive terminal session that stays alive if your client disconnects:

```bash
pumice sandbox run -it --session dev --detach-on-disconnect <sandbox-id> -- /bin/sh
pumice sandbox sessions <sandbox-id>
pumice sandbox attach <sandbox-id> dev --replay-bytes 4096 --cols 120 --rows 40
pumice sandbox close-session <sandbox-id> dev
```

## 6. Local `pumice mcp` and `systemd --user`

Start the stdio JSON-RPC 2.0 MCP server locally over `pumiced.sock`:

```bash
# Full 36-tool host operator surface:
pumice mcp --auto-start-daemon

# Slim 7-tool agent surface (same tools exposed over remote POST /mcp):
pumice mcp --profile agent --auto-start-daemon
```

To run `pumiced` as a hardened user service with cgroup v2 delegation (`Delegate=yes`), install the `systemd --user` unit:

```bash
pumice daemon install
pumice daemon status
```

For programmatic control from Python or TypeScript, see [sdk/python/README.md](../sdk/python/README.md), [sdk/typescript/README.md](../sdk/typescript/README.md), and [examples/README.md](../examples/README.md).

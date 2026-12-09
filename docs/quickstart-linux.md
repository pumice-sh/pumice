# Local Linux KVM quickstart

Boot a microVM on a Linux host with `/dev/kvm`, save a warm checkpoint, fork and roll back state, and start `pumice mcp`. Normal operation needs no root privileges and no `CAP_NET_ADMIN`.

## 1. Provision offline assets and check `/dev/kvm`

Install verified kernel and rootfs assets (`vmlinux`, `rootfs.ext4` or `rootfs.erofs`, and `manifest.json`), then start `pumiced`:

```bash
# Install binaries and prebuilt Linux guest assets together (x86_64 or aarch64)
curl -fsSL https://pumice.sh/install.sh | sh -s -- --with-assets

# If binaries are already installed, pull guest assets from a local directory
pumice setup --from-dir /path/to/assets --start-daemon

# Or install from a SHA-256 verified release tarball or HTTPS URL
pumice setup --from-tarball /path/to/pumice-assets.tar.gz --sha256 <hex> --start-daemon
pumice setup --from-url https://.../pumice-assets.tar.gz --sha256 <hex> --start-daemon
```

`pumice` searches for assets in this order: `$PUMICE_ASSETS_DIR`, `$XDG_DATA_HOME/pumice/assets/default`, and `~/.local/share/pumice/assets/default`.

Run `pumice doctor` to check `/dev/kvm` (`KVM_CREATE_VM`), `pumice-vmm`, 2 MiB-aligned `rootfs.*` images, `RLIMIT_NOFILE` (`>= 4096`), `vm.max_map_count` (`>= 65530`), cgroup v2, and daemon health:

```bash
pumice doctor
```

If you build from source instead of installing a release bundle, read the [guest asset build guide](../tools/pumice-assets/README.md) and [release packaging guide](../tools/pumice-release/README.md).

## 2. Import an OCI image and capture a warm `C0` checkpoint

`pumice image import` accepts an image reference, an OCI layout directory, a `.tar` archive, or a `.tar.gz` archive. It flattens the image offline into a 2 MiB-aligned read-only DAX rootfs (`ext4` by default, or `erofs` with `--fs erofs`) with the static musl `pumice-agent` PID 1 baked in. No OCI runtime runs inside the microVM.

Pass `--warm` to boot the imported image once and save a reusable `C0` baseline checkpoint:

```bash
pumice image import alpine:3.21 --warm
pumice image ls
pumice checkpoint ls --tree
```

## 3. Fork, execute, and roll back in `<1 ms`

Fork a sibling microVM from a warm `C0` checkpoint. Pass `-v` to snapshot a local directory into host CAS and map it into `/workspace` without guest FUSE:

```bash
pumice sandbox fork <checkpoint-id> -v ./my-repo:/workspace
pumice sandbox run <sandbox-id> -- /bin/sh -c "echo dirty > /tmp/x"
pumice sandbox rollback <sandbox-id>
```

`pumice sandbox rollback` drops dirty guest RAM pages in place via `process_madvise(MADV_DONTNEED)` and advances the `VirtioConsole` `rollback_epoch`. The kernel stays booted and sockets stay open.

## 4. Egress allowlists and zero-trust secrets

Guest networking is off by default. Pass `--allow-host` or `--secret` to start `pumice-proxy` over `VirtioConsole` Port 1 (`127.0.0.1:3128` inside the guest):

```bash
pumice sandbox fork <checkpoint-id> \
  --allow-host api.openai.com:443 \
  --deny-connect \
  --secret OPENAI_API_KEY=env:HOST_OPENAI_KEY@api.openai.com \
  -v ./my-repo:/workspace
```

Inside the guest, `OPENAI_API_KEY` holds a generated placeholder token (`pumice_secret_...`). `pumice-proxy` swaps in the real `HOST_OPENAI_KEY` only on outbound requests to `api.openai.com`, and scrubs echoed secrets from responses.

To replace the running network policy without restarting the sandbox, pass the full active `--allow-host` and `--secret` flags to `update-network`. To swap secret bindings in place, run `reload-secrets`:

```bash
pumice sandbox update-network <sandbox-id> \
  --allow-host api.openai.com:443 \
  --allow-host api.anthropic.com:443
pumice sandbox reload-secrets <sandbox-id> \
  --secret ANTHROPIC_API_KEY=env:HOST_ANTHROPIC_KEY@api.anthropic.com
```

## 5. Persistent named PTY sessions

Attach an interactive terminal session that survives client disconnects:

```bash
pumice sandbox run -it --session dev --detach-on-disconnect <sandbox-id> -- /bin/sh
pumice sandbox sessions <sandbox-id>
pumice sandbox attach <sandbox-id> dev --replay-bytes 4096 --cols 120 --rows 40
pumice sandbox close-session <sandbox-id> dev
```

## 6. Local `pumice mcp` and `systemd --user`

Start the stdio JSON-RPC 2.0 MCP server locally over `pumiced.sock`:

```bash
# Full 36-tool operator mode
pumice mcp --auto-start-daemon

# Scoped 7-tool agent mode (matches remote POST /mcp)
pumice mcp --profile agent --auto-start-daemon
```

To run `pumiced` as a hardened `systemd --user` service with cgroup v2 delegation (`Delegate=yes`), install and check the unit:

```bash
pumice daemon install
pumice daemon status
```

For programmatic control from Python or TypeScript, read the [Python SDK guide](../sdk/python/README.md), [TypeScript SDK guide](../sdk/typescript/README.md), and [examples index](../examples/README.md).

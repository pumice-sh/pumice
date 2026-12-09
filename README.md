# Pumice

[![Pumice CI](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml/badge.svg?branch=main)](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml)
[![pumice.sh](https://img.shields.io/badge/web-pumice.sh-blue)](https://pumice.sh)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Keep your coding agent on your laptop while untrusted code runs in a Linux KVM microVM. Pumice resets dirty guest RAM in under a millisecond, keeps real credentials and Git history on the host, and sends back a reviewed diff.

MicroVMs run only on Linux hosts with `/dev/kvm`. macOS and other client machines run only the CLI and connect over HTTPS, Tailscale, or an SSH tunnel.

## How it works

```text
Agent (macOS / Linux)          Execution (Linux /dev/kvm)         Storage (Host CAS)
+----------------------+       +--------------------------+       +----------------------+
| Claude Code / Cursor |  MCP  | pumiced (:8443 via TLS)  |       | Content-addressed    |
| Codex / pumice mcp   +------>|   `-> pumice-vmm (KVM)    |<----->| workspace branches   |
|                      |       |   `-> pumice-proxy       |       | + delta sync         |
| pumice workspace     | HTTP  |       (host secrets)     |       | (no guest FUSE)      |
| push / pull --dry-run+------>|                          |       | + FICLONE CoW disks  |
+----------------------+       +--------------------------+       +----------------------+
```

## Install

On a Linux host with `/dev/kvm`, install the binaries alongside verified kernel and rootfs assets:

```bash
curl -fsSL https://pumice.sh/install.sh | sh -s -- --with-assets
```

On macOS or any remote client, install only the control CLI:

```bash
curl -fsSL https://pumice.sh/install.sh | sh
```

You can also build the CLI from source with `cargo install --git https://github.com/pumice-sh/pumice pumice-cli`.

## Quickstart

### Local Linux host (/dev/kvm)

1. Verify guest assets, start `pumiced`, and check `/dev/kvm`, `RLIMIT_NOFILE`, `vm.max_map_count`, and cgroup v2 readiness:

```bash
pumice setup --start-daemon && pumice doctor
```

2. Flatten an OCI image offline into a 2 MiB-aligned read-only DAX rootfs and capture a warm `C0` snapshot:

```bash
pumice image import alpine:3.21 --warm
```

3. Fork a sibling microVM from the `C0` checkpoint and map a local repository into `/workspace` via host CAS:

```bash
pumice sandbox fork <checkpoint-id> -v ./my-repo:/workspace
```

4. Run a command inside the microVM and reset dirty guest RAM in place:

```bash
pumice sandbox run <sandbox-id> -- /bin/sh -c "touch /tmp/dirty" && pumice sandbox rollback <sandbox-id>
```

Read the [local Linux quickstart](docs/quickstart-linux.md) for `--from-dir`, `erofs`, `--allow-host` rules, `--secret` placeholders, named PTY sessions, and `systemd --user` setup.

### Remote macOS or laptop

Start `pumiced` on your Linux KVM host with a 32+ character `PUMICE_HTTP_AUTH_TOKEN` behind a TLS reverse proxy on `:8443` or an SSH tunnel to `127.0.0.1:8080`. Then run these steps on your laptop:

1. Save a named remote profile in `~/.config/pumice/config.json` with `0600` permissions, or set `PUMICE_CONFIG` to override that path:

```bash
pumice remote add kvm-box \
  --url https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --ca-cert ./ca.pem \
  --use
```

2. Mint a short-lived agent token bound to one sandbox and one CAS workspace branch, or inspect and revoke existing tokens:

```bash
pumice token mint --profile kvm-box --sandbox sb-123 --branch feature/agent --ttl 3600
pumice token ls
pumice token revoke <TOKEN_ID>
```

3. Generate your MCP client config, push local files to the host CAS, and inspect the diff with `--dry-run` before pulling changes back:

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
pumice workspace push --profile kvm-box --branch feature/base ./my-repo
pumice workspace pull --profile kvm-box --base feature/base --branch feature/agent ./my-repo --dry-run
pumice workspace pull --profile kvm-box --base feature/base --branch feature/agent ./my-repo
```

See the [remote macOS quickstart](docs/quickstart-remote-macos.md) for SSH tunnels, Tailscale setup, Cursor and Codex configs, and `--allow-high-risk`.

## Why Pumice

- **Sub-millisecond RAM rollback.** `pumiced` tracks dirty guest pages with `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` and drops them in place via `process_madvise(MADV_DONTNEED)`, resetting `1 MiB` in `656 us` p50 (`64 MiB` in `1.04 ms` p50) while `VirtioConsole` advances `rollback_epoch` without reconnecting sockets.
- **Zero secrets in guest RAM.** Guest egress routes from `127.0.0.1:3128` over `VirtioConsole` Port 1 into host `pumice-proxy` with no TAP devices or `CAP_NET_ADMIN`, so guests see only placeholders while the host injects real credentials and scrubs echoed secrets.
- **Host-side CAS diffs without guest FUSE.** Workspaces sync over Port 0 into host `pumice-cas`, enforcing `openat2` confinement, an unconditional `.git` block, and `--dry-run` gating before you pull changes back with `--allow-high-risk`.
- **CoW dependency caches.** Large directories like `target/` and `node_modules/` attach over `virtio-blk` as `FICLONE` reflink clones of `0o444` read-only `CacheKey` base images, preventing one sandbox run from poisoning shared build caches.

## Multi-host fleet and CI

When one machine is not enough, `pumice-hub` coordinates autonomous `pumiced` `/dev/kvm` nodes over Tailscale, WireGuard, or LAN HTTPS using an embedded SQLite control plane.

- **Fleet CLI (`pumice fleet`).** Enroll or drain nodes and prewarm `CacheKey` volumes across hosts.
- **Keyless GitHub Actions (`actions/pumice-run`).** Exchange GitHub OIDC JWTs directly with `pumice-hub` to run untrusted fork PRs on isolated `tier=untrusted-pr` hosts; see [actions/pumice-run](actions/pumice-run/README.md).
- **Verified AI PR review (`examples/verified_pr_reviewer`).** Run commands and tests inside ephemeral `pumice-hub` leases before reporting results; see [examples/verified_pr_reviewer](examples/verified_pr_reviewer/README.md).
- **Fleet SDKs (`FleetClient`).** Provision hosts, baselines, OIDC policies, and leases from [Python](sdk/python/README.md) and [TypeScript](sdk/typescript/README.md).

Read the [self-hosted fleet guide](docs/fleet-self-hosted.md) and [ADR 0005](docs/adr/0005-multi-host-microvm-fleet-and-ci-compute.md) for topology and OIDC policy setup.

## Documentation

### Getting started

- [Local Linux quickstart](docs/quickstart-linux.md). Install guest assets, import OCI images, fork and roll back, and run local `pumice mcp`.
- [Remote macOS quickstart](docs/quickstart-remote-macos.md). Connect Claude Code, Cursor, or Codex on macOS to a Linux `/dev/kvm` host.
- [Project configuration](docs/project-config.md). Set repeatable `pumice.toml` defaults, `pumice init` presets, and CLI override order.
- [MCP guide](docs/mcp-guide.md). Compare the 7-tool agent profile with the 36-tool local UDS profile and `-32003` scope checks.
- [Self-hosted fleet](docs/fleet-self-hosted.md). Run `pumice-hub`, `pumice fleet`, and keyless GitHub Actions OIDC across multiple `/dev/kvm` hosts.

### Architecture and security

- [Architecture](docs/architecture.md). Read the Layer A and Layer B dataflow, `SpareVmmPool`, `VirtioConsole` epoch fencing, and dirty-page rollback design.
- [Security model](docs/security-model.md). Review trust boundaries, `pumice-proxy` secret scrubbing, `openat2` and `.git` guards, CoW cache isolation, and RBAC.
- [Benchmarks](docs/benchmarks.md). Inspect the six-gate `/dev/kvm` suite, `--soak` leak checks, and reproduction commands.
- [Security policy](SECURITY.md). Report vulnerabilities privately and review supported versions.

### SDKs and examples

- [Python SDK](sdk/python/README.md). Sync and async gRPC clients plus `FleetClient` and `AsyncFleetClient`.
- [TypeScript SDK](sdk/typescript/README.md). REST client, `LeaseHandle`, and `FleetClient` for Node.js and TypeScript.
- [Examples](examples/README.md). Coding agent workspaces, RL rollout pools, SWE-bench loops, and `verified_pr_reviewer`.
- [GitHub Action (`actions/pumice-run`)](actions/pumice-run/README.md). Keyless OIDC compute and diff sync for CI workflows.

## License

Licensed under [Apache-2.0](LICENSE). `pumice-vmm` embeds a derivative of [Firecracker](https://github.com/firecracker-microvm/firecracker). Upstream notices are in [NOTICE](NOTICE) and [THIRD-PARTY](THIRD-PARTY).

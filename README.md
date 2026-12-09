# Pumice

[![Pumice CI](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml/badge.svg?branch=main)](https://github.com/pumice-sh/pumice/actions/workflows/pumice.yml)
[![pumice.sh](https://img.shields.io/badge/web-pumice.sh-blue)](https://pumice.sh)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

Keep your coding agent on your laptop while running untrusted code inside a Linux KVM microVM. Pumice resets dirty guest RAM in under a millisecond, keeps real credentials and Git history on the host, and returns a reviewed diff.

MicroVMs run only on Linux hosts with `/dev/kvm`. macOS and other client workstations connect remotely over HTTPS, Tailscale, or an SSH tunnel.

## Three isolated planes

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

## Remote quickstart from macOS or a laptop to Linux `/dev/kvm`

Start `pumiced` on your Linux KVM host with an operator token of at least 32 characters behind a TLS reverse proxy, or tunnel `127.0.0.1:8080` over SSH. Then run these three steps on your laptop:

1. Save a named remote profile. Pumice stores profiles in `~/.config/pumice/config.json` with `0600` permissions, and you can override that path with `PUMICE_CONFIG`:

```bash
pumice remote add kvm-box \
  --url https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --ca-cert ./ca.pem \
  --use
```

2. Mint a short-lived Agent token bound to one sandbox and one CAS workspace branch, or list and revoke tokens:

```bash
pumice token mint --profile kvm-box --sandbox sb-123 --branch feature/agent --ttl 3600
pumice token ls
pumice token revoke <TOKEN_ID>
```

3. Generate your MCP client config, push local files up, and inspect the diff before applying changes back:

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
# Or invoke the stdio-to-HTTP bridge directly:
# pumice mcp --remote-url https://kvm-host:8443 --token "$PUMICE_AGENT_TOKEN" --ca-cert ./ca.pem

pumice workspace push --profile kvm-box --branch feature/base ./my-repo
pumice workspace pull --profile kvm-box --base feature/base --branch feature/agent ./my-repo --dry-run
pumice workspace pull --profile kvm-box --base feature/base --branch feature/agent ./my-repo
```

Switch or inspect saved profiles with `pumice remote ls`, `pumice remote use <NAME>`, and `pumice remote rm <NAME>`. See the [remote macOS quickstart](docs/quickstart-remote-macos.md) for SSH tunnels, Tailscale or LAN setups, Cursor and Codex configs, and `--allow-high-risk`.

## Local Linux KVM quickstart

```bash
pumice setup --from-dir /path/to/assets --start-daemon && pumice doctor
pumice image import alpine:3.21 --warm
pumice sandbox fork <checkpoint-id> -v ./my-repo:/workspace
pumice sandbox run <sandbox-id> -- /bin/sh -c "touch /tmp/dirty" && pumice sandbox rollback <sandbox-id>
```

See the [local Linux quickstart](docs/quickstart-linux.md) for `erofs`, `--allow-host` egress rules, `--secret` placeholders, named PTY sessions, and `systemd --user` setup.

## Multi-host fleet and keyless CI with `pumice-hub`

Scale beyond a single box with `pumice-hub`, an embedded SQLite control plane that federates autonomous `pumiced` `/dev/kvm` nodes over Tailscale, WireGuard, or LAN HTTPS:

- **Control plane and CLI (`pumice fleet`).** Enroll or drain hosts, prewarm deterministic `WarmSpec` `C0` snapshots and `0o444` `FICLONE` `CacheKey` volumes (`pumice fleet warm`), and lease sandboxes across the fleet.
- **Zero-secret GitHub Actions CI (`actions/pumice-run`).** Exchange a GitHub OIDC JWT directly with `pumice-hub` (`oidc-policies`), and route untrusted fork PRs onto `tier=untrusted-pr` hosts with read-only `CacheKey` mounts and reverse-proxied access.
- **Execution-verified AI PR review (`examples/verified_pr_reviewer`).** Propose structured hypotheses and run commands and tests inside an ephemeral `pumice-hub` microVM lease before reporting results.
- **Fleet SDKs (`FleetClient`).** Control hosts, `WarmSpec` baselines, OIDC policies, and hybrid direct and proxied leases from [Python](sdk/python/README.md) (`FleetClient` and `AsyncFleetClient`) and [TypeScript](sdk/typescript/README.md) (`FleetClient` and `LeaseHandle`).

See [self-hosted multi-host fleet](docs/fleet-self-hosted.md) and [ADR 0005](docs/adr/0005-multi-host-microvm-fleet-and-ci-compute.md) for topology, OIDC claims mapping, and production hardening.

## Measured numbers

| Metric | Measured value | Notes |
| --- | --- | --- |
| In-place rollback | `<1 ms` (`656 us` and `838 us` p50) | 1 MiB and 16 MiB dirty RAM on `ext4`, default seccomp |
| Warm fork-to-exec | `3.5 ms` p50 | Pre-warmed `SpareVmmPool` and shared `C0` (`ext4`) |
| Memory density | `0.22x` PSS (`10.0 MiB` vs `46.1 MiB` RSS) | 16 concurrent siblings sharing clean `C0` pages |
| Secrets in guest RAM | `0` | Placeholders in guest, swapped on host by `pumice-proxy` |

Full six-gate acceptance results, `ext4` versus `erofs` tradeoffs, soak metrics, and `crates/pumice-bench` commands are in [benchmarks](docs/benchmarks.md).

## How the isolation holds up

- `pumiced` tracks dirty guest RAM via `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` and resets it in place with `process_madvise(MADV_DONTNEED)` under Firecracker's default seccomp filter. It advances `VirtioConsole` epochs without reconnecting sockets.
- Outbound HTTP and HTTPS traffic flows from `127.0.0.1:3128` over `VirtioConsole` Port 1 into host `pumice-proxy` with no TAP devices or `CAP_NET_ADMIN`. Real credentials stay in host environment variables or `chmod 600` files, and secret-bound routes drop compressed upstream responses before `AhoCorasick` scrubbing.
- Workspaces sync over Port 0 into host `pumice-cas` with no guest FUSE. Pumice enforces Linux `openat2` confinement (and `O_NOFOLLOW` on non-Linux clients), an unconditional `.git` block, and `--dry-run` gating on IDE and build-tool auto-execution files.
- Large dependency caches (`target/`, `node_modules/`) attach as `FICLONE` reflink clones from `0o444` read-only `CacheKey` bases so a compromised run cannot poison shared caches.

## Documentation and SDKs

- [Remote macOS quickstart](docs/quickstart-remote-macos.md). Connect Claude Code, Cursor, or Codex on macOS to a Linux `/dev/kvm` host.
- [Local Linux KVM quickstart](docs/quickstart-linux.md). Install assets, import OCI images, fork, roll back, and run local `pumice mcp`.
- [Project configuration](docs/project-config.md). Repeatable `pumice.toml` defaults, `pumice init` presets, and override precedence.
- [MCP guide](docs/mcp-guide.md). Compare the 7-tool Agent MCP tool set with the 36-tool local UDS mode and `-32003` scope checks.
- [Security model](docs/security-model.md). Threat model, zero-secret proxy scrubbing, `openat2` and `.git` guards, CoW cache anti-poisoning, and RBAC.
- [Architecture](docs/architecture.md). Layer A and Layer B dataflow, `SpareVmmPool`, `VirtioConsole` epoch fencing, dirty-page rollback, and repository map.
- [Benchmarks](docs/benchmarks.md). Six-gate `/dev/kvm` suite, `--soak` leak checks, and reproduction commands.
- [Python SDK](sdk/python/README.md), [TypeScript SDK](sdk/typescript/README.md), and [Examples](examples/README.md). Client libraries and example workflows.

## License and attribution

Licensed under [Apache-2.0](LICENSE). `pumice-vmm` embeds a derivative of [Firecracker](https://github.com/firecracker-microvm/firecracker). Upstream notices are in [NOTICE](NOTICE) and [THIRD-PARTY](THIRD-PARTY).

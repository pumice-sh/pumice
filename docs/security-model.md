# Security model

Pumice assumes the guest microVM runs untrusted code and that prompt injection inside repository files, dependencies, or web responses can steer a coding agent. Credentials, host files, and egress policy stay on the host outside guest RAM.

## Trust boundaries

| Principal | Access level | Enforced boundary |
| --- | --- | --- |
| Guest microVM (`pumice-agent`) | Untrusted | KVM hardware isolation, default Firecracker seccomp, cgroup v2, Port 0 and Port 1 framing only |
| Remote MCP Agent token | Semi-trusted, scoped | `POST /mcp` only (HTTP `403` on `/v1/**`), 7 tools with no `host_path` argument, `-32003` scope checks |
| Operator token or local UDS | Trusted | Full `/v1/**`, `/v1/cas/**`, `/v1/agent-tokens`, workspace push and pull, and `pumice mcp` full profile |

## Hardware isolation, seccomp, and cgroups

Every sandbox boots a dedicated Linux kernel under `/dev/kvm` inside `pumice-vmm`, an embedded Firecracker derivative running with Firecracker's default production seccomp filter. Acceptance benchmarks and tests never pass `--no-seccomp`. `pumiced` assigns per-sandbox cgroup v2 limits (`crates/pumice-daemon/src/cgroup/`), and `pumice daemon install` configures `Delegate=yes` in `systemd --user` so unprivileged hosts keep cgroup enforcement active.

## Zero guest secrets (`pumice-proxy`)

- **No host network devices in the guest.** Guest traffic hits `127.0.0.1:3128` inside the microVM and multiplexes over `VirtioConsole` Port 1 (`NetOpen`, `NetOpenAck`, `NetData`, and `NetClose`) to host `pumice-proxy`, with no TAP devices, bridges, or `CAP_NET_ADMIN`.
- **Deny-by-default egress and SSRF blocking.** Sandboxes start with `EgressPolicy::deny_all()`. When `--allow-host` is set, `pumice-proxy` resolves DNS on the host and rejects loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local and cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), multicast, and IPv4-mapped, NAT64, or 6to4 IPv6 encodings.
- **L7 method and path limits.** `read_only_hosts` allows safe read methods (`GET` and `HEAD`) while blocking `POST`, `PUT`, `DELETE`, and `PATCH`. `HttpCapabilityRule` (`capabilities`) restricts hosts to explicit HTTP methods and normalized path prefixes.
- **Host-held secrets in `SecretVault`.** Real credentials stay in host environment variables or `chmod 600` files inside `SecretVault`, while the guest sees only generated placeholders (`pumice_secret_...`). `pumice-proxy` swaps placeholders for real values only on outbound requests matching the bound host, query and body policy, and sandbox, keeping secrets out of guest RAM and `C0` and `C1` snapshots.
- **Fail-closed response scrubbing.** On secret-bound routes, `pumice-proxy` forces `Accept-Encoding: identity`. If an upstream server returns a compressed `Content-Encoding` (`gzip`, `deflate`, `br`, or `zstd`), `pumice-proxy` fails closed and drops the response. Uncompressed headers and bodies are scanned with `AhoCorasick` (including encoded secret variants) so echoed secrets are replaced with placeholders before reaching the guest.

## Zero guest FUSE and host merge-back guards (`pumice-cas`)

- **No guest FUSE or `virtiofs`.** `pumice-cas` keeps file trees in a host content-addressed store and syncs incremental deltas over `VirtioConsole` Port 0.
- **Kernel-enforced path confinement.** On Linux, host reads, atomic writes, and deletes in `crates/pumice-cas/src/host_fs.rs` use `SYS_openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, paired with `O_NOFOLLOW` and special-file checks. On non-Linux clients like macOS running `pumice workspace pull`, or on older kernels without `openat2`, `host_fs.rs` enforces `O_NOFOLLOW`, per-component symlink rejection, and canonical root checks.
- **Unconditional `.git` block.** `merge_guard` rejects any pull or merge-back touching `.git`, `.git/**`, or any `.git` path segment with `UnsafeMergePath`, even when `--allow-high-risk` is passed.
- **Gated IDE and build files.** Changes touching files that IDEs, agents, or build tools run automatically raise security warnings and stay blocked on `pumice workspace pull` and `merge-back` until you inspect `--dry-run` and confirm with `--allow-high-risk`:
  - Editor and agent hooks: `.vscode/**`, `.cursor/**`, and `.claude/**`
  - CI and environment hooks: `.github/workflows/**` and `.envrc`
  - Build manifests and scripts: `Makefile`, `GNUmakefile`, `build.rs`, `package.json`, `pyproject.toml`, and `Cargo.toml`

## Anti-poisoning `CacheKey` CoW disks (`pumice-disk`)

Multi-gigabyte dependency caches (`target/`, `node_modules/`) attach as explicit `virtio-blk` sparse `ext4` disks rather than sitting in guest RAM. `promote_cache_base` CoW-clones a validated disk into `<root>/cache-bases/<key>.img`, sets permissions to `0o444` (read-only), and records its SHA-256 digest. `clone_ephemeral_cache` then hands each sandbox an isolated `FICLONE` reflink clone of the read-only base, keeping guest writes local to that sandbox so they cannot poison future runs.

## Operator vs agent RBAC and TLS

- **Operator tokens.** Non-loopback binds (`--http-allow-remote`) require an operator `--http-auth-token` of at least 32 characters. Operator tokens access `/v1/**`, `/openapi.json`, `/v1/agent-tokens`, `/v1/cas/**`, and `POST /mcp`.
- **Scoped agent tokens.** Agent tokens minted via `pumice token mint` or `POST /v1/agent-tokens`, or set statically via `--http-agent-token`, use SHA-256 constant-time verification and expire on `--ttl`. They can call only `POST /mcp` (returning HTTP `403` on `/v1/**`) and enforce optional `sandbox_id` and `workspace_branch` bounds (returning JSON-RPC `-32003` on mismatch).
- **TLS verification.** Remote CLI commands and `pumice mcp` verify HTTPS endpoints against system CAs or an explicit `--ca-cert` (`PUMICE_CA_CERT`) PEM file.

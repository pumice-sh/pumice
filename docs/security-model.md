# Security model

Pumice assumes the guest microVM runs untrusted code and that a coding agent may be steered by prompt injection inside repository files, dependencies, or web responses. Credentials, host filesystem state, and egress policy stay on the host outside guest RAM.

## Trust boundaries

| Principal | Access level | Enforced boundary |
| --- | --- | --- |
| Guest microVM (`pumice-agent`) | Untrusted | KVM hardware isolation, default Firecracker seccomp, cgroup v2, Port 0 and Port 1 framing only |
| Remote MCP Agent token | Semi-trusted, scoped | `POST /mcp` only (HTTP `403` on `/v1/**`), 7 zero-`host_path` tools, `-32003` scope checks |
| Operator token or local UDS | Trusted | Full `/v1/**`, `/v1/cas/**`, `/v1/agent-tokens`, workspace push and pull, and `pumice mcp` full profile |

## Hardware isolation, seccomp, and cgroups

Every sandbox boots a dedicated Linux kernel under `/dev/kvm` inside `pumice-vmm`, an embedded derivative of Firecracker running with Firecracker's default production seccomp filter. Acceptance benchmarks and tests never pass `--no-seccomp`. `pumiced` assigns per-sandbox cgroup v2 limits (`crates/pumice-daemon/src/cgroup/`), and `pumice daemon install` configures `Delegate=yes` in `systemd --user` so unprivileged hosts keep cgroup enforcement.

## Zero guest secrets (`pumice-proxy`)

Guest networking requires no TAP devices, bridges, or `CAP_NET_ADMIN`. Inside the guest, proxy traffic hits `127.0.0.1:3128` and multiplexes over `VirtioConsole` Port 1 (`NetOpen`, `NetOpenAck`, `NetData`, and `NetClose`) to host-side `pumice-proxy`.

Sandboxes default to `EgressPolicy::deny_all()`. When `--allow-host` rules are set, `pumice-proxy` resolves DNS on the host and rejects loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, link-local and cloud metadata addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), multicast, and IPv4-mapped, NAT64, and 6to4 IPv6 encodings. On top of host allowlists, L7 `read_only_hosts` permits safe read methods (`GET` and `HEAD`) while blocking mutations (`POST`, `PUT`, `DELETE`, and `PATCH`), and `HttpCapabilityRule` (`capabilities`) restricts hosts to explicit HTTP methods and normalized path prefixes.

Real credentials stay in host environment variables or `chmod 600` files inside `SecretVault`. The guest sees only generated placeholders (`pumice_secret_...`). `pumice-proxy` swaps placeholders for real values only on outbound requests matching the bound host, query and body policy, and sandbox, so secrets never enter guest RAM or `C0` and `C1` snapshots.

On secret-bound routes, `pumice-proxy` forces `Accept-Encoding: identity`. If an upstream server ignores that header and returns a compressed `Content-Encoding` (`gzip`, `deflate`, `br`, or `zstd`), `pumice-proxy` fails closed and drops the response. `pumice-proxy` scans uncompressed headers and bodies with `AhoCorasick` (including encoded secret variants) and scrubs echoed secrets back to placeholders before they reach the guest.

## Zero guest FUSE and host merge-back guards (`pumice-cas`)

Workspaces never mount host directories over FUSE or `virtiofs`. `pumice-cas` stores file trees in a host content-addressed store and syncs incremental deltas over `VirtioConsole` Port 0.

On Linux, host reads, atomic writes, and deletes in `crates/pumice-cas/src/host_fs.rs` use `SYS_openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, paired with `O_NOFOLLOW` and special-file checks. On non-Linux clients (such as macOS running `pumice workspace pull`) or older kernels without `openat2`, `host_fs.rs` enforces `O_NOFOLLOW`, per-component symlink rejection, and canonical root confinement.

`merge_guard` unconditionally rejects any pull or merge-back touching `.git`, `.git/**`, or any `.git` path segment (`UnsafeMergePath`), even when `--allow-high-risk` is passed. Changes touching host auto-execution files raise security warnings and stay blocked on `pumice workspace pull` and `merge-back` until inspected with `--dry-run` and confirmed with `--allow-high-risk`:

- Editor and agent hooks including `.vscode/**`, `.cursor/**`, and `.claude/**`
- CI and environment hooks including `.github/workflows/**` and `.envrc`
- Build manifests and scripts including `Makefile`, `GNUmakefile`, `build.rs`, `package.json`, `pyproject.toml`, and `Cargo.toml`

## Anti-poisoning `CacheKey` CoW disks (`pumice-disk`)

Multi-gigabyte dependency caches (`target/`, `node_modules/`) attach via explicit `virtio-blk` sparse `ext4` disks rather than guest RAM. `promote_cache_base` CoW-clones a validated disk into `<root>/cache-bases/<key>.img`, sets permissions to `0o444` (read-only), and records its SHA-256 digest. `clone_ephemeral_cache` then gives each sandbox an isolated `FICLONE` reflink clone of the read-only base, so guest writes stay local to that sandbox and cannot poison future runs.

## Operator vs Agent RBAC and TLS

Non-loopback binds (`--http-allow-remote`) require an Operator `--http-auth-token` of at least 32 characters. Operator tokens access `/v1/**`, `/openapi.json`, `/v1/agent-tokens`, `/v1/cas/**`, and `POST /mcp`. Agent tokens (minted via `pumice token mint` or `POST /v1/agent-tokens`, or set statically via `--http-agent-token`) use SHA-256 constant-time verification and expire on `--ttl`. They can call only `POST /mcp` (returning HTTP `403` on `/v1/**`) and enforce optional `sandbox_id` and `workspace_branch` bounds (returning JSON-RPC `-32003` on mismatch). Remote CLI and `pumice mcp` verify HTTPS endpoints against system CAs or an explicit `--ca-cert` (`PUMICE_CA_CERT`) PEM file.

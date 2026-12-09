# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.8.x` | Yes |
| `< 0.8` | No (upgrade to `0.8.x`) |

## Reporting a vulnerability

Do **not** open public GitHub issues, pull requests, or discussions for undisclosed security vulnerabilities.

Report suspected vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/pumice-sh/pumice/security/advisories/new).

Include enough detail to reproduce the issue, such as the affected crate or component, reproduction steps or a proof of concept, the host kernel and distribution if the issue involves KVM, and the potential impact. We acknowledge receipt, investigate, and coordinate disclosure and a patched release before publishing details.

## Scope

The [security model](docs/security-model.md) covers four boundaries in Pumice:

- **Guest-to-host isolation (`pumice-vmm`, `pumice-agent`).** `pumice-vmm` and `pumice-agent` enforce the KVM boundary, seccomp filters, cgroup v2 limits, and `VirtioConsole` frame validation.
- **Host filesystem and CAS safety (`pumice-cas`, `pumice-disk`).** `pumice-cas` and `pumice-disk` stop path traversal and symlink escapes using `openat2` with `RESOLVE_BENEATH`, guard `.git` and auto-executed workspace files during merge-back, and isolate CoW dependency caches per sandbox.
- **Zero-trust egress proxy (`pumice-proxy`).** `pumice-proxy` blocks SSRF and private-IP routes, enforces L7 HTTP capability rules, swaps `SecretVault` placeholders on the host, and scrubs echoed secrets from responses.
- **Daemon and remote MCP access control (`pumice-daemon`, `pumice-cli`).** `pumiced` and `pumice` separate operator tokens from scoped agent bearer tokens, enforce `/mcp` sandbox and branch bounds, and validate TLS certificates.

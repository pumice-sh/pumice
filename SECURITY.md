# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.5.x` | Yes |
| `< 0.5` | No (upgrade to `0.5.x`) |

## Reporting a vulnerability

Do **not** open public GitHub issues, pull requests, or discussions for undisclosed security vulnerabilities.

Report suspected vulnerabilities privately using [GitHub Private Vulnerability Reporting](https://github.com/pumice-sh/pumice/security/advisories/new).

Include enough detail to reproduce the issue, such as the affected crate or component, reproduction steps or a proof of concept, the host kernel and distribution if the issue involves KVM, and the potential impact. We acknowledge receipt, investigate, and coordinate disclosure and a patched release before publishing details.

## Scope

Security-sensitive areas in Pumice include the components below, which are detailed in the [security model](docs/security-model.md):

- **Guest-to-host isolation (`pumice-vmm`, `pumice-agent`).** Covers the KVM boundary, seccomp filters, cgroup v2 enforcement, and `VirtioConsole` framing.
- **Host filesystem and CAS safety (`pumice-cas`, `pumice-disk`).** Covers path traversal and symlink escapes (`openat2` with `RESOLVE_BENEATH`), `.git` and host-RCE merge-back guards, and anti-poisoning CoW cache isolation.
- **Zero-trust egress proxy (`pumice-proxy`).** Covers SSRF and private-IP blocking, L7 HTTP capability rules, `SecretVault` placeholder swapping, and response secret scrubbing.
- **Daemon and remote MCP access control (`pumice-daemon`, `pumice-cli`).** Covers operator versus scoped agent bearer tokens, `/mcp` scope enforcement, and TLS certificate validation.

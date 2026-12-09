---
status: accepted
date: 2026-12-02
---

# Multi-host microVM fleet control plane (`pumice-hub`) and isolated AI CI and review compute

Pumice extends its Linux KVM microVM stack into a self-hosted, multi-host fleet platform (`crates/pumice-hub`) providing isolated compute with sub-millisecond rollback for coding agents, untrusted GitHub CI steps, and execution-verified AI code review. Rather than wrapping disparate hypervisors behind a lowest-common-denominator API or replacing generic Docker-in-Docker CI runners, `pumice-hub` coordinates autonomous `pumiced` hosts using locality-first affinity scheduling (`WarmSpec` `C0` baselines and `FICLONE` `CacheKey` placement), zero-secret GitHub OIDC trust federation, and a hybrid control and data plane.

## Locked architectural decisions

1. **Self-hosted BYO KVM fleet first.** Target teams and individuals running their own Linux `/dev/kvm` nodes (cloud bare-metal, Proxmox, or lab servers). Data models and APIs reserve `org_id` for future multi-tenancy without premature SaaS billing or multi-tenant quota machinery in MVP.
2. **Standalone `crates/pumice-hub` and SQLite WAL.** Build the fleet control plane as a dedicated crate and binary (`pumice-hub`) backed by embedded SQLite WAL (`FleetStore` trait). This avoids external database dependencies for self-hosters while leaving a clean Postgres seam.
3. **Hybrid control and data plane.** Expose a single public HTTPS `pumice-hub` gateway that reverse-proxies GitHub Actions and non-direct clients so `pumiced` hosts never need public IPs. Allow CLI and MCP clients on Tailscale, WireGuard, or private networks to talk directly to the chosen `pumiced` host using a short-lived host-scoped lease token. In MVP, `pumice-hub` dials `pumiced` hosts outbound over private or VPN links. Host-initiated NAT reverse tunnels are deferred to Phase 3.
4. **Zero-secret GitHub OIDC and static org and API tokens.** Verify GitHub Actions OIDC JWTs against GitHub's JWKS and declaratively map `(repository, repository_owner, event_name, ref, job_workflow_ref)` to `(org_id, target_tier, egress_profile, cache_mode, resource_limits)`. External fork `pull_request` workflows authenticate with zero repository secrets and land strictly on `tier=untrusted-pr` hosts with read-only `CacheKey` mounts and no operator privileges. Per-repo and per-PR concurrency caps, hard lease TTLs, and optional `author_association` or label gates guard those runs from day 1. Non-GitHub CI, CLI, and MCP clients use static org and API tokens.
5. **Host-local `C0` snapshots and lazy CPU-agnostic artifact hydration.** Keep Firecracker and `pumice-vmm` `C0` memory snapshots strictly local to each host (never migrated across heterogeneous CPUs or microarchitectures) and index them by a deterministic declarative `WarmSpec` hash (`oci_image_digest + setup_script_hash + arch + mem_mb + vcpu`). Cross-host hydration lazily pulls only CPU-agnostic artifacts (OCI images, content-addressed `pumice-cas` blobs, and `CacheKey` archives) from S3, R2, or peer `pumiced` nodes, then warms `C0` locally.
6. **Locality-first affinity scheduling.** Apply hard filters (`status == Ready`, matching `arch`, matching `tier` and labels, available RAM and PSS, and sandbox headroom) followed by locality-first scoring (`warm C0 for WarmSpec` > `warm CacheKey` > `available RAM and PSS headroom`). Concurrent PR tests and AI review probes pack onto the same warm host to preserve `3.5 ms` forks and `0.22x` PSS sharing before spilling to a cold host.
7. **Explicit host and lease state machines.**
   - Host lifecycle transitions follow `Enrolling -> Ready -> Draining -> Offline`. Heartbeat lease timeout promotes a host to `Offline`. `Draining` rejects new placements while letting in-flight CI and review jobs finish cleanly.
   - Lease lifecycle transitions follow `Pending -> Placed(host_id) -> Running -> Completed | Failed | Expired`. Leases are keyed by client idempotency tokens such as GitHub `run_id + job_id + attempt`, and dual Hub and Host TTL enforcement prevents orphan sandboxes.
8. **GitHub CI and AI review entrypoints.** Provide `pumice-sh/run-action` to offload untrusted build, test, or agent steps onto `pumice-hub`, alongside a reference `verified-ai-review.yml` workflow. In that workflow, an AI reviewer forks a PR sandbox in milliseconds, writes and runs a reproduction PoC test, posts a review comment only when reproduced, and rolls back in `<1 ms` on false positives. Meanwhile, `pumice-cas` `merge_guard` gates any suggested patches.

## Daemon prerequisite seams

- Add `AuthPrincipal::Lease(LeaseTokenScope)` in `crates/pumice-daemon/src/http_gateway/auth.rs` confined to one `sandbox_id` and one `workspace_branch` across exec, rollback, CAS sync, and MCP. By contrast, existing `AuthPrincipal::Agent` is restricted exclusively to `POST /mcp`.
- Add `GET /v1/node/status` on `pumiced` reporting host `arch`, `labels`, physical and free memory and PSS headroom, running sandbox count, `SpareVmmPool` availability, and locally warm `WarmSpec` `C0` and `CacheKey` IDs.
- Standardize deterministic `WarmSpec` hashing and lazy CAS and `CacheKey` pull hooks on `pumiced`.

## Phased rollout

- **Phase 1 (minimal multi-host fleet).** Implement `pumiced` node status and `AuthPrincipal::Lease`, `crates/pumice-hub` with SQLite WAL `FleetStore`, host state machine, locality affinity scheduler, static token and GitHub OIDC policy engine, hybrid reverse proxy, and `pumice fleet` CLI management.
- **Phase 2 (GitHub AI CI and verified AI review).** Add `pumice-sh/run-action`, the `verified-ai-review.yml` reference template, and `main`-branch push workflows to refresh `WarmSpec` and `CacheKey` baselines.
- **Phase 3 (cold-node hydration and NAT traversal).** Add S3 and R2 lazy `pumice-cas` and `CacheKey` synchronization and host-initiated bidirectional reverse tunnels into `pumice-hub`.

## Considered options

- **Multi-hypervisor "SuperVMM" abstraction as the primary MVP thesis** (wrapping Firecracker, Cloud Hypervisor, QEMU, Apple Virtualization.framework, and libkrun). Rejected for MVP because lowest-common-denominator VM traits flatten away `<1 ms` dirty-page rollback and `0.22x` PSS sharing. Capability-typed secondary backends can be layered later once real fleet workloads justify them.
- **Drop-in generic GitHub Actions runner replacement** (Docker-in-Docker and arbitrary TCP and UDP). Rejected because it conflicts with [ADR-0004](0004-virtio-console-proxy-tunnel-no-tap.md) (no TAP or `virtio-net`), competes in a crowded commodity market, and wastes Pumice's sub-millisecond rollback edge.
- **Kubernetes, Raft, a shared distributed filesystem, or live VM migration.** Rejected to keep self-hosted deployments a single binary with zero distributed-storage ops and full host autonomy.
- **Cross-host `C0` memory snapshot shipping.** Rejected due to CPUID and microarchitecture mismatch hazards on KVM restore and multi-hundred-MB network transfer latency.
- **Static-token-only GitHub authentication.** Rejected because GitHub withholds repository secrets on external fork `pull_request` workflows, blocking the core untrusted-PR execution use case.
- **Host-initiated NAT reverse tunnels in MVP.** Deferred to Phase 3 so Phase 1 stays focused on scheduler semantics, OIDC trust mapping, and hybrid routing over Tailscale, WireGuard, or private HTTPS.

## Consequences

- Autonomous `pumiced` hosts survive a `pumice-hub` restart or outage without disrupting running microVMs, and remain directly reachable via `pumice remote` for operator debugging.
- External fork PRs run without guest secrets ([ADR-0004](0004-virtio-console-proxy-tunnel-no-tap.md)), without writable shared build caches (`FICLONE` `0o444` bases), and with `merge_guard` blocking patches to `.git` and repository config files that execute automatically.
- Each host builds each `WarmSpec` `C0` snapshot once locally after pulling CPU-agnostic artifacts. Heterogeneous `x86_64` and `arm64` hosts coexist safely in one fleet.
- Supporting keyless GitHub OIDC on public repositories requires strict per-repo and per-PR concurrency limits, short TTLs, and optional association or label policies enforced in `pumice-hub`.

---
status: accepted
date: 2026-11-27
---

# Fork and rollback microVM engine base with host-side platform extensions

Pumice targets Linux KVM hosts as a low-latency microVM fork and in-place rollback engine. Layer A consists of customized Firecracker, `MAP_PRIVATE` shared `C0` baselines, coalesced `MADV_DONTNEED` under default production seccomp, reconnect-free `VirtioConsole`, read-only DAX rootfs, and a `tmpfs` writable overlay. Self-hosted coding-agent platform features belong in Layer B strictly as host-side extensions outside the guest and the `<1 ms` rollback hot path: a default-deny egress proxy, host-side zero-trust secret injection, workspace and Git sync, and optional CoW persistent disks. Keeping Layer B outside the VM preserves a 2 to 3 orders of magnitude fork and rollback speed advantage for RL rollouts, evals, and tree search while staying composable for enterprise self-hosted coding agents.

## Considered options

- **Cross-platform local developer sandbox (macOS and Linux, ArcBox and Docker Desktop model).** Rejected. This model competes head-on in a crowded Apple Silicon and OCI market where KVM-specific in-place memory rollback provides no differentiation.
- **Guest-embedded credentials and stateful root disk coupled into the core runtime.** Rejected. Long-lived secrets inside guest RAM or snapshots break prompt-injection containment and cross-rollback safety. Coupling large persistent disks into the base runtime destroys sub-millisecond in-place rollback.

## Consequences

- Linux `/dev/kvm` (bare metal, cloud metal, or Linux dev hosts) is the primary runtime target. Local macOS desktop parity is out of scope for the core engine.
- Real credentials never enter guest environment variables, guest RAM, or snapshot files. Only opaque placeholders live inside the guest, and a host-side proxy substitutes real values in flight.
- `MADV_DONTNEED` in-place rollback reverts private dirty pages back to the shared read-only `C0` baseline file. `C0` baselines must contain no tenant secrets and must never be shared across untrusted security domains if customized with sensitive data.
- Large persistent coding workspaces (such as multi-GB `node_modules` or build caches) belong on an explicit Layer B CoW disk tier whose rollback uses block-level CoW snapshots rather than mutating Layer A's pure-RAM `<1 ms` fast path.

---
status: accepted
date: 2026-11-27
---

# Kernel read-only CAS and host-side workspace CAS without guest FUSE

Pumice will not mount FUSE-based branching filesystems (such as `LayerFS`) inside the microVM guest execution hot path. Multi-image base deduplication will evolve through kernel-native read-only DAX filesystems (moving from `ext4` to `EROFS` with content-addressed block deduplication), while content-addressed workspace branching, persistence, diffing, and merging will live on the host control plane (Layer B).

## Considered options

- **FUSE or `virtiofs` content-addressed branching filesystem mounted directly as the guest writable workspace.** Rejected. Crossing the guest and host FUSE boundary degrades heavy compile and metadata workloads (`cargo build`, `npm install`, and large repo scans), introduces path-traversal risks, and rewinds only files rather than whole-machine state (RAM, running processes, and open descriptors).
- **Per-image duplicated flat `ext4` files indefinitely.** Rejected beyond small image counts. Scaling to hundreds of SWE-bench or repository images requires block-level deduplication and a shared host page cache.

## Consequences

- Layer A keeps native in-guest `tmpfs` and DAX I/O performance and whole-machine atomic `<1 ms` rollback (files, memory, and processes).
- Upgrading the read-only rootfs format from `ext4` to `EROFS` over `virtio-pmem` DAX provides compact metadata, cross-VM host page-cache sharing, and content-addressed deduplication with zero FUSE overhead.
- Layer B can store checkpointed workspace deltas in a host-side CAS tree for fast multi-branch code review and safe merge-back into host Git repositories without slowing down in-VM execution.

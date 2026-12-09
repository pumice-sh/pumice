---
status: accepted
date: 2026-11-27
---

# Offline OCI image import with no runtime OCI stack

Pumice will not run an OCI runtime (`containerd`, `runc`, or multi-layer OverlayFS) inside the microVM execution path. Instead, `pumice image import` flattens OCI layers offline into a 2 MiB-aligned read-only image (`ext4`, and later `EROFS`) with the static `pumice-agent` PID 1 and image metadata (`ENV`, `PATH`, and `WORKDIR`) baked in. Offline import supports existing SWE-bench and enterprise Dockerfiles without sacrificing `virtio-pmem` DAX or sub-millisecond rollback latency.

## Considered options

- **Full OCI container runtime inside the microVM.** Rejected. Layer unpacking, overlay churn, and container-runtime semantics add startup jitter, storage overhead, and state complexity directly on the hot path.
- **Reject OCI completely and require custom `rootfs` build scripts.** Rejected. Most RL and eval environments (such as SWE-bench) and team repositories distribute Dockerfiles or OCI images. Requiring bespoke rootfs pipelines would block adoption.

## Consequences

- Runtime execution remains 100% flat read-only DAX plus in-guest `tmpfs`, whether an image originated from `tools/pumice-assets` or an imported OCI image.
- `pumice image import` is the first post-MVP-1 ecosystem adapter and can optionally warm and save a `C0` baseline snapshot immediately after import.
- Container-specific runtime features (such as arbitrary Docker `ENTRYPOINT` daemons or nested `systemd` units) are either translated or out of scope for the minimal PID 1 `pumice-agent` boot path.

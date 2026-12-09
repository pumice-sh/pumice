# Architecture

Pumice splits the runtime into a minimal KVM execution path (**Layer A**) and host-side platform services (**Layer B**). Secret injection, egress filtering, CAS branching, and CoW disk management stay on the host so they never add latency or extra code to the `<1 ms` fork and rollback loop.

## Layer A and Layer B dataflow

```text
  Host Control Plane (Layer B)                      MicroVM Guest (Layer A, default seccomp)
  +-------------------------------------------+     +----------------------------------------+
  | pumice CLI / pumice mcp / SDKs            |     | pumice-agent (PID 1, static musl)      |
  |        | UDS gRPC        | HTTP /v1/*     |     |  - Port 0: exec / PTY / file sync / rb |
  |        +--------+--------+                |     |  - Port 1: 127.0.0.1:3128 proxy mux    |
  |                 v                         |     |  - RO DAX rootfs (ext4 or EROFS)       |
  |              pumiced                      |     |  - tmpfs (huge=always) writable overlay|
  |     (SpareVmmPool, C0/C1/C2, cgroup v2)   |     |  - optional virtio-blk (pumice-disk)   |
  |        |            |             |       |     +-------------------^--------------------+
  |  ctrl.sock     net.sock       host CAS    |                         | VirtioConsole
  |        |            |             |       |                         | (epoch-fenced)
  |  +-----v----+  +----v-----+  +----v-----+ |                         |
  |  |pumice-vmm|  |  pumice- |  | pumice-  |-+-------------------------+
  |  |(seccomp) |  |  proxy   |  | cas/disk |
  |  +----------+  |TLS/MITM  |  |diff/CoW  |
  |                |secrets   |  +----------+
  |                +----------+
  +-------------------------------------------+
```

1. **Fork.** On UDS gRPC or HTTP `/v1/*` requests, `pumiced` claims a pre-spawned `pumice-vmm` child from `SpareVmmPool`, maps a `C0` snapshot with `MAP_PRIVATE`, attaches host CAS state and optional `pumice-disk` `FICLONE` volumes, and resumes `pumice-agent` (PID 1).
2. **Execute and proxy.** Commands, PTY streams, file copies, and CAS delta sync run over `VirtioConsole` Port 0 (`ctrl.sock`), while outbound guest HTTP and HTTPS traffic from `127.0.0.1:3128` multiplexes over Port 1 (`net.sock`) to host `pumice-proxy` for allowlist checks and secret substitution.
3. **Roll back.** On `PUT /vm/rollback`, `pumice-vmm` clears dirty guest RAM in place with `process_madvise(MADV_DONTNEED)` and advances `rollback_epoch` on `VirtioConsole`, so the next command runs without rebooting the kernel or reconnecting sockets.

## `SpareVmmPool` and warm `C0` fork

Cold-booting a kernel on every sandbox request is too slow for tree search or interactive agent retries. Instead, Pumice keeps a warm checkpoint and a pool of idle VMM processes ready:

1. `pumice image import` flattens an OCI image offline into a 2 MiB-aligned read-only DAX `ext4` or `EROFS` image (`virtio-pmem`) with static musl `pumice-agent` as PID 1 and an in-guest `tmpfs` (`huge=always`) writable overlay.
2. `SpareVmmPool` (`crates/pumice-daemon/src/spare_pool.rs`) keeps idle `pumice-vmm` child processes pre-spawned.
3. Forking from a warm `C0`, `C1`, or `C2` checkpoint pulls an idle VMM from `SpareVmmPool`, maps the parent's `MAP_PRIVATE` snapshot memory file, notifies `pumiced` over `ctrl.sock`, and resumes the already-running `pumice-agent` loop without booting a kernel or tearing down VirtIO sockets.
4. Clean pages from the `C0` snapshot stay shared across concurrent siblings, giving about `0.22x` PSS-to-RSS memory density across 16 siblings.

## `VirtioConsole` dual-port epoch fencing

`VirtioConsole` (`src/vmm/src/devices/virtio/console/`, `VIRTIO_CONSOLE_F_MULTIPORT`) exposes two raw non-console ports over each VM's `ctrl.sock` Unix socket:

- **Port 0 (`pumice.ctrl`, `/dev/vport0p0`).** Carries command exec, PTY streams, file copy, CAS workspace delta sync, and rollback control frames (`msg_type < 0x20`).
- **Port 1 (`pumice.data`, `/dev/vport0p1`).** Carries multiplexed loopback TCP streams (`127.0.0.1:3128`) tunneled to host `pumice-proxy` (`msg_type >= 0x20`).

Each `PUT /vm/rollback` advances `rollback_epoch` monotonically (`next_non_zero_epoch`, skipping wildcard `0`). `VirtioConsole` drops stale in-flight frames from prior epochs instead of tearing down and reconnecting sockets, so `pumice-agent` is ready for the next exec right after rollback.

Idle vCPU waits pair guest KVM halt-polling (`halt_poll_ns = 200000`) with an adaptive spin-then-park loop and `std::thread::yield_now()` backoff in `VirtioConsole` to prevent spin stalls when a vCPU, VMM thread, and client share one CPU core.

## `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` and `process_madvise(MADV_DONTNEED)`

In-place rollback (`PUT /vm/rollback`) resets dirty guest memory without copying clean pages:

1. `src/vmm/src/vstate/vm.rs` enables `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` (`KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE`) so KVM tracks only memory pages written since the checkpoint or previous rollback.
2. On rollback, `src/vmm/src/vstate/memory.rs` reads the dirty bitmap, coalesces contiguous dirty guest ranges into `iovec` batches, and calls `process_madvise(PIDFD_SELF, ..., MADV_DONTNEED)` (falling back to per-range `madvise` on `ENOSYS`, `EBADF`, `EINVAL`, or `EPERM`) under Firecracker's default production seccomp filter.
3. Dropping private dirty pages restores the `MAP_PRIVATE` mapping directly to the clean `C0` snapshot backing file.

## Repository map

| Area | Path | Purpose |
| --- | --- | --- |
| ADRs | [`docs/adr/`](adr/0001-fork-rollback-engine-base-with-host-side-platform-extensions.md) | Engine split (`0001`), offline OCI (`0002`), no guest FUSE (`0003`), proxy tunnel (`0004`), fleet and CI compute (`0005`) |
| Embedded VMM | [`crates/pumice-vmm/`](../crates/pumice-vmm/), [`src/vmm/`](../src/vmm/) | `pumice-vmm` and VMM core with `MADV_DONTNEED` rollback, dirty tracking, and `VirtioConsole` epochs |
| Control plane | [`crates/pumice-daemon/`](../crates/pumice-daemon/) | gRPC, HTTP, OpenAPI, and Prometheus daemon, `SpareVmmPool`, and [`cgroup/`](../crates/pumice-daemon/src/cgroup/) |
| Guest PID 1 | [`crates/pumice-agent/`](../crates/pumice-agent/) | Static musl guest supervisor with Port 0 exec, PTY, copy, and sync, plus Port 1 `127.0.0.1:3128` mux |
| Host storage | [`crates/pumice-cas/`](../crates/pumice-cas/), [`crates/pumice-disk/`](../crates/pumice-disk/) | Workspace CAS and `ImageCasStore`, `openat2` and `merge_guard`, `FICLONE` sparse `ext4` CoW disks |
| Host proxy | [`crates/pumice-proxy/`](../crates/pumice-proxy/) | Allowlist egress proxy, L7 capability rules, TLS MITM Git CA, secret swap, and scrubbing |
| CLI and MCP | [`crates/pumice-cli/`](../crates/pumice-cli/) | `pumice` CLI (`setup`, `doctor`, `sandbox`, `workspace`, `image`, `disk`, `remote`, `token`, `mcp`) |
| SDKs and examples | [`sdk/python/`](../sdk/python/README.md), [`sdk/typescript/`](../sdk/typescript/README.md), [`examples/`](../examples/README.md) | Python gRPC SDK, TypeScript REST SDK, and RL, SWE-bench, and agent scripts |
| Benchmarks and release | [`crates/pumice-bench/`](../crates/pumice-bench/Cargo.toml), [`tools/pumice-assets/`](../tools/pumice-assets/README.md), [`tools/pumice-release/`](../tools/pumice-release/README.md) | Live KVM 6-gate and `--soak` suite, rootfs and kernel builder, and tarball packager |
| CI | [`.github/workflows/pumice.yml`](../.github/workflows/pumice.yml) | Rust, embedded VMM, ARM64 cross-check, host matrix, Python, and TypeScript CI |

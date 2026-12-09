---
status: accepted
date: 2026-11-28
---

# Zero-root guest-to-host proxy tunnel over VirtioConsole without TAP or virtio-net

Pumice routes guest outbound proxy traffic to the host-side `pumice-proxy` by multiplexing loopback TCP connections (`127.0.0.1:<proxy_port>` inside the guest) over the existing `VirtioConsole` Port 1 data channel (`NetOpen`, `NetOpenAck`, `NetData`, and `NetClose` wire frames) rather than attaching `virtio-net` and host TAP devices. This design provides zero-trust egress filtering and host-side secret placeholder injection for unprivileged users with no `root` or `CAP_NET_ADMIN`, no extra VirtIO devices or Firecracker seccomp changes, and no impact on `<1 ms` in-place `PUT /vm/rollback`.

## Considered options

- **`virtio-net`, TAP, and host `nftables` DNAT.** Rejected as the default datapath. This requires `CAP_NET_ADMIN` or root setup on the host, fails inside unprivileged containers and LXC, adds a stateful network device to `Vmm::rollback`, and exposes raw L2 and L3 packet handling to the guest.
- **`virtio-vsock` dedicated socket transport.** Rejected for MVP and v0.2. Adding a second VirtIO stream device requires resetting or reconnecting it on in-place rollback, whereas `VirtioConsole` already provides reconnect-free `epoch_id` isolation and proven `<1 ms` rollback support.

## Consequences

- The guest has no external network interface (only `lo` at `127.0.0.1`). Proxy bypass, raw packet spoofing, and direct LAN or IMDS access are impossible at the VM boundary.
- On `PUT /vm/rollback`, guest loopback sockets vanish atomically with `MADV_DONTNEED`, and `epoch_id` increments drop stale in-flight `NetData` frames automatically.
- Non-HTTP protocols such as raw UDP and ICMP remain unsupported in zero-root proxy mode. Full `virtio-net` can be added later as an explicit opt-in tier if needed.

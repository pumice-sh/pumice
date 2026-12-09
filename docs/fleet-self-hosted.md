# Self-hosted multi-host fleet with `pumice-hub`

`pumice-hub` coordinates multiple `pumiced` KVM hosts behind a single HTTPS control plane. It handles locality-first scheduling, per-repo and per-PR concurrency caps, GitHub Actions OIDC trust mapping, and both proxied and direct sandbox access.

## Topology

```text
GitHub Actions (OIDC JWT) ──HTTPS──▶ Reverse proxy (Caddy / nginx / Tailscale Serve)
                                            │
CLI / CI (`pm_hub_` token) ─────────────────┴──▶ pumice-hub (127.0.0.1:8444, SQLite WAL)
                                                       │
                                      Tailscale / WireGuard / private LAN
                                        ┌──────────────┴──────────────┐
                                        ▼                             ▼
                                  pumiced host A                pumiced host B
```

- `pumiced` nodes never need public IP addresses. `pumice-hub` polls `/v1/node/status` and places sandboxes over your private network (`Tailscale`, `WireGuard`, or LAN HTTPS).
- Untrusted GitHub workflows talk through the `pumice-hub` lease proxy at `/v1/fleet/leases/{id}/proxy/*`. Trusted clients on your private network can receive direct host endpoints with short-lived host-scoped lease tokens via `--access-mode hybrid` or `--access-mode direct`.

## 1. Prepare host `pumiced` nodes

On each Linux `/dev/kvm` host, verify `pumice doctor`. Start `pumiced` bound to its private or VPN IP (or behind a local TLS reverse proxy) with a `PUMICE_HTTP_AUTH_TOKEN` of at least 32 characters and optional scheduling labels such as `--node-label tier=untrusted-pr`. Read the [remote macOS quickstart](quickstart-remote-macos.md) for `pumiced` gateway options.

## 2. Run `pumice-hub` under `systemd --user`

1. Create `~/.config/pumice/pumice-hub.env` with `0600` permissions:

   ```bash
   install -d -m 0700 ~/.config/pumice ~/.local/share/pumice
   cat > ~/.config/pumice/pumice-hub.env <<EOF
   PUMICE_HUB_ADMIN_TOKEN=$(openssl rand -hex 24)
   PUMICE_HOST_KVM1_TOKEN=<pumiced-host-1-operator-token>
   PUMICE_HOST_KVM2_TOKEN=<pumiced-host-2-operator-token>
   EOF
   chmod 0600 ~/.config/pumice/pumice-hub.env
   ```

   Keep `PUMICE_HUB_BIND=127.0.0.1:8444` behind Caddy, nginx, or Tailscale Serve TLS termination. To bind directly to a private non-loopback IP instead, set `PUMICE_HUB_ALLOW_REMOTE=true` and use a `PUMICE_HUB_ADMIN_TOKEN` of at least 32 characters.

2. Install the unit from [pumice-hub.service.template](../tools/pumice-release/systemd/pumice-hub.service.template), substituting `__BIN_DIR__`, then start it:

   ```bash
   sed "s|__BIN_DIR__|$HOME/.local/bin|g" \
     tools/pumice-release/systemd/pumice-hub.service.template \
     > ~/.config/systemd/user/pumice-hub.service
   systemctl --user daemon-reload
   systemctl --user enable --now pumice-hub
   ```

## 3. Configure `pumice fleet` profiles

Store named hub profiles alongside your `pumice remote` profiles in `~/.config/pumice/config.json` (`0600`):

```bash
pumice fleet profile add prod \
  --url https://hub.example.internal \
  --token "$PUMICE_HUB_ADMIN_TOKEN" \
  --use

pumice fleet profile ls
```

`pumice fleet` checks `--hub`, `--token`, `--ca-cert`, and `--hub-profile` (or `PUMICE_HUB_URL`, `PUMICE_HUB_TOKEN`, `PUMICE_HUB_CA_CERT`, and `PUMICE_HUB_PROFILE`) before falling back to the active hub profile.

## 4. Enroll hosts, policies, and leases

Enroll hosts using environment variables from `pumice-hub.env` (`env:VAR`) or `file:/path` so raw host tokens stay out of SQLite:

```bash
pumice fleet host add kvm-eu-1 \
  --endpoint http://100.64.0.11:8080 \
  --auth-token-ref env:PUMICE_HOST_KVM1_TOKEN \
  --arch x86_64 \
  --label tier=untrusted-pr \
  --max-sandboxes 64 \
  --mem-reserve-mib 2048

pumice fleet host ls
pumice fleet status
```

Configure GitHub Actions OIDC trust policies and static `pm_hub_` CI tokens:

```bash
pumice fleet oidc add github-pr-ro \
  --repo-pattern "pumice-sh/*" \
  --target-tier untrusted-pr \
  --event pull_request \
  --cache-mode ro \
  --max-concurrent-per-repo 8 \
  --max-concurrent-per-pr 2 \
  --max-lease-ttl 30m

pumice fleet token mint local-ci \
  --role ci-runner \
  --allowed-tier untrusted-pr \
  --ttl 24h
```

Allocate, inspect, and release leases manually to verify scheduling or debug issues:

```bash
pumice fleet lease create \
  --repo pumice-sh/pumice \
  --pr 42 \
  --branch pr/42 \
  --label tier=untrusted-pr \
  --ttl 15m \
  --access-mode hybrid

pumice fleet lease ls
pumice fleet lease release <lease-id>
```

## 5. Declarative `WarmSpec` prewarming and `main`-branch cache refresh

Declare your repository baseline in `pumice.toml` under `[warm]`:

```toml
version = 1

[warm]
oci_image_digest = "sha256:..."
setup_script_file = "./scripts/warm-setup.sh"
arch = "x86_64"
vcpus = 2
mem_mib = 1024
labels = { tier = "untrusted-pr" }
cache_key = "cargo-main"
cache_mount_path = "/cache"
cache_size_mib = 4096
cache_refresh_script = "cargo fetch --locked"
```

Prewarm matching `Ready` hosts across the fleet:

```bash
pumice fleet warm --from-config --dry-run
pumice fleet warm --from-config
pumice fleet warm --from-config --force-refresh-cache
```

For automated refreshes on `main` pushes with an `RW` OIDC policy (keeping PR jobs `RO` only), read [fleet-warm-main.yml](examples/fleet-warm-main.yml).

For keyless CI offloading and execution-verified AI PR review, read:
- [actions/pumice-run/README.md](../actions/pumice-run/README.md) for the GitHub Action (`id-token: write`, CAS or tar sync, read-only `CacheKey` mounts, and rollback retries).
- [examples/verified_pr_reviewer/README.md](../examples/verified_pr_reviewer/README.md) and [verified-ai-review.yml](examples/verified-ai-review.yml) for the PoC-verified PR reviewer that rolls back and suppresses unreproduced guesses.

## 6. Host maintenance with `drain` and `undrain`

Before upgrading `pumiced` or rebooting a KVM node:

```bash
pumice fleet host drain kvm-eu-1   # Stops new placements while active leases finish
pumice fleet host undrain kvm-eu-1 # Returns host to READY/OFFLINE scheduling
```

## 7. NAT reverse tunnel (`tunnel://<host_id>`)

KVM hosts behind home routers, carrier NAT, or restrictive firewalls can serve leases with zero open inbound TCP ports by opening an outbound TLS WebSocket tunnel back to `pumice-hub`.

1. Enroll the host in `pumice-hub` with the virtual `tunnel://<host_id>` endpoint scheme (where the suffix after `tunnel://` matches `host_id`) and a `file:` or `env:` operator token reference:

```bash
pumice fleet host add kvm-nat-1 \
  --endpoint tunnel://kvm-nat-1 \
  --auth-token-ref env:PUMICE_HOST_TOKEN \
  --label tier=untrusted-pr
```

2. Start `pumiced` on the KVM host pointing at `pumice-hub`. Omit `--http-addr` for tunnel-only mode, or run both together:

```bash
pumiced \
  --node-id kvm-nat-1 \
  --http-auth-token "$PUMICE_HOST_TOKEN" \
  --hub-tunnel-url https://hub.example.com \
  --hub-host-id kvm-nat-1 \
  --hub-tunnel-token "$PUMICE_HOST_TOKEN" \
  --hub-ca-cert /etc/pumice/hub-ca.pem
```

Tunnel connection and lease behavior:

- `pumiced` holds an authenticated RFC 6455 connection (`GET /v1/fleet/hosts/{id}/tunnel`), answers WebSocket `Ping` keepalives, and reconnects with exponential backoff.
- For managed hosts, `pumice daemon install` accepts `--hub-tunnel-url`, `--hub-host-id`, `--hub-ca-cert`, and a `0600` `--hub-env-file` containing `PUMICE_HUB_TUNNEL_TOKEN=...` to generate a hardened `systemd --user` service.
- While disconnected, `pumice fleet host ls` reports `TUNNEL=-` (`tunnel_connected: false`), and the scheduler skips the host.
- `DIRECT` leases skip `tunnel://` hosts. `HYBRID` leases clamp to `PROXY` (`direct = null`) and route runner traffic through `/v1/fleet/leases/{id}/proxy` over the tunnel.

## 8. Cold-node S3 and Cloudflare R2 lazy hydration

Newly joined or scaled-out KVM hosts can hydrate missing `pumice-cas` workspace blobs and immutable `CacheKey` volumes on demand from an S3-compatible object store (AWS S3, Cloudflare R2, or MinIO) without syncing the entire fleet up front.

Configure each `pumiced` worker with shared bucket credentials:

```bash
pumiced \
  --http-addr 127.0.0.1:8080 \
  --http-auth-token "$PUMICE_HOST_TOKEN" \
  --artifact-s3-endpoint https://<account-id>.r2.cloudflarestorage.com \
  --artifact-s3-bucket pumice-artifacts \
  --artifact-s3-region auto \
  --artifact-s3-prefix prod-fleet \
  --artifact-s3-access-key "$S3_ACCESS_KEY_ID" \
  --artifact-s3-secret-key "$S3_SECRET_ACCESS_KEY"
```

Hydration runs across four paths:

- **Lazy CAS workspace hydration.** `POST /v1/cas/missing-blobs` and `GET /v1/cas/blobs/{digest}` pull missing blobs from `cas/v1/<d[0..2]>/<d[2..4]>/<digest>` and verify SHA-256 digests before storing them locally. `PUT /v1/cas/blobs/{digest}` publishes verified blobs asynchronously.
- **Atomic `CacheKey` publishing.** `POST /v1/fleet/warm` publishes refreshed cache volumes via `POST /v1/caches/{key}/publish`, uploading `caches/v1/<key>.img.gz` before the SHA-256 manifest `caches/v1/<key>.json`.
- **Single-flight `CacheKey` hydration.** When `POST /v1/fleet/leases` schedules a lease requesting `cache_key` onto a cold host (`artifact_store_configured: true`), `pumice-hub` calls `POST /v1/caches/{key}/hydrate`. The host verifies compressed bounds and SHA-256, imports the read-only `0o444` base atomically, and attaches it to the sandbox.
- **Manual cache commands.** Operators can invoke either step with `pumice cache publish <key> --remote ...` and `pumice cache hydrate <key> --remote ...`.

## 9. Native hub TLS, mTLS, and Prometheus observability

`pumice-hub` can terminate HTTPS and WebSocket (`wss://`) traffic directly with `rustls`, verify client certificates (mTLS), and expose Prometheus metrics and structured audit logs:

```bash
pumice-hub \
  --bind 0.0.0.0:8444 \
  --allow-remote \
  --bootstrap-admin-token "$PUMICE_HUB_ADMIN_TOKEN" \
  --tls-cert /etc/pumice/hub-fullchain.pem \
  --tls-key /etc/pumice/hub-key.pem \
  --tls-client-ca /etc/pumice/fleet-clients-ca.pem \
  --metrics-bind 127.0.0.1:9091
```

- **Native TLS and mTLS.** `--tls-cert` and `--tls-key` enable HTTPS and `wss://` on `--bind`. Add `--tls-client-ca` to enforce mutual TLS against that CA bundle, or omit it for loopback and reverse-proxy setups without client certificates.
- **Prometheus metrics.** `--metrics-bind` serves unauthenticated Prometheus `0.0.4` gauges and counters at `GET /metrics` on loopback (pass `--allow-remote` to expose it off-host). Fleet admins can also scrape `GET /v1/fleet/metrics` on the authenticated control plane. Exported series: `pumice_hub_hosts_total`, `pumice_hub_hosts_tunnel_connected`, `pumice_hub_hosts_artifact_store_configured`, `pumice_hub_leases_created_total`, `pumice_hub_tunnels_events_total`, `pumice_hub_cache_hydrations_total`, and `pumice_hub_oidc_verifications_total`.
- **Structured audit logs.** Control-plane security and lifecycle events log under tracing target `pumice_hub::audit` without leaking bearer tokens or secrets. Covered events include host changes (enrollment, drain, removal), lease lifecycle (creation, release, reaping), tunnel state (connect, reject, disconnect), and OIDC verification denials.

## 10. Streaming tunnel proxy and fleet MCP (`pumice mcp --hub`)

- **Streaming reverse-proxy responses.** `pumice-tunnel` (`ResponseStart`, `ResponseChunk`, `ResponseEnd`, and `Cancel` binary frames) and the `pumice-hub` lease proxy stream `POST /v1/fleet/leases/{id}/proxy/v1/sandboxes/{id}/run/stream` (`application/x-ndjson`) and `text/event-stream` responses incrementally across both `tunnel://` and direct hosts without full-body buffering. When a downstream client disconnects, `pumice-hub` sends `TunnelMessage::Cancel` upstream to abort in-flight host execution.
- **Fleet MCP stdio bridge.** Agents and IDEs can connect through `pumice-hub` instead of targeting a single `pumiced` host:

```bash
# Acquire an ephemeral PROXY lease (allow_mcp=true), bridge stdio MCP JSON-RPC, and release on EOF
pumice mcp --hub https://hub.example:8444 --hub-token "$PUMICE_HUB_TOKEN" --label tier=untrusted-pr

# Or attach to an existing running Hub lease (not released on disconnect)
pumice mcp --hub https://hub.example:8444 --hub-token "$PUMICE_HUB_TOKEN" --lease-id ls_01abc...

# Generate ready-to-paste client config for Claude Code, Cursor, or Codex
pumice mcp config --hub https://hub.example:8444 --label tier=untrusted-pr --client claude-code
```

Pass `--keep-lease` to keep an auto-created ephemeral lease running after the MCP session exits.

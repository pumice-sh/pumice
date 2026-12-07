# Changelog

All notable changes to Pumice are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-07

"Production Ops, Streaming Tunnels & Multi-Arch Distribution" release — adds native TLS/mTLS & Prometheus observability for `pumice-hub`, streaming reverse-tunnel responses (`run/stream` & `pumice mcp --hub`), Linux `aarch64` bundles, prebuilt guest assets (`--with-assets`), and automated SDK publishing.

### Added

- **Native `pumice-hub` TLS/mTLS, Prometheus Metrics, and Audit Logging (`crates/pumice-hub`)**:
  - Optional native `rustls` TLS (`--tls-cert`, `--tls-key`, ALPN `http/1.1` for HTTPS + `wss://`) and optional mTLS client certificate verification (`--tls-client-ca`).
  - Dedicated Prometheus `0.0.4` `/metrics` listener (`--metrics-bind`, loopback-restricted without `--allow-remote`) and admin-authenticated `GET /v1/fleet/metrics`.
  - Structured `pumice_hub::audit` lifecycle/security event logging (tokens never logged) and `artifact_store_configured` visibility on `GET /v1/fleet/hosts`.
- **Daemon OpenAPI 3.1.0 & CLI Operational Parity (`crates/pumiced`, `crates/pumice-cli`)**:
  - Documented `POST /v1/caches/{key}/hydrate`, `POST /v1/caches/{key}/publish`, and `NodeStatusResponse.artifact_store_configured` in the `pumiced` OpenAPI 3.1.0 schema.
  - Added `TUNNEL`/`S3` status columns to `pumice fleet host ls` and `inspect`, `pumice cache hydrate|publish` remote subcommands, and `--hub-tunnel-url` / `--hub-host-id` / `--hub-ca-cert` / private `0o600` `--hub-env-file` support on `pumice daemon install`.
- **Streaming Tunnel Proxy & Fleet MCP Bridge (`crates/pumice-tunnel`, `pumiced`, `pumice-hub`, `pumice-cli`)**:
  - Extended `pumice-tunnel` (`ResponseStart`, `ResponseChunk`, `ResponseEnd`, `Cancel` binary frames), `pumiced::hub_tunnel`, and `pumice-hub`'s lease reverse proxy (`StreamProxyBody`) to stream `application/x-ndjson` and `text/event-stream` responses incrementally across both tunneled and direct hosts with downstream-drop upstream cancellation.
  - Added `pumice mcp --hub` and `pumice mcp config --hub` (`--hub-profile`, `--lease-id`, `--label`, `--branch`, `--cache-key`, `--keep-lease`) to bridge stdio JSON-RPC to `POST /v1/fleet/leases/{id}/proxy/mcp` with automatic ephemeral lease lifecycle management.
- **Multi-Arch Release, Prebuilt Guest Assets & SDK Publishing Automation (`tools/pumice-release`, `site`, `.github/workflows`)**:
  - Added `tools/pumice-release/package-assets.sh` for deterministic, SHA-256 + 2 MiB-alignment verified guest asset archives (`pumice-assets-<ver>-linux-<arch>.tar.gz`) and `--with-assets` / `--assets-dir` support to `site/install.sh`.
  - Expanded `.github/workflows/release.yml` to build Linux `aarch64` bundles alongside `x86_64`, build/verify `x86_64` & `aarch64` guest kernel/rootfs asset archives (`ext4` + `erofs` with static `pumice-agent`), build/test Python & TypeScript SDK packages, and support opt-in OIDC Trusted Publishing to PyPI (`PUBLISH_PYPI`) and npm (`PUBLISH_NPM`).

### Security

- Upgraded `serde_json` from `1.0.154` to `1.0.157` across all workspace crates (`RUSTSEC-2026-0650` / `serde-rs/json#1382`).

## [0.7.0] - 2026-12-03

"NAT Traversal & Cold-Node Lazy Hydration" release — adds host-initiated WebSocket reverse tunnels for NAT/firewalled KVM hosts, S3/R2 lazy CAS & CacheKey hydration, and strict SemVer 2.0.0 release validation.

### Added

- **Host-Initiated WebSocket NAT Reverse Tunnel (`crates/pumice-tunnel`, `pumice-hub`, `pumiced`)**:
  - Shared RFC 6455 WebSocket + versioned binary multiplexed HTTP framing crate (`crates/pumice-tunnel`) with zero external third-party crates added to `Cargo.lock`.
  - Inbound host tunnel upgrade endpoint `GET /v1/fleet/hosts/{id}/tunnel` in `pumice-hub`, `tunnel://<host_id>` enrollment scheme, `tunnel_connected` status, scheduler exclusion when disconnected/`DIRECT`, and automatic `HYBRID` -> `PROXY` clamping.
  - Outbound `HubTunnelAgent` in `pumiced` (`--hub-tunnel-url`, `--hub-host-id`, `--hub-tunnel-token`, `--hub-ca-cert`) with TLS WebSocket reconnect backoff, Ping/Pong keepalive, and local Axum router dispatch (including tunnel-only zero-open-ports mode).
- **Cold-Node S3/R2 Lazy Artifact Hydration (`crates/pumice-s3`, `pumice-disk`, `pumiced`, `pumice-hub`)**:
  - Shared `pumice-s3` SigV4 object client using `aws-lc-rs`, `rustls`, and `hyper` with zero new external crates in `Cargo.lock`.
  - Atomic `DiskStore::import_cache_base` & `open_cache_base_readonly` with SHA-256 verification and `0o444` mode enforcement.
  - Lazy CAS blob pull + background write-through publish and single-flight bounded gzip `CacheKey` hydrate/publish (`POST /v1/caches/{key}/{hydrate,publish}`) wired into `pumice-hub` warm auto-publish and cold-node lease placement.
- **SemVer 2.0.0 Release Enforcement (`tools/pumice-release/check-semver.sh`, `.github/workflows/{pumice,release}.yml`)**:
  - Validates strict SemVer 2.0.0 formatting, lockstep versions across Cargo/Python/TypeScript manifests, dated `CHANGELOG.md` headings on tags, and automatic `--prerelease` flagging for pre-release tags.

## [0.6.0] - 2026-12-03

"Multi-Host MicroVM Fleet & Keyless CI" release — federates autonomous Linux `/dev/kvm` nodes behind `pumice-hub` with `WarmSpec` / `CacheKey` prewarming, zero-secret GitHub Actions OIDC, execution-verified AI PR review, and Python / TypeScript Fleet SDKs.

### Added

- **Multi-Host MicroVM Fleet Control Plane (`crates/pumice-hub`, `pumice-cli`)**:
  - Standalone `pumice-hub` binary with SQLite WAL storage, `/v1/node/status` background health polling, locality-first placement scheduler (`WarmSpec` `C0` + `CacheKey` affinity), strict lease reverse proxy, and `pumice fleet` CLI subcommands.
  - Declarative `WarmSpec` hashing and `POST /v1/fleet/warm` fan-out prewarming for per-host `C0` baselines and `FICLONE` `CacheKey` volume refreshes (`pumice fleet warm`).
  - Zero-secret GitHub Actions composite action (`actions/pumice-run`) with OIDC JWT exchange, CAS delta/single-file upload, and automatic lease cleanup, plus execution-verified AI PR reviewer example (`examples/verified_pr_reviewer`).
  - Fleet stress benchmark harness `pumice-bench --fleet-soak` validating multi-host concurrent create/run/rollback/release cycles, orphan zero-leak invariants, and TTL reaping.
- **Anti-Poisoning Cache & Project Config (`pumice-proto`, `pumiced`, `pumice-cli`)**:
  - Wire anti-poisoning read-only (`0o444`) CoW cache volumes end-to-end (`PromoteCacheBase`/`ListCacheBases`/`DeleteCacheBase`, RAII ephemeral CoW clones, `/v1/caches` HTTP/OpenAPI endpoints, `pumice cache promote|ls|rm`, `pumice sandbox create|fork --cache`, `[cache]` in `pumice.toml`).
  - Add declarative project configuration (`pumice.toml`), `pumice init` preset templates (`minimal`, `rust`, `python`, `node`), `pumice config show|validate`, and automatic defaults in `pumice sandbox create|fork` and `pumice mcp`.
- **Python & TypeScript Fleet SDKs (`sdk/python`, `sdk/typescript`)**:
  - Zero-dependency sync/async `FleetClient` / `AsyncFleetClient` and `FleetLease` in Python plus `FleetClient` / `LeaseHandle` in TypeScript (`@pumice-sh/sdk`), supporting direct host lease tokens and hub reverse proxy fallback.
- **Release Packaging (`tools/pumice-release`)**:
  - Bundle `bin/pumice-hub` and `systemd/pumice-hub.service.template` in Linux release tarballs with `--verify` checks and opt-in `install.sh --install-hub-systemd`.
  - Add `tools/pumice-release` `bash -n` and `shellcheck` checks to CI (`Pumice CI`), plus root `SECURITY.md` and `CHANGELOG.md`.

### Security

- Enforce undecoded raw-URI validation (`validate_raw_proxy_path`) in `pumice-hub` lease proxy before Axum percent-decoding to block `%2f` / `%2e` path traversal and enforce strict 64-hex CAS blob digests.
- Stamp OIDC JWKS refresh timestamps before HTTP fetches so upstream 5xx floods honor cooldown windows.

### Changed

- Centralize shared Rust crate metadata (`[workspace.package]`) and shared dependency versions (`[workspace.dependencies]`) in root `Cargo.toml`.

## [0.5.0] - 2026-12-01

"Agent Out of Sandbox" release — decouples laptop/remote coding agents from Linux KVM host execution and host CAS workspace storage.

### Added

- **Remote Auth, CAS Sync & MCP (`pumice-daemon`, `pumice-cli`)**:
  - Dual-role `Operator` / scoped `Agent` bearer authentication (`--http-allow-remote` with `>=32`-char operator token and `/v1/agent-tokens` mint/list/revoke).
  - Operator-only remote CAS delta sync endpoints (`/v1/cas/{missing-blobs,blobs/{digest},commits,export-delta}`) and `pumice workspace push|pull --remote` with `old_digest` drift detection.
  - Slim 7-tool Streamable HTTP `POST /mcp` endpoint (`-32003` scope enforcement) and `pumice mcp --remote-url` stdio-to-HTTP bridge with `--profile agent`.
  - Custom TLS trust support (`--ca-cert` / `PUMICE_CA_CERT`).
  - Ergonomic CLI profile & MCP helpers: `pumice remote add|use|ls|rm`, `pumice token mint|ls|revoke`, and `pumice mcp config --client claude-code|cursor|codex|generic`.
- **Host & Proxy Hardening (`pumice-cas`, `pumice-disk`, `pumice-proxy`)**:
  - `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` host filesystem traversal defense with `ENOSYS`/non-Linux `O_NOFOLLOW` fallback.
  - Unconditional `.git` merge-back block and fail-closed Host-RCE manifest/hook guard (`MergeBackOptions.allow_high_risk_paths`).
  - L7 HTTP capability rules (`read_only_hosts`, `HttpCapabilityRule` with encoded/matrix-parameter path normalization) and per-secret `allowed_methods` / `allowed_path_prefixes`.
  - Anti-poisoning read-only (`0o444`) cache bases with per-session `FICLONE` CoW clones (`pumice-disk`).
- **Distribution, macOS & Website**:
  - Cross-platform CLI support and CI checks on macOS (`aarch64-apple-darwin` & `x86_64-apple-darwin`).
  - Cross-platform release workflow publishing Linux `x86_64` and macOS `aarch64`/`x86_64` tarballs with `SHA256SUMS`.
  - User-focused documentation suite (`docs/`) and landing site at `https://pumice.sh` (`site/`).

### Changed

- Migrated repository, package metadata, and homepage to `https://github.com/pumice-sh/pumice` and `https://pumice.sh`.

## [0.4.0] - 2026-11-30

Initial public crates.io release of the Pumice microVM sandbox engine (`pumice-proto`, `pumice-cas`, `pumice-disk`, `pumice-proxy`, `pumice-agent`, `pumice-daemon`, `pumice-cli`).

### Added

- Embedded Firecracker-based KVM VMM (`pumice-vmm`) with coalesced `MADV_DONTNEED` sub-millisecond memory rollback and epoch-fenced dual-port `VirtioConsole` (command/CAS + proxy tunnel).
- Minimal static musl PID 1 guest agent (`pumice-agent`), host daemon (`pumiced`), unified CLI + stdio MCP server (`pumice`), host CAS workspaces (`pumice-cas`), CoW persistent disks (`pumice-disk`), and zero-trust egress proxy with secret placeholders (`pumice-proxy`).
- Loopback HTTP / OpenAPI 3.1 gateway with streaming execution and file transfer endpoints, plus Python (`sdk/python`) and TypeScript (`sdk/typescript`) SDKs.

# Changelog

All notable changes to Pumice are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-07

The "Production Ops, Streaming Tunnels & Multi-Arch Distribution" release adds native TLS and mTLS and Prometheus observability for `pumice-hub`, streaming reverse-tunnel responses (`run/stream` and `pumice mcp --hub`), Linux `aarch64` bundles, prebuilt guest assets (`--with-assets`), and automated SDK publishing.

### Added

- **Native `pumice-hub` TLS and mTLS, Prometheus metrics, and audit logging (`crates/pumice-hub`).**
  - Optional native `rustls` TLS (`--tls-cert`, `--tls-key`, ALPN `http/1.1` for HTTPS and `wss://`) and optional mTLS client certificate verification (`--tls-client-ca`).
  - Dedicated Prometheus `0.0.4` `/metrics` listener (`--metrics-bind`, loopback-restricted without `--allow-remote`) and admin-authenticated `GET /v1/fleet/metrics`.
  - Structured `pumice_hub::audit` lifecycle and security event logging (tokens never logged) and `artifact_store_configured` visibility on `GET /v1/fleet/hosts`.
- **Daemon OpenAPI 3.1.0 and CLI operational parity (`crates/pumiced`, `crates/pumice-cli`).**
  - Documented `POST /v1/caches/{key}/hydrate`, `POST /v1/caches/{key}/publish`, and `NodeStatusResponse.artifact_store_configured` in the `pumiced` OpenAPI 3.1.0 schema.
  - Added `TUNNEL` and `S3` status columns to `pumice fleet host ls` and `inspect`, `pumice cache hydrate|publish` remote subcommands, and `--hub-tunnel-url`, `--hub-host-id`, `--hub-ca-cert`, and private `0o600` `--hub-env-file` support on `pumice daemon install`.
- **Streaming tunnel proxy and fleet MCP bridge (`crates/pumice-tunnel`, `pumiced`, `pumice-hub`, `pumice-cli`).**
  - Extended `pumice-tunnel` (`ResponseStart`, `ResponseChunk`, `ResponseEnd`, `Cancel` binary frames), `pumiced::hub_tunnel`, and `pumice-hub`'s lease reverse proxy (`StreamProxyBody`) to stream `application/x-ndjson` and `text/event-stream` responses incrementally across both tunneled and direct hosts with downstream-drop upstream cancellation.
  - Added `pumice mcp --hub` and `pumice mcp config --hub` (`--hub-profile`, `--lease-id`, `--label`, `--branch`, `--cache-key`, `--keep-lease`) to bridge stdio JSON-RPC to `POST /v1/fleet/leases/{id}/proxy/mcp` with automatic ephemeral lease lifecycle management.
- **Multi-arch release, prebuilt guest assets, and SDK publishing automation (`tools/pumice-release`, `site`, `.github/workflows`).**
  - Added `tools/pumice-release/package-assets.sh` for deterministic guest asset archives verified by SHA-256 and 2 MiB alignment (`pumice-assets-<ver>-linux-<arch>.tar.gz`) and `--with-assets` and `--assets-dir` support to `site/install.sh`.
  - Expanded `.github/workflows/release.yml` to build Linux `aarch64` bundles alongside `x86_64`, build and verify `x86_64` and `aarch64` guest kernel and rootfs asset archives (`ext4` and `erofs` with static `pumice-agent`), build and test Python and TypeScript SDK packages, and support opt-in OIDC Trusted Publishing to PyPI (`PUBLISH_PYPI`) and npm (`PUBLISH_NPM`).

### Security

- Upgraded `serde_json` from `1.0.154` to `1.0.157` across all workspace crates (`RUSTSEC-2026-0650`, `serde-rs/json#1382`).

## [0.7.0] - 2026-12-03

The "NAT Traversal & Cold-Node Lazy Hydration" release adds host-initiated WebSocket reverse tunnels for NAT and firewalled KVM hosts, S3 and R2 lazy CAS and CacheKey hydration, and strict SemVer 2.0.0 release validation.

### Added

- **Host-initiated WebSocket NAT reverse tunnel (`crates/pumice-tunnel`, `pumice-hub`, `pumiced`).**
  - Shared RFC 6455 WebSocket and versioned binary multiplexed HTTP framing crate (`crates/pumice-tunnel`) with zero external third-party crates added to `Cargo.lock`.
  - Inbound host tunnel upgrade endpoint `GET /v1/fleet/hosts/{id}/tunnel` in `pumice-hub`, `tunnel://<host_id>` enrollment scheme, `tunnel_connected` status, scheduler exclusion when disconnected or `DIRECT`, and automatic clamping from `HYBRID` to `PROXY`.
  - Outbound `HubTunnelAgent` in `pumiced` (`--hub-tunnel-url`, `--hub-host-id`, `--hub-tunnel-token`, `--hub-ca-cert`) with TLS WebSocket reconnect backoff, Ping and Pong keepalive, and local Axum router dispatch (including tunnel-only zero-open-ports mode).
- **Cold-node S3 and R2 lazy artifact hydration (`crates/pumice-s3`, `pumice-disk`, `pumiced`, `pumice-hub`).**
  - Shared `pumice-s3` SigV4 object client using `aws-lc-rs`, `rustls`, and `hyper` with zero new external crates in `Cargo.lock`.
  - Atomic `DiskStore::import_cache_base` and `open_cache_base_readonly` with SHA-256 verification and `0o444` mode enforcement.
  - Lazy CAS blob pull, background write-through publish, and single-flight bounded gzip `CacheKey` hydrate and publish (`POST /v1/caches/{key}/{hydrate,publish}`) wired into `pumice-hub` warm auto-publish and cold-node lease placement.
- **SemVer 2.0.0 release enforcement (`tools/pumice-release/check-semver.sh`, `.github/workflows/{pumice,release}.yml`).**
  - Validates strict SemVer 2.0.0 formatting, lockstep versions across Cargo, Python, and TypeScript manifests, dated `CHANGELOG.md` headings on tags, and automatic `--prerelease` flagging for pre-release tags.

## [0.6.0] - 2026-12-03

The "Multi-Host MicroVM Fleet & Keyless CI" release federates autonomous Linux `/dev/kvm` nodes behind `pumice-hub` with `WarmSpec` and `CacheKey` prewarming, zero-secret GitHub Actions OIDC, execution-verified AI PR review, and Python and TypeScript Fleet SDKs.

### Added

- **Multi-host microVM fleet control plane (`crates/pumice-hub`, `pumice-cli`).**
  - Standalone `pumice-hub` binary with SQLite WAL storage, `/v1/node/status` background health polling, locality-first placement scheduler (`WarmSpec` `C0` and `CacheKey` affinity), strict lease reverse proxy, and `pumice fleet` CLI subcommands.
  - Declarative `WarmSpec` hashing and `POST /v1/fleet/warm` fan-out prewarming for per-host `C0` baselines and `FICLONE` `CacheKey` volume refreshes (`pumice fleet warm`).
  - Zero-secret GitHub Actions composite action (`actions/pumice-run`) with OIDC JWT exchange, CAS delta and single-file upload, and automatic lease cleanup, plus execution-verified AI PR reviewer example (`examples/verified_pr_reviewer`).
  - Fleet stress benchmark suite `pumice-bench --fleet-soak` validating multi-host concurrent create, run, rollback, and release cycles, orphan zero-leak invariants, and TTL reaping.
- **Anti-poisoning cache and project config (`pumice-proto`, `pumiced`, `pumice-cli`).**
  - Wire anti-poisoning read-only (`0o444`) CoW cache volumes end-to-end (`PromoteCacheBase`, `ListCacheBases`, and `DeleteCacheBase`, RAII ephemeral CoW clones, `/v1/caches` HTTP and OpenAPI endpoints, `pumice cache promote|ls|rm`, `pumice sandbox create|fork --cache`, `[cache]` in `pumice.toml`).
  - Add declarative project configuration (`pumice.toml`), `pumice init` preset templates (`minimal`, `rust`, `python`, `node`), `pumice config show|validate`, and automatic defaults in `pumice sandbox create|fork` and `pumice mcp`.
- **Python and TypeScript Fleet SDKs (`sdk/python`, `sdk/typescript`).**
  - Zero-dependency sync and async `FleetClient` and `AsyncFleetClient` and `FleetLease` in Python plus `FleetClient` and `LeaseHandle` in TypeScript (`@pumice-sh/sdk`), supporting direct host lease tokens and hub reverse proxy fallback.
- **Release packaging (`tools/pumice-release`).**
  - Bundle `bin/pumice-hub` and `systemd/pumice-hub.service.template` in Linux release tarballs with `--verify` checks and opt-in `install.sh --install-hub-systemd`.
  - Add `tools/pumice-release` `bash -n` and `shellcheck` checks to CI (`Pumice CI`), plus root `SECURITY.md` and `CHANGELOG.md`.

### Security

- Enforce undecoded raw-URI validation (`validate_raw_proxy_path`) in `pumice-hub` lease proxy before Axum percent-decoding to block `%2f` and `%2e` path traversal and enforce strict 64-hex CAS blob digests.
- Stamp OIDC JWKS refresh timestamps before HTTP fetches so upstream 5xx floods honor cooldown windows.

### Changed

- Centralize shared Rust crate metadata (`[workspace.package]`) and shared dependency versions (`[workspace.dependencies]`) in root `Cargo.toml`.

## [0.5.0] - 2026-12-01

The "Agent Out of Sandbox" release decouples laptop and remote coding agents from Linux KVM host execution and host CAS workspace storage.

### Added

- **Remote authentication, CAS sync, and MCP (`pumice-daemon`, `pumice-cli`).**
  - Dual-role `Operator` and scoped `Agent` bearer authentication (`--http-allow-remote` with an operator token of at least 32 characters and `/v1/agent-tokens` mint, list, and revoke endpoints).
  - Operator-only remote CAS delta sync endpoints (`/v1/cas/{missing-blobs,blobs/{digest},commits,export-delta}`) and `pumice workspace push|pull --remote` with `old_digest` drift detection.
  - Slim 7-tool Streamable HTTP `POST /mcp` endpoint (`-32003` scope enforcement) and `pumice mcp --remote-url` stdio-to-HTTP bridge with `--profile agent`.
  - Custom TLS trust support (`--ca-cert` and `PUMICE_CA_CERT`).
  - CLI profile and MCP helpers including `pumice remote add|use|ls|rm`, `pumice token mint|ls|revoke`, and `pumice mcp config --client claude-code|cursor|codex|generic`.
- **Host and proxy hardening (`pumice-cas`, `pumice-disk`, `pumice-proxy`).**
  - `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` host filesystem traversal defense with `ENOSYS` and non-Linux `O_NOFOLLOW` fallback.
  - Unconditional `.git` merge-back block and fail-closed Host-RCE manifest and hook guard (`MergeBackOptions.allow_high_risk_paths`).
  - L7 HTTP capability rules (`read_only_hosts`, `HttpCapabilityRule` with encoded and matrix-parameter path normalization) and per-secret `allowed_methods` and `allowed_path_prefixes`.
  - Anti-poisoning read-only (`0o444`) cache bases with per-session `FICLONE` CoW clones (`pumice-disk`).
- **Distribution, macOS, and website.**
  - Cross-platform CLI support and CI checks on macOS (`aarch64-apple-darwin` and `x86_64-apple-darwin`).
  - Cross-platform release workflow publishing Linux `x86_64` and macOS `aarch64` and `x86_64` tarballs with `SHA256SUMS`.
  - User-focused documentation suite (`docs/`) and landing site at `https://pumice.sh` (`site/`).

### Changed

- Migrated repository, package metadata, and homepage to `https://github.com/pumice-sh/pumice` and `https://pumice.sh`.

## [0.4.0] - 2026-11-30

Initial public crates.io release of the Pumice microVM sandbox engine (`pumice-proto`, `pumice-cas`, `pumice-disk`, `pumice-proxy`, `pumice-agent`, `pumice-daemon`, `pumice-cli`).

### Added

- Embedded Firecracker-based KVM VMM (`pumice-vmm`) with coalesced `MADV_DONTNEED` sub-millisecond memory rollback and epoch-fenced dual-port `VirtioConsole` (command, CAS, and proxy tunnel).
- Minimal static musl PID 1 guest agent (`pumice-agent`), host daemon (`pumiced`), unified CLI and stdio MCP server (`pumice`), host CAS workspaces (`pumice-cas`), CoW persistent disks (`pumice-disk`), and zero-trust egress proxy with secret placeholders (`pumice-proxy`).
- Loopback HTTP and OpenAPI 3.1 gateway with streaming execution and file transfer endpoints, plus Python (`sdk/python`) and TypeScript (`sdk/typescript`) SDKs.

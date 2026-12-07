# Pumice Release Packaging & Zero-Root Installer (`tools/pumice-release`)

Reproducible release packaging, checksum verification, and zero-root user-local installation for Pumice.

## Bundle Layout

`package-release.sh` produces `<output-dir>/pumice-<version>-linux-<arch>.tar.gz` (plus `.tar.gz.sha256`) containing a top-level `pumice-<version>-linux-<arch>/` directory:

- `bin/`:
  - `pumice-vmm` (static musl release VMM with default production seccomp)
  - `pumiced` (release control-plane daemon)
  - `pumice` (release CLI and `pumice mcp` stdio server)
  - `pumice-hub` (multi-host microVM fleet control plane & OIDC gateway)
  - `pumice-bench` (release 6-gate KVM, `--soak`, and `--fleet-soak` benchmark suite)
  - `pumice-agent` (static musl PID 1 guest agent, verified free of `PT_INTERP`)
- `systemd/pumiced.service.template`: hardened `systemd --user` service template with `Delegate=yes` (for per-sandbox cgroup v2 governance) and `PUMICE_STRICT_DISK_CHECKPOINT=1`.
- `systemd/pumice-hub.service.template`: `systemd --user` control-plane service template (opt-in via `--install-hub-systemd`).
- `python/`: `pumice` Python SDK wheel (`.whl`) and source distribution (`.tar.gz`) built via `uv build` (unless `--skip-python`).
- `assets/` (optional, when `--assets-dir` is supplied): `vmlinux`, available `rootfs.ext4` / `rootfs.erofs`, `manifest.json`, and optional `vmlinux.config`.
- `install.sh`, `LICENSE`, `README.md`, and deterministic `SHA256SUMS`.

## Building & Verifying a Release Bundle

```bash
# Full build + packaging + end-to-end verification (with optional guest assets)
./tools/pumice-release/package-release.sh \
  --version 0.7.0 \
  --arch x86_64 \
  --assets-dir ~/.local/share/pumice/assets/default \
  --output-dir /tmp/pumice-release \
  --verify

# Package standalone prebuilt Linux guest assets (`pumice-assets-<ver>-linux-<arch>.tar.gz`)
./tools/pumice-release/package-assets.sh \
  --version 0.7.0 \
  --arch x86_64 \
  --assets-dir ~/.local/share/pumice/assets/default \
  --output-dir /tmp/pumice-release \
  --verify
```

Supported flags:

- `--version <ver>`: Release label for the tarball and folder (defaults to `[workspace.package].version` in root `Cargo.toml`).
- `--arch <arch>`: Target architecture (`x86_64` default, or `aarch64`).
- `--output-dir <dir>`: Destination directory (default: `build/release`).
- `--assets-dir <dir>`: Bundle verified offline assets (`vmlinux`, `manifest.json`, and `rootfs.ext4` / `rootfs.erofs`).
- `--skip-build`: Skip `cargo build` and package already-built release artifacts under `build/cargo_target` (or `CARGO_TARGET_DIR`).
- `--skip-python`: Skip `uv build` for `sdk/python`.
- `--verify`: Extract the tarball to a temporary directory, run `sha256sum -c SHA256SUMS`, smoke-test packaged binaries (`--help`/`--version` and static ELF check on `pumice-agent`), test `--dry-run`, and execute `install.sh --prefix <tmp> --no-systemd`.

## Installing from a Release Bundle (Zero-Root)

> **Two-stage installer design:** [`site/install.sh`](../../site/install.sh) (`https://pumice.sh/install.sh`) is the POSIX-`sh` remote bootstrapper that downloads and verifies release tarballs, delegates Linux full-bundle installs to the packaged `install.sh` from this directory (while macOS CLI-only tarballs install `bin/pumice` directly), and optionally downloads and verifies `pumice-assets-<ver>-linux-<arch>.tar.gz` when invoked with `--with-assets` (`--assets-dir <dir>`).

```bash
tar -xzf pumice-0.3.0-linux-x86_64.tar.gz
cd pumice-0.3.0-linux-x86_64

# Preview actions after verifying SHA256SUMS
./install.sh --prefix ~/.local --dry-run

# Install binaries (0755), optional assets, Python distributions, and optional user systemd service
./install.sh --prefix ~/.local --install-systemd
```

Supported flags for `install.sh`:

- `--prefix <dir>`: User-local prefix (default: `~/.local`; installs binaries to `<prefix>/bin`).
- `--assets-dir <dir>`: Target directory for bundled assets (default: `<prefix>/share/pumice/assets/default`), or source directory of prebuilt assets when installing from a binary-only bundle.
- `--assets-src <dir>`: Explicit source directory of prebuilt offline assets to copy into `--assets-dir`.
- `--install-systemd`: Render `systemd/pumiced.service.template` to `~/.config/systemd/user/pumiced.service` and run `systemctl --user daemon-reload` + `systemctl --user enable --now pumiced.service`.
- `--install-hub-systemd`: Opt-in installation of `systemd/pumice-hub.service.template` to `~/.config/systemd/user/pumice-hub.service` for fleet control-plane nodes.
- `--no-systemd`: Skip systemd user unit setup (default).
- `--dry-run`: Verify `SHA256SUMS` and print planned commands without modifying the filesystem.

After installing with `--no-systemd`, you can verify your host and manage the user service directly with:

```bash
pumice doctor
pumice daemon install
```

## Semantic Versioning (SemVer 2.0.0) Release Policy

Pumice follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) with lockstep versions across all workspace manifests:

- **Synced manifests**: `Cargo.toml` (`[workspace.package].version` and internal `pumice-*` entries in `[workspace.dependencies]`), `sdk/python/pyproject.toml`, and `sdk/typescript/package.json`.
- **Version bump rules**:
  - Pre-`1.0.0` (`0.y.z`): increment `PATCH` (`0.6.1`) for bug, security, or dependency fixes; increment `MINOR` (`0.7.0`) for new features or pre-1.0 breaking format changes; append `-alpha.N` or `-rc.N` (`v0.7.0-rc.1`) for pre-releases.
  - `1.0.0+`: strict `MAJOR` (breaking changes), `MINOR` (backwards-compatible features), `PATCH` (backwards-compatible fixes).
- **Workflow discipline**:
  - Feature PRs record user-visible changes under `CHANGELOG.md` `## [Unreleased]` **without** bumping manifest versions.
  - Releases use a dedicated `chore(release): prepare vX.Y.Z` PR moving entries into `## [X.Y.Z] - YYYY-MM-DD`, aligning manifests, and verifying locally before tagging `main`:

```bash
# Verify manifest lockstep alignment (also runs on every PR in CI)
./tools/pumice-release/check-semver.sh

# Verify release readiness before pushing a tag
./tools/pumice-release/check-semver.sh --tag vX.Y.Z
```

- **Automated GitHub Release gating**: `.github/workflows/release.yml` runs `check-semver.sh` first, blocks release builds if the tag does not match `vMAJOR.MINOR.PATCH[-prerelease]` / manifests / `CHANGELOG.md`, builds both Linux `x86_64` and `aarch64` release bundles + prebuilt guest assets + macOS (`aarch64`/`x86_64`) CLIs + Python & TypeScript SDK artifacts, and automatically passes `--prerelease` to `gh release create` whenever a pre-release suffix is present so release candidates never overwrite `latest`.
- **SDK registry publishing (opt-in Trusted Publishing)**: Tag releases optionally run `publish-pypi` (when repo variable `PUBLISH_PYPI == 'true'` with GitHub environment `pypi` configured for PyPI OIDC Trusted Publishing) and `publish-npm` (when `PUBLISH_NPM == 'true'` with environment `npm` for `@pumice-sh/sdk` OIDC provenance or `NPM_TOKEN`, tagging pre-releases under `--tag next`).
- **Local tag hygiene**: Before cutting `v0.7.0+` locally, prune stale inherited upstream Firecracker `v*` tags that are not on `origin` (`git tag -l 'v*' | xargs -r git tag -d && git fetch origin --tags`) so local tags match `origin` cleanly.

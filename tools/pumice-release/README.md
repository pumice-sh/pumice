# Pumice release packaging and zero-root installer

This directory contains scripts for reproducible release packaging, checksum verification, and zero-root user-local installation.

## Bundle layout

`package-release.sh` writes `<output-dir>/pumice-<version>-linux-<arch>.tar.gz` and a matching `.tar.gz.sha256` file. The archive extracts to a top-level `pumice-<version>-linux-<arch>/` directory with this layout:

- `bin/` contains the release binaries:
  - `pumice-vmm`, the static musl release VMM with default production seccomp
  - `pumiced`, the release control-plane daemon
  - `pumice`, the release CLI and `pumice mcp` stdio server
  - `pumice-hub`, the multi-host microVM fleet control plane and OIDC gateway
  - `pumice-bench`, the release 6-gate KVM, `--soak`, and `--fleet-soak` benchmark suite
  - `pumice-agent`, the static musl PID 1 guest agent verified free of `PT_INTERP`
- `systemd/pumiced.service.template` is a hardened `systemd --user` service template with `Delegate=yes` for per-sandbox cgroup v2 governance and `PUMICE_STRICT_DISK_CHECKPOINT=1`.
- `systemd/pumice-hub.service.template` is the `systemd --user` control-plane service template installed when you pass `--install-hub-systemd`.
- `python/` holds the `pumice` Python SDK wheel and source distribution built via `uv build`, unless you pass `--skip-python`.
- `assets/` appears when you pass `--assets-dir` and includes `vmlinux`, `rootfs.ext4` or `rootfs.erofs`, `manifest.json`, and an optional `vmlinux.config`.
- `install.sh`, `LICENSE`, `README.md`, and deterministic `SHA256SUMS` sit at the bundle root.

## Build and verify a release bundle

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

The packaging scripts accept these flags:

- `--version <ver>` sets the release label for the tarball and folder. Defaults to `[workspace.package].version` in the root `Cargo.toml`.
- `--arch <arch>` sets the target architecture, defaulting to `x86_64` or accepting `aarch64`.
- `--output-dir <dir>` sets the destination directory. Defaults to `build/release`.
- `--assets-dir <dir>` bundles verified offline assets including `vmlinux`, `manifest.json`, and `rootfs.ext4` or `rootfs.erofs`.
- `--skip-build` skips `cargo build` and packages existing release artifacts under `build/cargo_target` or `CARGO_TARGET_DIR`.
- `--skip-python` skips `uv build` for `sdk/python`.
- `--verify` extracts the tarball to a temporary directory, runs `sha256sum -c SHA256SUMS`, smoke-tests packaged binaries with `--help` or `--version`, verifies static linking on `pumice-agent`, tests `--dry-run`, and runs `install.sh --prefix <tmp> --no-systemd`.

## Install from a release bundle without root

> **Two-stage installer.** [`site/install.sh`](../../site/install.sh) at `https://pumice.sh/install.sh` is the POSIX `sh` bootstrapper. It downloads and verifies release tarballs, delegates Linux full-bundle installs to the packaged `install.sh` from this directory, and installs `bin/pumice` directly from macOS CLI-only tarballs. When you pass `--with-assets`, it also downloads and verifies `pumice-assets-<ver>-linux-<arch>.tar.gz` into `--assets-dir`.

```bash
tar -xzf pumice-0.3.0-linux-x86_64.tar.gz
cd pumice-0.3.0-linux-x86_64

# Preview actions after verifying SHA256SUMS
./install.sh --prefix ~/.local --dry-run

# Install binaries (0755), optional assets, Python distributions, and optional user systemd service
./install.sh --prefix ~/.local --install-systemd
```

`install.sh` accepts these flags:

- `--prefix <dir>` sets the user-local prefix and installs binaries to `<prefix>/bin`. Defaults to `~/.local`.
- `--assets-dir <dir>` sets the target directory for bundled assets, defaulting to `<prefix>/share/pumice/assets/default`. When installing from a binary-only bundle, it sets the source directory of prebuilt assets.
- `--assets-src <dir>` specifies an explicit source directory of prebuilt offline assets to copy into `--assets-dir`.
- `--install-systemd` renders `systemd/pumiced.service.template` to `~/.config/systemd/user/pumiced.service`, then runs `systemctl --user daemon-reload` and `systemctl --user enable --now pumiced.service`.
- `--install-hub-systemd` installs `systemd/pumice-hub.service.template` to `~/.config/systemd/user/pumice-hub.service` for fleet control-plane nodes.
- `--no-systemd` skips systemd user unit setup. This is the default.
- `--dry-run` verifies `SHA256SUMS` and prints planned commands without modifying the filesystem.

After installing with `--no-systemd`, verify your host and manage the user service directly:

```bash
pumice doctor
pumice daemon install
```

## Semantic Versioning 2.0.0 release policy

Pumice follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) with lockstep versions across all workspace manifests:

- **Synced manifests.** Keep versions aligned across `Cargo.toml` (`[workspace.package].version` and internal `pumice-*` entries in `[workspace.dependencies]`), `sdk/python/pyproject.toml`, and `sdk/typescript/package.json`.
- **Pre-`1.0.0` version bumps.** Increment `PATCH` (`0.6.1`) for bug, security, or dependency fixes. Increment `MINOR` (`0.7.0`) for new features or pre-1.0 breaking format changes. Append `-alpha.N` or `-rc.N` (`v0.7.0-rc.1`) for pre-releases.
- **`1.0.0+` version bumps.** Increment `MAJOR` for breaking changes, `MINOR` for backwards-compatible features, and `PATCH` for backwards-compatible fixes.
- **Feature PR workflow.** Record user-visible changes under `## [Unreleased]` in `CHANGELOG.md` without bumping manifest versions.
- **Release PR workflow.** Use a dedicated `chore(release): prepare vX.Y.Z` PR to move entries into `## [X.Y.Z] - YYYY-MM-DD`, align manifests, and verify locally before tagging `main`:

```bash
# Verify manifest lockstep alignment (also runs on every PR in CI)
./tools/pumice-release/check-semver.sh

# Verify release readiness before pushing a tag
./tools/pumice-release/check-semver.sh --tag vX.Y.Z
```

- **Automated GitHub release gating.** `.github/workflows/release.yml` runs `check-semver.sh` first and blocks release builds if the tag does not match `vMAJOR.MINOR.PATCH[-prerelease]`, the manifests, or `CHANGELOG.md`. It builds Linux `x86_64` and `aarch64` release bundles, prebuilt guest assets, macOS `aarch64` and `x86_64` CLIs, and Python and TypeScript SDK artifacts. When a pre-release suffix is present, the workflow passes `--prerelease` to `gh release create` so release candidates never overwrite `latest`.
- **Opt-in SDK registry publishing.** Tag releases run `publish-pypi` when the repository variable `PUBLISH_PYPI` is `'true'` and the `pypi` GitHub environment is configured for OIDC Trusted Publishing. They run `publish-npm` when `PUBLISH_NPM` is `'true'` with the `npm` environment configured for `@pumice-sh/sdk` OIDC provenance or `NPM_TOKEN`, tagging pre-releases under `--tag next`.
- **Local tag hygiene.** Before cutting `v0.7.0+` locally, prune inherited upstream Firecracker `v*` tags that do not exist on `origin` by running `git tag -l 'v*' | xargs -r git tag -d && git fetch origin --tags`.

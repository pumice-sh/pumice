# Pumice release packaging and zero-root installer

Package reproducible Pumice releases, verify bundle checksums, and install binaries without root.

## Install from a release bundle without root

[`site/install.sh`](../../site/install.sh) at `https://pumice.sh/install.sh` is the POSIX `sh` bootstrapper. It downloads and verifies release tarballs, delegates Linux full-bundle installs to the packaged `install.sh` from this directory, and installs `bin/pumice` directly from macOS CLI-only tarballs. When you pass `--with-assets`, it also downloads and verifies `pumice-assets-<ver>-linux-<arch>.tar.gz` into `--assets-dir`.

To install manually from a local tarball:

```bash
tar -xzf pumice-0.8.0-linux-x86_64.tar.gz
cd pumice-0.8.0-linux-x86_64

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

After installing with `--no-systemd`, check your host and install the user service directly:

```bash
pumice doctor
pumice daemon install
```

## Build and verify a release bundle

```bash
# Full build + packaging + end-to-end verification (with optional guest assets)
./tools/pumice-release/package-release.sh \
  --version 0.8.0 \
  --arch x86_64 \
  --assets-dir ~/.local/share/pumice/assets/default \
  --output-dir /tmp/pumice-release \
  --verify

# Package standalone prebuilt Linux guest assets (`pumice-assets-<ver>-linux-<arch>.tar.gz`)
./tools/pumice-release/package-assets.sh \
  --version 0.8.0 \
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

## Bundle layout

`package-release.sh` writes `<output-dir>/pumice-<version>-linux-<arch>.tar.gz` and a matching `.tar.gz.sha256` file. The archive extracts to a top-level `pumice-<version>-linux-<arch>/` directory containing:

- `bin/` with the release binaries:
  - `pumice-vmm`, the static musl release VMM with default production seccomp
  - `pumiced`, the release control-plane daemon
  - `pumice`, the release CLI and `pumice mcp` stdio server
  - `pumice-hub`, the multi-host microVM fleet control plane and OIDC gateway
  - `pumice-bench`, the release 6-gate KVM, `--soak`, and `--fleet-soak` benchmark suite
  - `pumice-agent`, the static musl PID 1 guest agent verified free of `PT_INTERP`
- `systemd/pumiced.service.template`, a hardened `systemd --user` service template with `Delegate=yes` for per-sandbox cgroup v2 governance and `PUMICE_STRICT_DISK_CHECKPOINT=1`.
- `systemd/pumice-hub.service.template`, the `systemd --user` control-plane service template installed when you pass `--install-hub-systemd`.
- `python/`, holding the `pumice` Python SDK wheel and source distribution built via `uv build`, unless you pass `--skip-python`.
- `assets/`, included when you pass `--assets-dir` with `vmlinux`, `rootfs.ext4` or `rootfs.erofs`, `manifest.json`, and an optional `vmlinux.config`.
- `install.sh`, `LICENSE`, `README.md`, and deterministic `SHA256SUMS` at the bundle root.

## Semantic Versioning 2.0.0 release policy

Pumice follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) with lockstep versions across `Cargo.toml` (`[workspace.package].version` and internal `pumice-*` entries in `[workspace.dependencies]`), `sdk/python/pyproject.toml`, and `sdk/typescript/package.json`.

- Before `1.0.0`, increment `PATCH` (`0.6.1`) for bug, security, or dependency fixes, increment `MINOR` (`0.7.0`) for new features or pre-1.0 breaking format changes, and append `-alpha.N` or `-rc.N` (`v0.7.0-rc.1`) for pre-releases.
- At `1.0.0+`, increment `MAJOR` for breaking changes, `MINOR` for backwards-compatible features, and `PATCH` for backwards-compatible fixes.
- In feature PRs, record user-visible changes under `## [Unreleased]` in `CHANGELOG.md` without bumping manifest versions.
- For releases, open a dedicated `chore(release): prepare vX.Y.Z` PR to move entries into `## [X.Y.Z] - YYYY-MM-DD`, align manifests, and verify locally before tagging `main`:

```bash
# Verify manifest lockstep alignment (also runs on every PR in CI)
./tools/pumice-release/check-semver.sh

# Verify release readiness before pushing a tag
./tools/pumice-release/check-semver.sh --tag vX.Y.Z
```

- `.github/workflows/release.yml` runs `check-semver.sh` first and blocks release builds if the tag mismatches `vMAJOR.MINOR.PATCH[-prerelease]`, the manifests, or `CHANGELOG.md`. It builds Linux `x86_64` and `aarch64` bundles, prebuilt guest assets, macOS `aarch64` and `x86_64` CLIs, and Python and TypeScript SDK packages, passing `--prerelease` to `gh release create` on pre-releases so candidates never overwrite `latest`.
- Set `PUBLISH_PYPI` to `'true'` with a `pypi` GitHub environment configured for OIDC Trusted Publishing to run `publish-pypi` on tag releases.
- Set `PUBLISH_NPM` to `'true'` with an `npm` environment configured for `@pumice-sh/sdk` OIDC provenance or `NPM_TOKEN` to run `publish-npm` on tag releases (pre-releases publish under `--tag next`).
- Before cutting `v0.7.0+` locally, prune inherited upstream Firecracker `v*` tags that do not exist on `origin` with `git tag -l 'v*' | xargs -r git tag -d && git fetch origin --tags`.

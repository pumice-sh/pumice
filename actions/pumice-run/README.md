# `pumice-run` action

Run untrusted pull-request builds, tests, or coding agents inside isolated KVM microVMs scheduled by `pumice-hub` with keyless GitHub Actions OIDC (`permissions: id-token: write`).

## Example for an external fork PR with zero secrets

```yaml
name: Isolated PR Check

on:
  pull_request:

permissions:
  id-token: write
  contents: read

jobs:
  sandbox-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: ./actions/pumice-run
        with:
          hub-url: https://hub.example.internal
          tier: untrusted-pr
          oci-image-digest: sha256:your-image-digest
          cache-key: cargo-main
          max-retries: "1"
          command: |
            cargo test --locked
```

## Security properties

The action isolates PR execution and protects hub credentials in four ways:

- **Zero repository secrets on fork PRs.** The action authenticates with GitHub's signed OIDC JWT mapped on `pumice-hub` through `pumice fleet oidc add`.
- **Reverse-proxy isolation.** Requests stay scoped to the lease's single `sandbox_id` through `/v1/fleet/leases/{id}/proxy/*`. The hub swaps in the short-lived host lease token server-side.
- **Immutable `0o444` cache bases.** PR policies default to `CacheMode::Ro` and mount `FICLONE` bases read-only so untrusted code cannot poison shared dependency caches.
- **Patch validation with `merge_guard`.** When `export-patch` is `true`, `merge_guard` blocks patches that modify `.git/`, `.github/workflows/`, `.env*`, `.cargo/config*`, or shell rc files unless you set `allow-high-risk-patch: true`.

## Key inputs

| Input | Default | Description |
|---|---|---|
| `hub-url` | required | Control-plane HTTPS URL of `pumice-hub`. |
| `command` | required | Shell script that runs inside `/bin/sh -euc`. |
| `hub-token` | `""` | Optional static `pm_hub_` token. Omit this input to use GitHub OIDC. |
| `tier` | `untrusted-pr` | Host scheduling label mapped to `labels.tier`. |
| `warm-spec-hash`, `oci-image-digest` | `""` | Warm `C0` checkpoint affinity hints. |
| `cache-key` | `""` | Shared `FICLONE` `CacheKey` mounted at `cache-mount-path`, defaulting to `/cache`. |
| `sync-mode` | `auto` | Workspace sync mode: `auto`, `cas`, `tar`, or `none`. The `auto` mode uses `pumice` CAS delta when installed and falls back to `tar`. |
| `max-retries` | `"0"` | Number of `<1 ms` dirty-page rollback retries on failure. |
| `export-patch` | `"false"` | Export a `merge_guard`-checked diff to `patch-file`. |

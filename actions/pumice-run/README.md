# `pumice-run` action

Run pull-request builds, tests, or coding agents inside isolated KVM microVMs scheduled by `pumice-hub`, authenticating with keyless GitHub Actions OIDC instead of repository secrets.

## Setup and quick start

Register your repository's OIDC policy on `pumice-hub` with `pumice fleet oidc add`, grant `id-token: write` in your workflow `permissions`, and add the action step. For internal repositories without OIDC, pass a static `pm_hub_` token through `hub-token`.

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

## How isolation works

- GitHub's signed OIDC JWT authenticates the job against your `pumice-hub` policy, so external fork PRs need zero repository secrets.
- Requests stay scoped to the lease's single `sandbox_id` through `/v1/fleet/leases/{id}/proxy/*`, and `pumice-hub` swaps in the short-lived host lease token server-side.
- PR policies default to `CacheMode::Ro` and mount `FICLONE` `CacheKey` bases read-only (`0o444`), so untrusted code cannot poison shared dependency caches.
- When `export-patch` is `true`, `merge_guard` blocks patches that modify `.git/`, `.github/workflows/`, `.env*`, `.cargo/config*`, or shell rc files unless you set `allow-high-risk-patch: true`.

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

See [action.yml](action.yml) for all inputs and outputs, and [the self-hosted fleet guide](../../docs/fleet-self-hosted.md) to configure `pumice-hub`.

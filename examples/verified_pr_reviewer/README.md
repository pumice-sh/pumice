# Execution-verified AI PR reviewer

Verify AI code-review findings by running reproduction tests inside isolated `pumice-hub` KVM microVMs before posting a pull-request comment.

For each candidate bug hypothesis, the reviewer tests the idea against the PR checkout in a leased sandbox and rolls back the VM in `<1 ms` before trying the next one:

1. Read candidate hypotheses from `--hypotheses-file` for deterministic CI or offline testing, or generate them from the PR diff through an OpenAI-compatible `/chat/completions` endpoint.
2. Acquire a lease on `tier=untrusted-pr` with keyless GitHub OIDC (`id-token: write`) or a static bearer token, attach an optional read-only `CacheKey`, and sync workspace files via `pumice-cas` or tar over `/v1/fleet/leases/{id}/proxy/*`.
3. Upload each hypothesis's PoC files, run `verify_command`, and mark the result `verified` or `false_positive`. Check any `suggested_patch` with `merge_guard`, then call `POST .../rollback` (or reset the workspace if a cold or persistent-disk fallback returns HTTP `412`).
4. Post only verified findings and timing metrics in an idempotent PR comment tagged with `<!-- pumice-verified-ai-review -->`. Unreproduced guesses stay silent.

## Quick start

The reviewer runs on `Node.js >= 20` with zero external npm dependencies against a reachable `pumice-hub` instance.

### 1. Deterministic dogfood run against a local or real hub

```bash
PUMICE_HUB_TOKEN=pm_hub_... \
node examples/verified_pr_reviewer/src/index.mjs \
  --hub-url https://hub.example.internal \
  --hypotheses-file examples/verified_pr_reviewer/fixtures/dogfood_hypotheses.json \
  --report-json build/review.json \
  --report-md build/review.md
```

### 2. Live LLM with keyless GitHub OIDC

```bash
LLM_API_KEY=... \
node examples/verified_pr_reviewer/src/index.mjs \
  --hub-url https://hub.example.internal \
  --tier untrusted-pr \
  --oci-image-digest sha256:... \
  --cache-key cargo-main \
  --llm-base-url https://api.openai.com/v1 \
  --llm-model gpt-4.1-mini \
  --post-pr-comment
```

## Security boundaries

- PR runs authenticate with GitHub's OIDC endpoints (`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`) mapped on `pumice-hub`, so fork PRs never need static fleet credentials.
- The PoC uploader rejects absolute paths, `..`, backslashes, and `.git` targets before writing `poc_files`.
- `merge_guard` flags and redacts any `suggested_patch` that touches `.git/`, `.github/workflows/`, `.cargo/config*`, `.env*`, or shell rc files unless you pass `--allow-high-risk-patch`.

## Tests

The test suite requires `Node.js >= 20` and has zero external npm dependencies:

```bash
node --test examples/verified_pr_reviewer/test/*.test.mjs
```

See [the self-hosted fleet guide](../../docs/fleet-self-hosted.md) for `pumice-hub` OIDC setup.

# Execution-verified AI PR reviewer

This reference AI code reviewer uses `pumice-hub` isolated KVM microVMs to verify findings before commenting on pull requests. The reviewer tests each candidate bug hypothesis against the PR checkout inside a leased sandbox and rolls back the VM in `<1 ms` between candidates:

1. **Propose.** Read candidate hypotheses from `--hypotheses-file` for deterministic CI or offline testing, or call an OpenAI-compatible `/chat/completions` endpoint against the PR diff.
2. **Isolate and sync.** Acquire a lease on `tier=untrusted-pr` with keyless GitHub OIDC (`id-token: write`) or a static bearer token, and attach an optional read-only `CacheKey`. Push workspace files through `pumice-cas` or tar over `/v1/fleet/leases/{id}/proxy/*`.
3. **Verify and roll back.** Upload each hypothesis's PoC files, run `verify_command`, and classify the result as `verified` or `false_positive`. Run `merge_guard` over any `suggested_patch`, then call `POST .../rollback`. If a cold or persistent-disk fallback returns HTTP `412`, reset the workspace before the next candidate.
4. **Report.** Publish only verified findings and telemetry metrics in an idempotent PR comment tagged with `<!-- pumice-verified-ai-review -->`. Unreproduced guesses stay silent.

## Quick start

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

## Security properties

The reviewer enforces three boundaries on untrusted PR code:

- **Zero static fleet credentials on PRs.** Authenticate with `ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` mapped on `pumice-hub`.
- **Safe PoC path validation.** The uploader rejects absolute paths, `..`, backslashes, and `.git` targets before writing `poc_files`.
- **Patch enforcement with `merge_guard`.** The reviewer flags and redacts any `suggested_patch` that touches `.git/`, `.github/workflows/`, `.cargo/config*`, `.env*`, or shell rc files unless you pass `--allow-high-risk-patch`.

## Tests

The test suite requires `Node.js >= 20` and has zero external npm dependencies:

```bash
node --test examples/verified_pr_reviewer/test/*.test.mjs
```

# Pumice agent and SDK examples

These end-to-end examples demonstrate RL rollout pools, SWE-bench candidate patch evaluation, CAS workspace branching with zero-trust egress and secrets, and the opt-in HTTP and OpenAPI 3.1 TypeScript SDK.

## Prerequisites

Prepare these components before you run the examples:

- **Running `pumiced` daemon.** Start the daemon with `pumice daemon start`. For the TypeScript HTTP example, start `pumiced --http-addr 127.0.0.1:8080 --http-auth-token <token>` or install a user service with `pumice daemon install --http-addr 127.0.0.1:8080 --http-auth-token-file <chmod-600-env-file>`. Add `--metrics-addr 127.0.0.1:9100` if you want Prometheus summaries.
- **Warm `C0` checkpoint ID.** Create a checkpoint with `pumice image import alpine:3.21 --warm` and list it with `pumice checkpoint ls`.
- **Python environment.** Python `>= 3.11` with `sdk/python` dependencies installed via `pip install pumice` or `PYTHONPATH=sdk/python/src` inside `sdk/python/.venv`. See [the Python SDK README](../sdk/python/README.md) for setup details.
- **TypeScript environment.** Node.js `>= 22.0.0` with `@pumice-sh/sdk` in `sdk/typescript` built and installed.

## Examples

| Example | SDK and transport | Behavior demonstrated |
| --- | --- | --- |
| [`rl_rollout_pool.py`](rl_rollout_pool.py) | `pumice` over UDS gRPC | `RolloutPool` parallel sibling evaluation, `<1 ms` in-place rollback, multi-level `C0` to `C1` checkpoint trees, and recursive cleanup |
| [`coding_agent_workspace.py`](coding_agent_workspace.py) | `pumice` over UDS gRPC | `pumice-cas` snapshot and branch, default-deny egress, secret placeholder injection with optional `--enable-mitm` and `--disk-id`, structured diff, and drift-checked Git merge-back |
| [`swe_bench_eval_loop.py`](swe_bench_eval_loop.py) | `pumice` over UDS gRPC with optional `/metrics` | Parallel SWE-bench candidate patch evaluation with `RolloutPool`, per-candidate CAS branches (`workspace_snapshot`, `branch`, `push`, `pull`, `diff`), `<1 ms` rollback, and optional Prometheus `/metrics` delta |
| [`http_gateway_agent.ts`](http_gateway_agent.ts) | `@pumice-sh/sdk` over HTTP and OpenAPI 3.1 | `/v1/healthz` and `/openapi.json` discovery, `caps.host.host_arch`, `/v1/checkpoints/{id}/fork`, `copyInBytes` and `copyOutBytes` (`/v1/sandboxes/{id}/files`), `runStream` (`/v1/sandboxes/{id}/run/stream`), `updateNetwork`, `reloadSecrets`, `rollback`, and `RolloutPool` over `pumiced --http-addr` |
| [`verified_pr_reviewer/`](verified_pr_reviewer/README.md) | `pumice-hub` HTTP and GitHub OIDC on `Node.js >= 20` | Execution-verified AI PR reviewer that proposes bug hypotheses, runs PoCs inside leased microVMs, suppresses false positives with `<1 ms` VM rollback, enforces `merge_guard`, and posts verified PR comments |

## Run the examples

### 1. RL rollout pool in `rl_rollout_pool.py`

```bash
python examples/rl_rollout_pool.py --checkpoint <C0_ID> --pool-size 4 --tasks 12
```

### 2. Coding-agent CAS workspace and zero-trust proxy in `coding_agent_workspace.py`

```bash
HOST_OPENAI_KEY=sk-demo python examples/coding_agent_workspace.py \
  --checkpoint <C0_ID> \
  --repo /path/to/git/repo \
  --enable-mitm
```

### 3. SWE-bench candidate patch evaluation loop in `swe_bench_eval_loop.py`

Run this example with the built-in demo repository and four candidate patches, or point `--repo` with `--patch` or `--patches-dir` at your own repository:

```bash
# Self-contained demo repository + optional Prometheus /metrics summary
python examples/swe_bench_eval_loop.py \
  --checkpoint <C0_ID> \
  --pool-size 4 \
  --metrics-addr 127.0.0.1:9100

# Real repository + patch files
python examples/swe_bench_eval_loop.py \
  --checkpoint <C0_ID> \
  --repo /path/to/repo \
  --patches-dir ./patches \
  --test-cmd "pytest -q"
```

### 4. HTTP and OpenAPI gateway TypeScript agent in `http_gateway_agent.ts`

Start `pumiced` with the opt-in loopback HTTP gateway enabled, or install a `systemd --user` unit that reads the token from a `chmod 600` `EnvironmentFile` so the bearer token stays out of `ExecStart=`:

```bash
# Direct invocation
pumiced --http-addr 127.0.0.1:8080 --http-auth-token dev-secret-token

# Or install as a hardened systemd --user service
printf 'PUMICE_HTTP_AUTH_TOKEN=dev-secret-token\n' > ~/.config/pumice/http-token.env
chmod 600 ~/.config/pumice/http-token.env
pumice daemon install \
  --http-addr 127.0.0.1:8080 \
  --http-auth-token-file ~/.config/pumice/http-token.env
```

Build and link `@pumice-sh/sdk` from `sdk/typescript`, then run the example with Node 22+ native TypeScript support or `tsx`:

```bash
cd sdk/typescript && npm ci && npm run build && cd ../..
npm install --no-save ./sdk/typescript
PUMICE_HTTP_AUTH_TOKEN=dev-secret-token \
  node examples/http_gateway_agent.ts \
  --url http://127.0.0.1:8080 \
  --checkpoint <C0_ID> \
  --pool-size 2 \
  --tasks 4
```

See [the root Pumice README](../README.md) for the architecture overview, CLI reference, MCP tools, and gateway endpoints.

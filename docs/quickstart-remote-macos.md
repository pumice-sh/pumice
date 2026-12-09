# Remote macOS quickstart

MicroVMs require Linux `/dev/kvm`. On macOS or any non-KVM laptop, keep your editor and coding agent local, and send MCP calls and workspace deltas to `pumiced` on a Linux KVM host.

## 1. Start `pumiced` on the Linux `/dev/kvm` host

Verify that the Linux host passes `pumice doctor` and has an active sandbox or warm checkpoint, as described in the [local Linux quickstart](quickstart-linux.md). Then expose the HTTP and MCP gateway using one of three transports.

`pumiced` speaks plain HTTP, so pass the operator token through `PUMICE_HTTP_AUTH_TOKEN` instead of shell arguments. Non-loopback binds require a token of at least 32 characters.

### Option A. TLS reverse proxy in front of loopback `pumiced`

This is the recommended option for a LAN. Keep `pumiced` bound to `127.0.0.1:8080` and terminate HTTPS on port `:8443` with Caddy, nginx, or Tailscale Serve:

```bash
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr 127.0.0.1:8080
# Forward https://kvm-host:8443 -> http://127.0.0.1:8080 in Caddy/nginx/Tailscale Serve
```

### Option B. Direct non-loopback bind over Tailscale

To bind `pumiced` directly to a Tailscale or WireGuard interface, pass `--http-allow-remote` and export `PUMICE_HTTP_AUTH_TOKEN` with at least 32 characters:

```bash
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr <tailscale-ip>:8080 --http-allow-remote
```

### Option C. SSH tunnel

To keep `pumiced` on loopback without opening firewall ports or managing TLS certificates, bind `pumiced` to `127.0.0.1` on the Linux host and forward it over SSH from your Mac:

```bash
# On the Linux host:
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr 127.0.0.1:8080

# On macOS:
ssh -N -L 8080:127.0.0.1:8080 user@kvm-host
```

## 2. Save a remote profile on macOS

`pumice remote` stores named connection profiles in `~/.config/pumice/config.json` with `0600` file permissions. Set `PUMICE_CONFIG` to override that path.

```bash
# HTTPS with a private or self-signed CA certificate:
pumice remote add kvm-box \
  --url https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --ca-cert ~/.config/pumice/ca.pem \
  --use

# Or over the SSH tunnel:
pumice remote add tunnel-box \
  --url http://127.0.0.1:8080 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --use
```

Manage saved profiles with:

```bash
pumice remote ls
pumice remote use kvm-box
pumice remote rm tunnel-box
```

## 3. Mint a scoped agent token

Operator tokens can access `/v1/**`, `/v1/cas/**`, and `/v1/agent-tokens`. Never give an operator token to an LLM coding agent. Mint a short-lived agent token confined to one sandbox and one CAS workspace branch instead:

```bash
pumice token mint \
  --profile kvm-box \
  --sandbox sb-123 \
  --branch feature/agent \
  --ttl 3600
```

Without `--profile`, pass connection flags explicitly:

```bash
pumice token mint \
  --remote https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --ca-cert ~/.config/pumice/ca.pem \
  --sandbox sb-123 \
  --branch feature/agent \
  --ttl 3600
```

Inspect or revoke issued tokens at any time:

```bash
pumice token ls
pumice token revoke <TOKEN_ID>
```

An agent token can call only `POST /mcp`. Requests to `/v1/**` return HTTP `403`, and tool calls targeting a different sandbox or branch return JSON-RPC `-32003`.

## 4. Configure Claude Code, Cursor, or Codex

Generate the client config snippet with `pumice mcp config`. Pass `--remote-profile` here, because `--profile` selects the local `full` or `agent` tool set on `pumice mcp`:

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
pumice mcp config --client cursor --remote-profile kvm-box
pumice mcp config --client codex --remote-profile kvm-box
pumice mcp config --client generic --remote-url https://kvm-host:8443 --ca-cert ~/.config/pumice/ca.pem
```

By default, `pumice mcp config` references `${PUMICE_AGENT_TOKEN}` instead of writing secrets into config files. Pass `--inline-token` only when you want the literal token embedded. Each generated entry launches `pumice mcp` locally as a stdout-clean stdio-to-HTTP bridge:

```bash
pumice mcp --remote-url https://kvm-host:8443 --token "$PUMICE_AGENT_TOKEN" --ca-cert ~/.config/pumice/ca.pem
# or using a saved remote profile:
pumice mcp --remote-profile kvm-box --token "$PUMICE_AGENT_TOKEN"
```

Keep `PUMICE_AGENT_TOKEN` in your shell environment rather than committing plaintext tokens to `.mcp.json` or `.cursor/mcp.json`. See the [MCP guide](mcp-guide.md) for the exact 7 tools the agent receives.

## 5. Push local code and pull reviewed diffs

`pumice workspace push` checks `POST /v1/cas/missing-blobs`, uploads only missing content-addressed blobs via `PUT /v1/cas/blobs/{digest}`, and commits a tree via `POST /v1/cas/commits`. Local `.git` directories are skipped during upload.

```bash
# Push your local checkout to branch feature/base (uses saved profile or --remote/--token/--ca-cert)
pumice workspace push --profile kvm-box --branch feature/base ./my-repo
# Explicit form without a profile:
pumice workspace push --remote https://kvm-host:8443 --token "$PUMICE_OPERATOR_TOKEN" --ca-cert ~/.config/pumice/ca.pem --branch feature/base ./my-repo
```

When the agent finishes working on `feature/agent`, run `workspace pull --dry-run` first to inspect the unified diff and check for high-risk file warnings:

```bash
pumice workspace pull \
  --remote https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --base feature/base \
  --branch feature/agent \
  ./my-repo \
  --dry-run
```

If the diff looks clean, apply it locally:

```bash
pumice workspace pull \
  --remote https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --base feature/base \
  --branch feature/agent \
  ./my-repo
```

Changes touching `.git` or `.git/**` are always rejected. Changes touching host auto-execution files (`.vscode/**`, `.cursor/**`, `.claude/**`, `.github/workflows/**`, `.envrc`, `Makefile`, `GNUmakefile`, `build.rs`, `package.json`, `pyproject.toml`, and `Cargo.toml`) are blocked by default until you inspect them with `--dry-run` and pass `--allow-high-risk`. See the [security model](security-model.md) for details.

## Troubleshooting

### TLS verification errors

When using an internal or self-signed CA, pass `--ca-cert <PATH>` or set `PUMICE_CA_CERT`. If you see TLS record or handshake errors on `https://`, verify that a TLS proxy (Caddy, nginx, or Tailscale Serve) terminates TLS in front of `pumiced`, because `pumiced` speaks plain HTTP.

### `-32003` scope mismatch in MCP

Your agent token is bound to a specific `--sandbox` or `--branch`. Mint a new token for the target sandbox or branch, or omit `sandbox_id` and `target_branch` so `pumiced` applies the token's bound values.

### `401` invalid or expired token

Check `--ttl` on `pumice token mint` and inspect active tokens with `pumice token ls`.

### Connection refused on `127.0.0.1:8080`

Verify that the `ssh -N -L 8080:127.0.0.1:8080` tunnel is active and that `pumiced` started with `--http-addr 127.0.0.1:8080`.

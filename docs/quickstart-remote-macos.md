# Remote macOS quickstart

MicroVMs require Linux `/dev/kvm`. On macOS or any non-KVM laptop, keep your editor and coding agent local, and send MCP calls and workspace deltas to `pumiced` on a Linux KVM host.

Before you start, confirm the Linux host passes `pumice doctor` and has an active sandbox or warm checkpoint by following the [local Linux quickstart](quickstart-linux.md).

## 1. Start `pumiced` on the Linux `/dev/kvm` host

`pumiced` speaks plain HTTP, so pass the operator token through `PUMICE_HTTP_AUTH_TOKEN` instead of shell arguments. Non-loopback binds require a token of at least 32 characters.

Choose a transport based on your network:

| Transport | Best for | Bind address | Encryption |
| --- | --- | --- | --- |
| TLS reverse proxy | Shared LAN or team networks | `127.0.0.1:8080` | HTTPS via proxy on `:8443` |
| Direct bind over Tailscale | Private Tailscale or WireGuard mesh | `<tailscale-ip>:8080` | Encrypted by VPN tunnel |
| SSH tunnel | Zero firewall or certificate changes | `127.0.0.1:8080` | Encrypted by SSH |

### TLS reverse proxy in front of loopback `pumiced`

Use this on a LAN. Keep `pumiced` bound to `127.0.0.1:8080` and terminate HTTPS on port `:8443` with Caddy, nginx, or Tailscale Serve:

```bash
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr 127.0.0.1:8080
# Forward https://kvm-host:8443 -> http://127.0.0.1:8080 in Caddy, nginx, or Tailscale Serve
```

### Direct bind over Tailscale

To bind `pumiced` directly to a Tailscale or WireGuard interface, pass `--http-allow-remote` and export a `PUMICE_HTTP_AUTH_TOKEN` of at least 32 characters:

```bash
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr <tailscale-ip>:8080 --http-allow-remote
```

### SSH tunnel

To avoid opening firewall ports or managing TLS certificates, bind `pumiced` to `127.0.0.1` on the Linux host and forward the port over SSH from your Mac:

```bash
# On the Linux host
export PUMICE_HTTP_AUTH_TOKEN="$(openssl rand -hex 24)"
pumiced --http-addr 127.0.0.1:8080

# On macOS
ssh -N -L 8080:127.0.0.1:8080 user@kvm-host
```

## 2. Save a remote profile on macOS

Set `PUMICE_OPERATOR_TOKEN` on your Mac to the token you exported on the Linux host. `pumice remote` stores named connection profiles in `~/.config/pumice/config.json` with `0600` permissions (set `PUMICE_CONFIG` to override that path):

```bash
# HTTPS with a private or self-signed CA certificate
pumice remote add kvm-box \
  --url https://kvm-host:8443 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --ca-cert ~/.config/pumice/ca.pem \
  --use

# Or over the SSH tunnel
pumice remote add tunnel-box \
  --url http://127.0.0.1:8080 \
  --token "$PUMICE_OPERATOR_TOKEN" \
  --use
```

Manage saved profiles with `ls`, `use`, and `rm`:

```bash
pumice remote ls
pumice remote use kvm-box
pumice remote rm tunnel-box
```

## 3. Mint a scoped agent token

Operator tokens grant access to `/v1/**`, `/v1/cas/**`, and `/v1/agent-tokens`. Never give an operator token to an LLM coding agent. Mint a short-lived agent token confined to one sandbox and one CAS workspace branch instead:

```bash
pumice token mint \
  --profile kvm-box \
  --sandbox sb-123 \
  --branch feature/agent \
  --ttl 3600
```

Without a saved profile, pass connection flags explicitly:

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

Generate the client config snippet with `pumice mcp config`. Pass `--remote-profile` here, because `--profile` selects the local `full` or `agent` mode on `pumice mcp`:

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
pumice mcp config --client cursor --remote-profile kvm-box
pumice mcp config --client codex --remote-profile kvm-box
pumice mcp config --client generic --remote-url https://kvm-host:8443 --ca-cert ~/.config/pumice/ca.pem
```

By default, `pumice mcp config` references `${PUMICE_AGENT_TOKEN}` instead of writing secrets into config files. Pass `--inline-token` only when you want the literal token embedded. Each generated entry launches `pumice mcp` locally as a stdout-clean stdio-to-HTTP bridge:

```bash
pumice mcp --remote-url https://kvm-host:8443 --token "$PUMICE_AGENT_TOKEN" --ca-cert ~/.config/pumice/ca.pem
# Or using a saved remote profile
pumice mcp --remote-profile kvm-box --token "$PUMICE_AGENT_TOKEN"
```

Keep `PUMICE_AGENT_TOKEN` in your shell environment instead of committing plaintext tokens to `.mcp.json` or `.cursor/mcp.json`. Read the [MCP guide](mcp-guide.md) for the exact 7 tools the agent receives.

## 5. Push local code and pull reviewed diffs

`pumice workspace push` queries `POST /v1/cas/missing-blobs`, uploads only missing content-addressed blobs via `PUT /v1/cas/blobs/{digest}`, and commits a tree via `POST /v1/cas/commits`. Local `.git` directories are skipped during upload.

```bash
# Push your local checkout to branch feature/base using a saved profile
pumice workspace push --profile kvm-box --branch feature/base ./my-repo
# Explicit form without a profile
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

Changes touching `.git` or `.git/**` are always rejected. Changes touching files that editors, agents, CI, or build tools run automatically (`.vscode/**`, `.cursor/**`, `.claude/**`, `.github/workflows/**`, `.envrc`, `Makefile`, `GNUmakefile`, `build.rs`, `package.json`, `pyproject.toml`, and `Cargo.toml`) are blocked by default until you inspect them with `--dry-run` and pass `--allow-high-risk`. Read the [security model](security-model.md) for details.

## Troubleshooting

### TLS verification errors

If you use an internal or self-signed CA, pass `--ca-cert <PATH>` or set `PUMICE_CA_CERT`. If `https://` requests fail with TLS record or handshake errors, verify that a TLS proxy (Caddy, nginx, or Tailscale Serve) terminates TLS in front of `pumiced`, because `pumiced` speaks plain HTTP.

### `-32003` scope mismatch in MCP

Your agent token is bound to a specific `--sandbox` or `--branch`. Mint a new token for the target sandbox or branch, or omit `sandbox_id` and `target_branch` so `pumiced` applies the token's bound values.

### `401` invalid or expired token

Check `--ttl` on `pumice token mint` and inspect active tokens with `pumice token ls`.

### Connection refused on `127.0.0.1:8080`

Verify that the `ssh -N -L 8080:127.0.0.1:8080` tunnel is active and that `pumiced` started with `--http-addr 127.0.0.1:8080`.

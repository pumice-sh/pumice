# MCP guide

`pumice mcp` speaks newline-delimited JSON-RPC 2.0 over `stdin` and `stdout` with zero non-JSON noise on `stdout` (diagnostics go to `stderr`).

| Mode | Transport | Command | Tools exposed |
| --- | --- | --- | --- |
| Local UDS | `pumiced.sock` | `pumice mcp [--profile full \| agent]` | 36 operator tools (`full`, default) or 7 agent tools (`agent`) |
| Remote HTTP bridge | `POST /mcp` on `pumiced` | `pumice mcp --remote-url <URL> --token <TOKEN> [--ca-cert <PATH>] [--remote-profile <NAME>]` | 7 agent tools only |

Use `--profile` to choose the local mode (`full` or `agent`), and `--remote-profile` (or `PUMICE_PROFILE`) to load a saved gateway profile from `pumice remote`.

## The 7 remote agent MCP tools

Remote `POST /mcp` and local `pumice mcp --profile agent` expose only these seven tools:

| Tool | Required args | Optional args | Purpose and bounds |
| --- | --- | --- | --- |
| `sandbox_exec` | `argv` | `sandbox_id`, `cwd`, `env`, `timeout_ms`, `max_output_bytes` | Run a command. Output defaults to 64 KiB locally or 1 MiB over remote `POST /mcp` (4 MiB hard cap). Local `pumice mcp` defaults timeout to 60s (600s max); remote `POST /mcp` uses daemon `default_command_timeout_ms` when omitted |
| `sandbox_read_file` | `path` | `sandbox_id`, `max_bytes` | Read a guest file. Defaults to 1 MiB (hard max 16 MiB) |
| `sandbox_write_file` | `path`, `content` | `sandbox_id` | Write a guest file (mode `0644`, bounded by HTTP and upload limits) |
| `sandbox_checkpoint` | (none) | `sandbox_id`, `name` | Capture a warm checkpoint from a `READY` sandbox |
| `sandbox_rollback` | (none) | `sandbox_id` | Roll back dirty guest RAM and state in place (`<1 ms`) |
| `sandbox_fork` | `checkpoint_id` | `name` | Fork a new sibling microVM from an existing checkpoint |
| `workspace_diff` | `base_branch` | `target_branch`, `include_patch` | Diff CAS workspace branches and optionally return a unified patch |

In local `--profile agent`, `sandbox_id` is required on `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_checkpoint`, and `sandbox_rollback`, and `target_branch` is required on `workspace_diff`. Over remote `POST /mcp` with a scoped agent token, `sandbox_id` and `target_branch` are optional because `pumiced` fills them from the token scope.

## Tools omitted from agent MCP

Local `--profile full` exposes 36 tools over UDS for trusted host operators:

- **3 shared tools.** `sandbox_fork`, `sandbox_rollback`, and `workspace_diff` appear in both modes. Full mode uses `base_ref` and `target_ref` on `workspace_diff`, and accepts `network`, `workspace`, and `disk` options on `sandbox_fork`.
- **4 narrowed replacements.** `sandbox_run`, `sandbox_copy_from`, `sandbox_copy_to`, and `checkpoint_create` map to `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, and `sandbox_checkpoint` with `host_path` removed.
- **29 omitted host-control tools.** The remaining host operations stay operator-only:

| Category | Omitted tools |
| --- | --- |
| Sandbox lifecycle | `sandbox_capabilities`, `sandbox_create`, `sandbox_list`, `sandbox_get`, `sandbox_remove` |
| Checkpoints | `checkpoint_list`, `checkpoint_remove` |
| Network and secrets | `sandbox_update_network`, `sandbox_reload_secrets` |
| Host workspace | `workspace_snapshot`, `workspace_branches`, `workspace_fork`, `workspace_remove`, `workspace_push`, `workspace_pull`, `workspace_merge_back` |
| Persistent CoW disks | `pumice_disk_create`, `pumice_disk_get`, `pumice_disk_list`, `pumice_disk_delete`, `pumice_disk_snapshot`, `pumice_disk_clone`, `pumice_disk_rollback` |
| Offline images | `pumice_image_list`, `pumice_image_inspect`, `pumice_image_rm`, `pumice_image_gc` |
| PTY sessions | `pumice_pty_session_list`, `pumice_pty_session_close` |

This split enforces three boundaries:

- None of the 7 agent tools accept a `host_path` argument, so prompt injection inside a repository cannot read or overwrite arbitrary files on the KVM host.
- Agents cannot alter allowlisted hosts (`sandbox_update_network`) or swap secret bindings (`sandbox_reload_secrets`) to exfiltrate data.
- Agents can inspect diffs with `workspace_diff`, while pushing or pulling host files stays with the human operator via `pumice workspace push` and `pumice workspace pull --dry-run`.

## `-32003` scope confinement errors

Agent bearer tokens minted with `pumice token mint` or `POST /v1/agent-tokens` carry an `AgentTokenScope` with optional `sandbox_id`, `workspace_branch`, and expiration (`ttl`):

- Calling any `/v1/**` REST endpoint with an agent token returns HTTP `403` (`agent tokens may only access POST /mcp`).
- Calling `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_checkpoint`, or `sandbox_rollback` with a `sandbox_id` that differs from the token's bound `sandbox_id` returns JSON-RPC error `-32003`:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32003,
    "message": "sandbox scope mismatch: token is bound to `sb-123`, got `sb-999`"
  }
}
```

- Calling `workspace_diff` with a `target_branch` that differs from the token's bound `workspace_branch` also returns `-32003` (`workspace branch scope mismatch`).

When `sandbox_id` or `target_branch` is omitted on a scoped agent token, `pumiced` fills in the token's bound value automatically.

## Generate MCP client configs (`pumice mcp config`)

Generate client-ready MCP configuration for Claude Code, Cursor, Codex, or generic stdio JSON clients (`--client` accepts `claude-code`, `cursor`, `codex`, or `generic`):

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
pumice mcp config --client cursor --remote-profile kvm-box
pumice mcp config --client codex --remote-profile kvm-box
pumice mcp config --client generic --remote-url https://kvm-host:8443 --ca-cert ~/.config/pumice/ca.pem
```

Each generated entry invokes:

```bash
pumice mcp --remote-url <URL> [--ca-cert <PATH>]
```

By default, `PUMICE_AGENT_TOKEN` is written as `"${PUMICE_AGENT_TOKEN}"` so plaintext tokens stay out of `.mcp.json` or `.cursor/mcp.json`. Pass `--inline-token` only when you want a literal token embedded.

# MCP guide

`pumice mcp` speaks newline-delimited JSON-RPC 2.0 over `stdin` and `stdout` with zero non-JSON noise on `stdout` (diagnostics go to `stderr`). It runs in two modes:

1. **Local UDS mode.** Run `pumice mcp` to connect to `pumiced.sock`. This mode defaults to `--profile full` (36 tools), or pass `--profile agent` for the 7-tool set.
2. **Remote HTTP bridge mode.** Run `pumice mcp --remote-url <URL> --token <TOKEN> [--ca-cert <PATH>] [--remote-profile <NAME>]` to forward JSON-RPC 2.0 requests to `POST /mcp` on `pumiced`, which exposes only the 7-tool agent set.

The `--profile` flag selects the local tool set (`full` or `agent`), while `--remote-profile` (or `PUMICE_PROFILE`) selects a saved gateway profile from `pumice remote`.

## The 7 remote agent MCP tools

Remote `POST /mcp` and local `pumice mcp --profile agent` expose only these seven tools:

| Tool | Required args | Optional args | Purpose and bounds |
| --- | --- | --- | --- |
| `sandbox_exec` | `argv` | `sandbox_id`, `cwd`, `env`, `timeout_ms`, `max_output_bytes` | Run a command. Timeout defaults to 60s (max 600s) and output is capped up to 4 MiB |
| `sandbox_read_file` | `path` | `sandbox_id`, `max_bytes` | Read a guest file. Defaults to 1 MiB (hard max 16 MiB) |
| `sandbox_write_file` | `path`, `content` | `sandbox_id` | Write a guest file (mode `0644`, bounded by HTTP and upload limits) |
| `sandbox_checkpoint` | (none) | `sandbox_id`, `name` | Capture a warm checkpoint from a `READY` sandbox |
| `sandbox_rollback` | (none) | `sandbox_id` | Roll back dirty guest RAM and state in place (`<1 ms`) |
| `sandbox_fork` | `checkpoint_id` | `name` | Fork a new sibling microVM from an existing checkpoint |
| `workspace_diff` | `base_branch` | `target_branch`, `include_patch` | Diff CAS workspace branches and optionally return a unified patch |

In local `--profile agent`, `sandbox_id` is required on `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `sandbox_checkpoint`, and `sandbox_rollback`, and `target_branch` is required on `workspace_diff`. Over remote `POST /mcp` with a scoped agent token, `sandbox_id` and `target_branch` are optional because `pumiced` fills them from the token scope.

## Tools omitted from agent MCP

Local `--profile full` exposes 36 tools over UDS for trusted host operators. Only three tool names overlap directly (`sandbox_fork`, `sandbox_rollback`, and `workspace_diff`), where `--profile full` uses `base_ref` and `target_ref` and adds `network`, `workspace`, and `disk` options on `sandbox_fork`. Four operator tools (`sandbox_run`, `sandbox_copy_from`, `sandbox_copy_to`, and `checkpoint_create`) are replaced in agent MCP by narrower equivalents without `host_path` (`sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, and `sandbox_checkpoint`). The remaining 29 host-control operations are omitted altogether:

- Sandbox lifecycle and host file copies: `sandbox_capabilities`, `sandbox_create`, `sandbox_list`, `sandbox_get`, `sandbox_remove`
- Checkpoint inventory and deletion: `checkpoint_list`, `checkpoint_remove`
- Network and secret mutation: `sandbox_update_network`, `sandbox_reload_secrets`
- Host workspace mutation: `workspace_snapshot`, `workspace_branches`, `workspace_fork`, `workspace_remove`, `workspace_push`, `workspace_pull`, `workspace_merge_back`
- Persistent CoW disks: `pumice_disk_create`, `pumice_disk_get`, `pumice_disk_list`, `pumice_disk_delete`, `pumice_disk_snapshot`, `pumice_disk_clone`, `pumice_disk_rollback`
- Offline images: `pumice_image_list`, `pumice_image_inspect`, `pumice_image_rm`, `pumice_image_gc`
- PTY management: `pumice_pty_session_list`, `pumice_pty_session_close`

Three security invariants drive this split. First, none of the 7 agent tools accept a `host_path` argument, so prompt injection inside a repository cannot read or overwrite arbitrary files on the KVM host. Second, an agent cannot alter allowlisted hosts (`sandbox_update_network`) or swap secret bindings (`sandbox_reload_secrets`) to exfiltrate data. Third, an agent can inspect diffs with `workspace_diff`, while pushing or pulling host files stays with the human operator via `pumice workspace push` and `pumice workspace pull --dry-run`.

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

When `sandbox_id` or `target_branch` is omitted on a scoped agent token, `pumiced` substitutes the token's bound value automatically.

## Generate MCP client configs (`pumice mcp config`)

Generate client-ready MCP configuration for Claude Code, Cursor, Codex, or generic stdio JSON clients:

```bash
pumice mcp config --client claude-code --remote-profile kvm-box
pumice mcp config --client cursor --remote-profile kvm-box
pumice mcp config --client codex --remote-profile kvm-box
pumice mcp config --client generic --remote-url https://kvm-host:8443 --ca-cert ~/.config/pumice/ca.pem
```

Supported values for `--client` are `claude-code`, `cursor`, `codex`, and `generic`. The generated entry invokes:

```bash
pumice mcp --remote-url <URL> [--ca-cert <PATH>]
```

The generated entry sets `PUMICE_AGENT_TOKEN` to `"${PUMICE_AGENT_TOKEN}"` by default so plaintext tokens stay out of `.mcp.json` or `.cursor/mcp.json`. Pass `--inline-token` only when you want a literal token embedded.

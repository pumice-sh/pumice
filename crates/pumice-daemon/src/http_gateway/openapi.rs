//! OpenAPI 3.1.0 specification generator for the `pumiced` loopback HTTP gateway.

use std::sync::OnceLock;

use serde_json::{Map, Value, json};

use super::{openapi_schemas, openapi_schemas_resources};

static CACHED_OPENAPI_JSON: OnceLock<String> = OnceLock::new();

/// Return the cached OpenAPI 3.1.0 JSON document as a UTF-8 string.
#[must_use]
pub fn openapi_json_str() -> &'static str {
    CACHED_OPENAPI_JSON.get_or_init(|| {
        serde_json::to_string_pretty(&build_openapi_spec())
            .expect("OpenAPI 3.1.0 spec serialization is infallible")
    })
}

/// Build the full OpenAPI 3.1.0 specification document as a [`serde_json::Value`].
#[must_use]
pub fn build_openapi_spec() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "pumiced HTTP/OpenAPI Gateway",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Loopback-only REST/JSON gateway delegating directly to pumiced's canonical SandboxService."
        },
        "servers": [{ "url": "/" }],
        "security": [{ "bearerAuth": [] }],
        "paths": build_paths(),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Bearer token configured via --http-auth-token or PUMICE_HTTP_AUTH_TOKEN."
                }
            },
            "schemas": build_schemas()
        }
    })
}

pub(super) fn ref_s(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

pub(super) fn nullable_ref(name: &str) -> Value {
    json!({ "oneOf": [ref_s(name), { "type": "null" }] })
}

pub(super) fn str_s() -> Value {
    json!({ "type": "string" })
}

pub(super) fn bool_s() -> Value {
    json!({ "type": "boolean" })
}

pub(super) fn int_s() -> Value {
    json!({ "type": "integer" })
}

pub(super) fn str_map_s() -> Value {
    json!({ "type": "object", "additionalProperties": { "type": "string" } })
}

pub(super) fn str_arr_s() -> Value {
    json!({ "type": "array", "items": { "type": "string" } })
}

pub(super) fn enum_s(values: &[&str]) -> Value {
    json!({ "type": "string", "enum": values })
}

fn param_path(name: &str, desc: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": desc,
        "schema": { "type": "string" }
    })
}

fn param_query_opt(name: &str, schema_type: &str, desc: &str, required: bool) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": required,
        "description": desc,
        "schema": { "type": schema_type }
    })
}

fn param_query(name: &str, schema_type: &str, desc: &str) -> Value {
    param_query_opt(name, schema_type, desc, false)
}

fn req_body(schema_name: &str, required: bool) -> Value {
    json!({
        "required": required,
        "content": {
            "application/json": { "schema": ref_s(schema_name) }
        }
    })
}

fn json_resp(desc: &str, schema_name: &str) -> Value {
    json!({
        "description": desc,
        "content": {
            "application/json": { "schema": ref_s(schema_name) }
        }
    })
}

fn insert_error_responses(responses: &mut Map<String, Value>, exempt_auth: bool) {
    for (code, msg) in [
        ("400", "Invalid argument or malformed JSON"),
        ("401", "Missing or invalid bearer token"),
        ("404", "Resource not found"),
        ("409", "Resource already exists or conflict"),
        ("412", "Failed precondition"),
        ("429", "Resource exhausted"),
        ("500", "Internal daemon error"),
        ("504", "Deadline exceeded"),
    ] {
        if exempt_auth && code == "401" {
            continue;
        }
        responses.insert(code.to_string(), json_resp(msg, "ErrorEnvelope"));
    }
}

fn op_with_ok(
    op_id: &str,
    summary: &str,
    params: Vec<Value>,
    body: Option<Value>,
    ok_code: &str,
    ok_resp: Value,
    extra_errors: &[(&str, &str)],
) -> Value {
    let mut responses = Map::new();
    responses.insert(ok_code.to_string(), ok_resp);
    insert_error_responses(&mut responses, false);
    for &(code, msg) in extra_errors {
        responses.insert(code.to_string(), json_resp(msg, "ErrorEnvelope"));
    }

    let mut obj = Map::new();
    obj.insert("operationId".into(), json!(op_id));
    obj.insert("summary".into(), json!(summary));
    if !params.is_empty() {
        obj.insert("parameters".into(), Value::Array(params));
    }
    if let Some(b) = body {
        obj.insert("requestBody".into(), b);
    }
    obj.insert("responses".into(), Value::Object(responses));
    Value::Object(obj)
}

fn op(
    op_id: &str,
    summary: &str,
    params: Vec<Value>,
    body: Option<Value>,
    ok_code: &str,
    ok_schema: &str,
    exempt_auth: bool,
) -> Value {
    let mut responses = Map::new();
    responses.insert(ok_code.to_string(), json_resp("Success", ok_schema));
    insert_error_responses(&mut responses, exempt_auth);

    let mut obj = Map::new();
    obj.insert("operationId".into(), json!(op_id));
    obj.insert("summary".into(), json!(summary));
    if !params.is_empty() {
        obj.insert("parameters".into(), Value::Array(params));
    }
    if let Some(b) = body {
        obj.insert("requestBody".into(), b);
    }
    if exempt_auth {
        obj.insert("security".into(), json!([]));
    }
    obj.insert("responses".into(), Value::Object(responses));
    Value::Object(obj)
}

pub(super) fn obj_schema(props: Vec<(&str, Value)>, required: &[&str]) -> Value {
    let mut prop_map = Map::new();
    for (k, v) in props {
        prop_map.insert(k.to_string(), v);
    }
    let mut obj = Map::new();
    obj.insert("type".into(), json!("object"));
    obj.insert("properties".into(), Value::Object(prop_map));
    if !required.is_empty() {
        obj.insert(
            "required".into(),
            Value::Array(required.iter().map(|s| json!(s)).collect()),
        );
    }
    Value::Object(obj)
}

fn build_paths() -> Value {
    let id_sb = param_path("id", "Sandbox ID");
    let id_cp = param_path("id", "Checkpoint ID");
    let id_disk = param_path("id", "Disk ID");

    let Value::Object(mut paths) = json!({
        "/v1/healthz": {
            "get": op("getHealthz", "Liveness probe (exempt from bearer auth)", vec![], None, "200", "HealthzResponse", true)
        },
        "/openapi.json": {
            "get": {
                "operationId": "getOpenApiSpec",
                "summary": "OpenAPI 3.1.0 JSON specification",
                "responses": {
                    "200": { "description": "OpenAPI 3.1.0 specification", "content": { "application/json": { "schema": { "type": "object" } } } },
                    "401": json_resp("Missing or invalid bearer token", "ErrorEnvelope")
                }
            }
        },
        "/v1/capabilities": {
            "get": op("getCapabilities", "Query daemon capabilities and host diagnostics", vec![], None, "200", "CapabilitiesResponse", false)
        },
        "/v1/node/status": {
            "get": op("getNodeStatus", "Query host capacity, labels, warm checkpoints, and cache keys for fleet scheduling", vec![], None, "200", "NodeStatusResponse", false)
        },
        "/v1/sandboxes": {
            "get": op(
                "listSandboxes",
                "List managed sandboxes",
                vec![
                    param_query("include_stopped", "boolean", "Include stopped sandboxes"),
                    param_query("parent_checkpoint_id", "string", "Filter by parent checkpoint ID"),
                ],
                None,
                "200",
                "ListSandboxesResponse",
                false,
            ),
            "post": op("createSandbox", "Create and boot a new sandbox", vec![], Some(req_body("CreateSandboxRequest", false)), "201", "SandboxEnvelope", false)
        },
        "/v1/sandboxes/{id}": {
            "get": op("getSandbox", "Inspect a sandbox", vec![id_sb.clone()], None, "200", "SandboxEnvelope", false),
            "delete": op("removeSandbox", "Stop and remove a sandbox", vec![id_sb.clone(), param_query("force", "boolean", "Force removal even if busy")], None, "200", "RemovedResponse", false)
        },
        "/v1/sandboxes/{id}/run": {
            "post": op("runCommand", "Execute a command inside a sandbox", vec![id_sb.clone()], Some(req_body("RunCommandRequest", true)), "200", "RunCommandResponse", false)
        },
        "/v1/sandboxes/{id}/run/stream": {
            "post": op_with_ok(
                "runCommandStream",
                "Execute a command inside a sandbox with NDJSON event streaming",
                vec![id_sb.clone()],
                Some(req_body("RunCommandRequest", true)),
                "200",
                json!({
                    "description": "Newline-delimited JSON (NDJSON) stream of stdout, stderr, exit, and error events",
                    "content": {
                        "application/x-ndjson": { "schema": ref_s("RunCommandStreamEvent") }
                    }
                }),
                &[],
            )
        },
        "/v1/sandboxes/{id}/files": {
            "get": op_with_ok(
                "copyFromSandbox",
                "Download a file or tar(.gz) archive from a sandbox",
                vec![
                    id_sb.clone(),
                    param_query_opt("path", "string", "Guest path inside the sandbox", true),
                    param_query("format", "string", "Format (single_file, tar, or tar_gz; auto-detects when omitted)"),
                ],
                None,
                "200",
                json!({
                    "description": "Raw binary file or archive stream",
                    "headers": {
                        "X-Pumice-Copy-Format": { "description": "Resolved format (SINGLE_FILE, TAR, or TAR_GZ)", "schema": { "type": "string" } },
                        "X-Pumice-File-Mode": { "description": "POSIX file mode as decimal u32", "schema": { "type": "integer" } },
                        "X-Pumice-Total-Bytes": { "description": "Total payload bytes", "schema": { "type": "integer" } }
                    },
                    "content": {
                        "application/octet-stream": { "schema": { "type": "string", "format": "binary" } },
                        "application/x-tar": { "schema": { "type": "string", "format": "binary" } },
                        "application/gzip": { "schema": { "type": "string", "format": "binary" } }
                    }
                }),
                &[],
            ),
            "put": op_with_ok(
                "copyToSandbox",
                "Upload a raw file or tar(.gz) archive into a sandbox (64 MiB max)",
                vec![
                    id_sb.clone(),
                    param_query_opt("path", "string", "Destination path inside the sandbox", true),
                    param_query("format", "string", "Payload format (single_file, tar, or tar_gz; defaults to single_file)"),
                    param_query("mode", "integer", "Optional POSIX file mode in decimal u32 (0 default)"),
                ],
                Some(json!({
                    "required": true,
                    "content": {
                        "application/octet-stream": { "schema": { "type": "string", "format": "binary" } },
                        "application/x-tar": { "schema": { "type": "string", "format": "binary" } },
                        "application/gzip": { "schema": { "type": "string", "format": "binary" } }
                    }
                })),
                "200",
                json_resp("Upload completed", "CopyToSandboxResponse"),
                &[("413", "Upload payload exceeds 64 MiB streaming limit")],
            )
        },
        "/v1/sandboxes/{id}/rollback": {
            "post": op("rollbackSandbox", "Roll back a forked sandbox to its parent checkpoint", vec![id_sb.clone()], None, "200", "RollbackResponse", false)
        },
        "/v1/sandboxes/{id}/checkpoints": {
            "post": op("createCheckpoint", "Capture a checkpoint from a READY sandbox", vec![id_sb.clone()], Some(req_body("CreateCheckpointRequest", false)), "201", "CreateCheckpointResponse", false)
        },
        "/v1/sandboxes/{id}/network": {
            "put": op("updateSandboxNetwork", "Hot-update network policy or disable networking", vec![id_sb.clone()], Some(req_body("UpdateNetworkRequest", true)), "200", "UpdateNetworkResponse", false)
        },
        "/v1/sandboxes/{id}/reload-secrets": {
            "post": op("reloadSecrets", "Hot-reload host-side secret bindings", vec![id_sb.clone()], Some(req_body("ReloadSecretsRequest", false)), "200", "ReloadSecretsResponse", false)
        },
        "/v1/sandboxes/{id}/pty-sessions": {
            "get": op("listPtySessions", "List persistent PTY sessions for a sandbox", vec![id_sb.clone()], None, "200", "ListPtySessionsResponse", false)
        },
        "/v1/sandboxes/{id}/pty-sessions/{session_id}": {
            "delete": op("closePtySession", "Close a persistent PTY session", vec![id_sb, param_path("session_id", "PTY session ID"), param_query("signal", "integer", "Optional POSIX signal number")], None, "200", "ClosePtySessionResponse", false)
        },
        "/v1/checkpoints": {
            "get": op("listCheckpoints", "List stored checkpoints", vec![
                param_query("sandbox_id", "string", "Filter by source sandbox ID"),
                param_query("parent_checkpoint_id", "string", "Filter by direct parent checkpoint ID"),
                param_query("ancestor_checkpoint_id", "string", "Filter by ancestor subtree root checkpoint ID"),
            ], None, "200", "ListCheckpointsResponse", false)
        },
        "/v1/checkpoints/{id}/fork": {
            "post": op("forkSandbox", "Fork a new sandbox from a checkpoint", vec![id_cp.clone()], Some(req_body("ForkSandboxRequest", false)), "201", "ForkSandboxResponse", false)
        },
        "/v1/checkpoints/{id}": {
            "delete": op("removeCheckpoint", "Remove a checkpoint", vec![
                id_cp,
                param_query("force", "boolean", "Force removal of active baseline"),
                param_query("recursive", "boolean", "Recursively remove descendant checkpoints"),
            ], None, "200", "RemoveCheckpointResponse", false)
        },
        "/v1/disks": {
            "get": op("listDisks", "List persistent CoW disks", vec![], None, "200", "ListDisksResponse", false),
            "post": op("createDisk", "Create a persistent CoW disk", vec![], Some(req_body("CreateDiskRequest", false)), "201", "DiskEnvelope", false)
        },
        "/v1/disks/{id}": {
            "get": op("getDisk", "Inspect a persistent disk", vec![id_disk.clone()], None, "200", "DiskEnvelope", false),
            "delete": op("deleteDisk", "Delete an unattached persistent disk", vec![id_disk.clone()], None, "200", "DeletedResponse", false)
        },
        "/v1/disks/{id}/snapshot": {
            "post": op("snapshotDisk", "Snapshot a persistent disk", vec![id_disk.clone()], Some(req_body("SnapshotDiskRequest", false)), "201", "SnapshotDiskResponse", false)
        },
        "/v1/disks/{id}/clone": {
            "post": op("cloneDisk", "Clone a persistent disk or snapshot", vec![id_disk.clone()], Some(req_body("CloneDiskRequest", false)), "201", "DiskCloneResponse", false)
        },
        "/v1/disks/{id}/rollback": {
            "post": op("rollbackDisk", "Roll back a persistent disk to a snapshot", vec![id_disk], Some(req_body("RollbackDiskRequest", true)), "200", "DiskCloneResponse", false)
        },
        "/v1/caches": {
            "get": op("listCaches", "List immutable 0o444 CoW cache base volumes", vec![], None, "200", "ListCacheBasesResponse", false),
            "post": op("promoteCache", "Promote a persistent disk to an immutable 0o444 CoW cache base volume", vec![], Some(req_body("PromoteCacheBaseRequest", true)), "201", "CacheBaseEnvelope", false)
        },
        "/v1/caches/{key}": {
            "delete": op("deleteCache", "Delete an immutable 0o444 CoW cache base volume", vec![param_path("key", "Cache key")], None, "200", "DeleteCacheBaseResponse", false)
        },
        "/v1/caches/{key}/hydrate": {
            "post": op("hydrateCache", "Hydrate an immutable CoW cache base volume from the configured S3/R2 artifact store", vec![param_path("key", "Cache key")], None, "200", "HydrateCacheResponse", false)
        },
        "/v1/caches/{key}/publish": {
            "post": op("publishCache", "Publish an immutable local CoW cache base volume to the configured S3/R2 artifact store", vec![param_path("key", "Cache key")], None, "200", "PublishCacheResponse", false)
        },
        "/v1/workspaces/branches": {
            "get": op("listWorkspaceBranches", "List CAS workspace branches", vec![], None, "200", "ListWorkspaceBranchesResponse", false)
        },
        "/v1/workspaces/snapshot": {
            "post": op("snapshotWorkspace", "Snapshot a host directory or Git worktree into CAS", vec![], Some(req_body("SnapshotWorkspaceRequest", true)), "201", "SnapshotWorkspaceResponse", false)
        },
        "/v1/workspaces/fork": {
            "post": op("forkWorkspaceBranch", "Zero-copy fork a CAS workspace branch", vec![], Some(req_body("ForkWorkspaceBranchRequest", true)), "201", "ForkWorkspaceBranchResponse", false)
        },
        "/v1/workspaces/branches/{branch}": {
            "delete": op("deleteWorkspaceBranch", "Delete a CAS workspace branch", vec![param_path("branch", "Workspace branch name")], None, "200", "DeletedResponse", false)
        },
        "/v1/workspaces/diff": {
            "post": op("diffWorkspace", "Compute diff between two workspace refs", vec![], Some(req_body("DiffWorkspaceRequest", true)), "200", "DiffWorkspaceResponse", false)
        },
        "/v1/workspaces/sync-to": {
            "post": op("syncWorkspaceToSandbox", "Incrementally sync a CAS branch to a sandbox", vec![], Some(req_body("SyncWorkspaceToRequest", true)), "200", "SyncWorkspaceToResponse", false)
        },
        "/v1/workspaces/sync-from": {
            "post": op("syncWorkspaceFromSandbox", "Pull a workspace directory from a sandbox into CAS", vec![], Some(req_body("SyncWorkspaceFromRequest", true)), "200", "SyncWorkspaceFromResponse", false)
        },
        "/v1/workspaces/merge-back": {
            "post": op("mergeBackWorkspace", "Drift-checked merge-back from CAS branch to host", vec![], Some(req_body("MergeBackWorkspaceRequest", true)), "200", "MergeBackWorkspaceResponse", false)
        }
    }) else {
        unreachable!("json object literal is always Value::Object");
    };
    insert_remote_gateway_paths(&mut paths);
    Value::Object(paths)
}

fn insert_remote_gateway_paths(paths: &mut Map<String, Value>) {
    let Value::Object(extra) = json!({
        "/v1/agent-tokens": {
            "get": op("listAgentTokens", "List redacted metadata for issued agent bearer tokens", vec![], None, "200", "ListAgentTokensResponse", false),
            "post": op("mintAgentToken", "Mint a scoped agent bearer token for POST /mcp", vec![], Some(req_body("MintAgentTokenRequest", false)), "201", "MintAgentTokenResponse", false)
        },
        "/v1/agent-tokens/{id}": {
            "delete": op("revokeAgentToken", "Revoke an issued agent bearer token", vec![param_path("id", "Agent token ID")], None, "200", "DeletedResponse", false)
        },
        "/v1/lease-tokens": {
            "get": op("listLeaseTokens", "List redacted metadata for active lease bearer tokens", vec![], None, "200", "ListLeaseTokensResponse", false),
            "post": op("mintLeaseToken", "Mint a short-lived sandbox-confined lease bearer token", vec![], Some(req_body("MintLeaseTokenRequest", true)), "201", "MintLeaseTokenResponse", false)
        },
        "/v1/lease-tokens/{id}": {
            "delete": op("revokeLeaseToken", "Revoke an active lease bearer token", vec![param_path("id", "Lease token ID")], None, "200", "DeletedResponse", false)
        },
        "/v1/cas/missing-blobs": {
            "post": op("casMissingBlobs", "Query which SHA-256 blob digests are absent from the remote CAS store", vec![], Some(req_body("CasMissingBlobsRequest", true)), "200", "CasMissingBlobsResponse", false)
        },
        "/v1/cas/blobs/{digest}": {
            "get": op_with_ok(
                "casGetBlob",
                "Download a verified raw CAS blob by SHA-256 digest",
                vec![param_path("digest", "64-character lowercase SHA-256 hex digest")],
                None,
                "200",
                json!({
                    "description": "Raw blob bytes",
                    "content": {
                        "application/octet-stream": { "schema": { "type": "string", "format": "binary" } }
                    }
                }),
                &[("404", "Blob not found")],
            ),
            "put": op_with_ok(
                "casPutBlob",
                "Upload a SHA-256 verified raw CAS blob (64 MiB max)",
                vec![param_path("digest", "64-character lowercase SHA-256 hex digest")],
                Some(json!({
                    "required": true,
                    "content": {
                        "application/octet-stream": { "schema": { "type": "string", "format": "binary" } }
                    }
                })),
                "200",
                json_resp("Blob verified and stored", "CasPutBlobResponse"),
                &[("413", "Blob exceeds 64 MiB limit")],
            )
        },
        "/v1/cas/commits": {
            "post": op("casCommitFlatTree", "Commit a validated flat tree manifest to a CAS branch", vec![], Some(req_body("CasCommitRequest", true)), "201", "CasCommitResponse", false)
        },
        "/v1/cas/export-delta": {
            "post": op("casExportDelta", "Export a gzip delta bundle between base commit/branch and target branch", vec![], Some(req_body("CasExportDeltaRequest", true)), "200", "CasExportDeltaResponse", false)
        },
        "/mcp": {
            "post": {
                "operationId": "mcpJsonRpc",
                "summary": "Canonical slim Streamable HTTP MCP JSON-RPC 2.0 endpoint (7 policy-safe agent tools)",
                "requestBody": req_body("McpJsonRpcRequest", true),
                "responses": {
                    "200": {
                        "description": "JSON-RPC 2.0 response",
                        "content": {
                            "application/json": { "schema": ref_s("McpJsonRpcResponse") }
                        }
                    },
                    "202": {
                        "description": "JSON-RPC notification accepted"
                    },
                    "400": json_resp("Invalid JSON-RPC request or parse error", "ErrorEnvelope"),
                    "401": json_resp("Missing or invalid bearer token", "ErrorEnvelope")
                }
            }
        }
    }) else {
        unreachable!("json object literal is always Value::Object");
    };
    paths.extend(extra);
}

fn build_schemas() -> Value {
    let mut s = Map::new();
    openapi_schemas::insert_core_schemas(&mut s);
    openapi_schemas_resources::insert_endpoint_schemas(&mut s);
    Value::Object(s)
}

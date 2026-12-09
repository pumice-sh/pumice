//! REST/JSON Data Transfer Objects, extractors, query parsers, and error envelopes
//! for the `pumiced` loopback HTTP/OpenAPI 3.1 gateway.

use std::collections::BTreeMap;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use tonic::Code;

use crate::cgroup::CgroupDiagnostics;

pub(super) fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

/// Canonical JSON error envelope returned for all HTTP gateway errors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

/// Structured error payload inside [`ErrorEnvelope`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

/// HTTP gateway error mapped into `(StatusCode, ErrorEnvelope)`.
#[derive(Debug, Clone)]
pub struct HttpGatewayError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl HttpGatewayError {
    #[must_use]
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_argument", message)
    }

    #[must_use]
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated", message)
    }

    #[must_use]
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "permission_denied", message)
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    #[must_use]
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    #[must_use]
    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, "invalid_argument", message)
    }
}

impl From<tonic::Status> for HttpGatewayError {
    fn from(status: tonic::Status) -> Self {
        let (http_status, code) = match status.code() {
            Code::InvalidArgument => (StatusCode::BAD_REQUEST, "invalid_argument"),
            Code::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Code::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
            Code::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Code::AlreadyExists => (StatusCode::CONFLICT, "already_exists"),
            Code::FailedPrecondition => (StatusCode::PRECONDITION_FAILED, "failed_precondition"),
            Code::ResourceExhausted => (StatusCode::TOO_MANY_REQUESTS, "resource_exhausted"),
            Code::DeadlineExceeded => (StatusCode::GATEWAY_TIMEOUT, "deadline_exceeded"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        Self::new(http_status, code, status.message())
    }
}

impl IntoResponse for HttpGatewayError {
    fn into_response(self) -> Response {
        let body = ErrorEnvelope {
            error: ErrorBody {
                code: self.code.to_string(),
                message: self.message,
            },
        };
        (self.status, JsonResponse(body)).into_response()
    }
}

/// JSON response wrapper using already-locked `serde_json`.
#[derive(Debug, Clone)]
pub struct JsonResponse<T>(pub T);

impl<T: Serialize> IntoResponse for JsonResponse<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => (
                [(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                )],
                bytes,
            )
                .into_response(),
            Err(err) => {
                let fallback = ErrorEnvelope {
                    error: ErrorBody {
                        code: "internal".to_string(),
                        message: format!("JSON serialization failed: {err}"),
                    },
                };
                let body = serde_json::to_vec(&fallback).unwrap_or_else(|_| {
                    br#"{"error":{"code":"internal","message":"JSON serialization failed"}}"#
                        .to_vec()
                });
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/json; charset=utf-8"),
                    )],
                    body,
                )
                    .into_response()
            }
        }
    }
}

/// Strict JSON request body extractor mapped to [`HttpGatewayError`].
#[derive(Debug, Clone)]
pub struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = HttpGatewayError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|err| {
            let msg = err.body_text();
            if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                HttpGatewayError::payload_too_large(msg)
            } else {
                HttpGatewayError::invalid_argument(msg)
            }
        })?;
        let parsed = serde_json::from_slice(&bytes).map_err(|err| {
            HttpGatewayError::invalid_argument(format!("invalid JSON body: {err}"))
        })?;
        Ok(Self(parsed))
    }
}

/// Optional JSON request body extractor: an empty body yields `T::default()`.
#[derive(Debug, Clone)]
pub struct OptionalJsonBody<T>(pub T);

impl<S, T> FromRequest<S> for OptionalJsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Default,
{
    type Rejection = HttpGatewayError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = Bytes::from_request(req, state).await.map_err(|err| {
            let msg = err.body_text();
            if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
                HttpGatewayError::payload_too_large(msg)
            } else {
                HttpGatewayError::invalid_argument(msg)
            }
        })?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(T::default()));
        }
        let parsed = serde_json::from_slice(&bytes).map_err(|err| {
            HttpGatewayError::invalid_argument(format!("invalid JSON body: {err}"))
        })?;
        Ok(Self(parsed))
    }
}

/// Decode a raw `application/x-www-form-urlencoded` query string into owned `(key, value)` pairs.
pub(crate) fn parse_query_pairs(
    raw_query: Option<&str>,
) -> Result<Vec<(String, String)>, HttpGatewayError> {
    let Some(raw) = raw_query else {
        return Ok(Vec::new());
    };
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for part in raw.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode_form(k)?, percent_decode_form(v)?));
    }
    Ok(pairs)
}

fn percent_decode_form(input: &str) -> Result<String, HttpGatewayError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(HttpGatewayError::invalid_argument(
                        "malformed percent-encoding in query string",
                    ));
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                    HttpGatewayError::invalid_argument("invalid hex escape in query string")
                })?;
                let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                    HttpGatewayError::invalid_argument("invalid hex escape in query string")
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| HttpGatewayError::invalid_argument("query string contains invalid UTF-8"))
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_bool_query(val: &str, name: &str) -> Result<bool, HttpGatewayError> {
    match val {
        "true" | "1" | "" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(HttpGatewayError::invalid_argument(format!(
            "query parameter `{name}` must be a boolean (`true`/`false`), got `{val}`"
        ))),
    }
}

pub(crate) fn parse_i32_query(val: &str, name: &str) -> Result<i32, HttpGatewayError> {
    val.parse::<i32>().map_err(|_| {
        HttpGatewayError::invalid_argument(format!(
            "query parameter `{name}` must be a 32-bit integer, got `{val}`"
        ))
    })
}

/// Encode bytes as standard RFC 4648 base64 without padding omissions.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityFlagsJson {
    pub warm_base_fork: bool,
    pub in_place_rollback: bool,
    pub virtio_console_shm: bool,
    pub pure_ram_overlay: bool,
    pub file_copy: bool,
    pub mcp_server: bool,
    pub user_space_network: bool,
    pub interactive_pty: bool,
    pub workspace_cow: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostDiagnosticsJson {
    pub host_arch: String,
    pub wire_protocol_version: u32,
    pub asset_version: String,
    pub assets_ready: bool,
    pub kvm_error: Option<String>,
    pub assets_error: Option<String>,
    pub default_vcpu_count: u32,
    pub default_mem_size_mib: u32,
    pub default_command_timeout_ms: u64,
    pub cgroup: CgroupDiagnostics,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesResponseJson {
    pub kvm_available: bool,
    pub kvm_device_path: String,
    pub vmm_bin: Option<String>,
    pub assets_dir: String,
    pub assets_valid: bool,
    pub daemon_version: String,
    pub api_version: String,
    pub capability_flags: CapabilityFlagsJson,
    pub active_sandboxes: u64,
    pub stored_checkpoints: u64,
    pub spare_pool_warm: u64,
    pub rootfs_fs_mode: String,
    pub host: HostDiagnosticsJson,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxStateJson {
    #[default]
    Unspecified,
    Starting,
    Ready,
    Running,
    Checkpointing,
    RollingBack,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandExitStatusJson {
    #[default]
    Unspecified,
    Exited,
    Signaled,
    Cancelled,
    TimedOut,
    SpawnError,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProxyUpstreamTlsModeJson {
    #[default]
    Unspecified,
    AllAllowlisted,
    MatchedHosts,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PtySessionStateJson {
    #[default]
    Unspecified,
    Attached,
    Detached,
    Exited,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DiskCloneMethodJson {
    #[default]
    Unspecified,
    Reflink,
    SparseCopy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceDiffKindJson {
    #[default]
    Unspecified,
    Added,
    Deleted,
    Modified,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceDriftPolicyJson {
    #[default]
    Unspecified,
    FailOnConflict,
    FailOnAnyDrift,
    ForceOverwrite,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkspaceGitMergeModeJson {
    #[default]
    Unspecified,
    None,
    WorkingTree,
    NewBranch,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecretPlaceholderConfigJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub host_env_var: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub host_file_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub placeholder: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub inject_query: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub inject_body: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkConfigJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub allowed_hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secrets: Vec<SecretPlaceholderConfigJson>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub deny_connect: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upstream_tls_mode: ProxyUpstreamTlsModeJson,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub upstream_tls_hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enable_mitm: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mitm_hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mitm_ca_guest_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceConfigJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub host_repo_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mount_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub read_only_anchor: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub branch: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub git_repo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistentDiskConfigJson {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub disk_id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub mount_path: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub read_only: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub cache_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxNetworkInfoJson {
    pub enabled: bool,
    pub proxy_url: String,
    pub allowed_hosts: Vec<String>,
    pub secret_names: Vec<String>,
    pub secret_placeholders: BTreeMap<String, String>,
    pub deny_connect: bool,
    pub upstream_tls_mode: ProxyUpstreamTlsModeJson,
    pub mitm_enabled: bool,
    pub mitm_ca_cert_pem: String,
    pub mitm_ca_guest_path: String,
    pub mitm_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxWorkspaceInfoJson {
    pub branch: String,
    pub mount_path: String,
    pub base_commit: String,
    pub head_commit: String,
    pub tree_id: String,
    pub host_repo_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxDiskInfoJson {
    pub disk_id: String,
    pub mount_path: String,
    pub read_only: bool,
    pub device_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cache_key: String,
    #[serde(default)]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfoJson {
    pub id: String,
    pub name: String,
    pub state: SandboxStateJson,
    pub parent_checkpoint_id: String,
    pub epoch_id: u64,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub created_at_unix_ms: u64,
    pub labels: BTreeMap<String, String>,
    pub vmm_pid: u32,
    pub exit_reason: String,
    pub serial_log_tail: String,
    pub rollback_count: u64,
    pub last_rollback_us: u64,
    pub network: Option<SandboxNetworkInfoJson>,
    pub workspace: Option<SandboxWorkspaceInfoJson>,
    pub disk: Option<SandboxDiskInfoJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointInfoJson {
    pub id: String,
    pub name: String,
    pub source_sandbox_id: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub memory_file_bytes: u64,
    pub created_at_unix_ms: u64,
    pub ref_count: u32,
    pub labels: BTreeMap<String, String>,
    pub asset_version: String,
    pub parent_checkpoint_id: String,
    pub depth: u32,
    pub child_count: u32,
    pub descendant_ref_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandExitJson {
    pub exit_code: i32,
    pub signal: i32,
    pub status: CommandExitStatusJson,
    pub duration_ms: u64,
    pub error_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtySessionInfoJson {
    pub session_id: String,
    pub sandbox_id: String,
    pub state: PtySessionStateJson,
    pub argv: Vec<String>,
    pub cols: u32,
    pub rows: u32,
    pub term: String,
    pub created_at_unix_ms: u64,
    pub last_attached_unix_ms: u64,
    pub buffered_bytes: u64,
    pub exit: Option<CommandExitJson>,
    pub detach_on_disconnect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfoJson {
    pub id: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub created_at_unix_ms: u64,
    pub label: String,
    pub attached_sandbox_id: String,
    pub snapshots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheBaseInfoJson {
    pub key: String,
    pub digest_sha256: String,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub block_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceCommitInfoJson {
    pub commit_id: String,
    pub tree_id: String,
    pub parents: Vec<String>,
    pub message: String,
    pub author: String,
    pub created_at_unix_ms: u64,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceBranchInfoJson {
    pub name: String,
    pub head_commit_id: String,
    pub tree_id: String,
    pub message: String,
    pub created_at_unix_ms: u64,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceDiffEntryJson {
    pub path: String,
    pub kind: WorkspaceDiffKindJson,
    pub old_kind: String,
    pub new_kind: String,
    pub old_size: u64,
    pub new_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkspaceDiffStatsJson {
    pub added: u64,
    pub deleted: u64,
    pub modified: u64,
    pub bytes_added: u64,
    pub bytes_deleted: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceDriftEntryJson {
    pub path: String,
    pub reason: String,
}

pub use super::types_endpoints::{
    CacheBaseEnvelopeJson, CloneDiskRequestJson, ClosePtySessionResponseJson,
    CopyToSandboxResponseJson, CreateCheckpointRequestJson, CreateCheckpointResponseJson,
    CreateDiskRequestJson, CreateSandboxRequestJson, DeleteCacheBaseResponseJson,
    DeletedResponseJson, DiffWorkspaceRequestJson, DiffWorkspaceResponseJson,
    DiskCloneResponseJson, DiskEnvelopeJson, ForkSandboxRequestJson, ForkSandboxResponseJson,
    ForkWorkspaceBranchRequestJson, ForkWorkspaceBranchResponseJson, HydrateCacheResponseJson,
    ListCacheBasesResponseJson, ListCheckpointsResponseJson, ListDisksResponseJson,
    ListPtySessionsResponseJson, ListSandboxesResponseJson, ListWorkspaceBranchesResponseJson,
    MergeBackWorkspaceRequestJson, MergeBackWorkspaceResponseJson, MergeSecurityWarningJson,
    PromoteCacheBaseRequestJson, PublishCacheResponseJson, ReloadSecretsRequestJson,
    ReloadSecretsResponseJson, RemoveCheckpointResponseJson, RemovedResponseJson,
    RollbackDiskRequestJson, RollbackResponseJson, RunCommandRequestJson, RunCommandResponseJson,
    SandboxEnvelopeJson, SnapshotDiskRequestJson, SnapshotDiskResponseJson,
    SnapshotWorkspaceRequestJson, SnapshotWorkspaceResponseJson, SyncWorkspaceFromRequestJson,
    SyncWorkspaceFromResponseJson, SyncWorkspaceToRequestJson, SyncWorkspaceToResponseJson,
    UpdateNetworkRequestJson, UpdateNetworkResponseJson,
};

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Result, anyhow, bail};
use pumice_proto::v1::{
    ClosePtySessionRequest, ListPtySessionsRequest, NetworkConfig, PersistentDiskConfig,
    ProxyUpstreamTlsMode, ReloadSecretsRequest, SecretPlaceholderConfig,
    UpdateSandboxNetworkRequest, WorkspaceConfig,
};
use serde_json::Value;

use crate::commands::resolve_host_path_string;

pub(super) fn req_string(args: &Value, field: &str) -> Result<String> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("missing required string argument `{field}`"))
}

pub(super) fn opt_string(args: &Value, field: &str) -> Option<String> {
    args.get(field).and_then(Value::as_str).map(str::to_string)
}

pub(super) fn opt_string_strict(args: &Value, field: &str) -> Result<Option<String>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => bail!("argument `{field}` must be a string"),
    }
}

pub(super) fn opt_bool(args: &Value, field: &str, default: bool) -> Result<bool> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => bail!("argument `{field}` must be a boolean"),
    }
}

pub(super) fn req_string_vec(args: &Value, field: &str) -> Result<Vec<String>> {
    let arr = args
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("missing required array argument `{field}`"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| anyhow!("all entries in `{field}` must be strings"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

pub(super) fn opt_u32(args: &Value, field: &str) -> Result<Option<u32>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .ok_or_else(|| anyhow!("argument `{field}` must be a non-negative integer"))?;
            let val = u32::try_from(raw)
                .map_err(|_| anyhow!("argument `{field}` out of u32 range: {raw}"))?;
            Ok(Some(val))
        }
    }
}

pub(super) fn opt_u64(args: &Value, field: &str) -> Result<Option<u64>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let raw = v
                .as_u64()
                .ok_or_else(|| anyhow!("argument `{field}` must be a non-negative integer"))?;
            Ok(Some(raw))
        }
    }
}

pub(super) fn opt_string_map(args: &Value, field: &str) -> Result<HashMap<String, String>> {
    match args.get(field) {
        None | Some(Value::Null) => Ok(HashMap::new()),
        Some(Value::Object(map)) => {
            let mut out = HashMap::with_capacity(map.len());
            for (k, v) in map {
                let s = v
                    .as_str()
                    .ok_or_else(|| anyhow!("map `{field}` value for `{k}` must be a string"))?;
                out.insert(k.clone(), s.to_string());
            }
            Ok(out)
        }
        Some(_) => bail!("argument `{field}` must be an object"),
    }
}

pub(super) fn parse_secrets_list(
    raw_secrets: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<Vec<SecretPlaceholderConfig>> {
    let arr = raw_secrets
        .as_array()
        .ok_or_else(|| anyhow!("`secrets` must be an array"))?;
    let mut secrets = Vec::with_capacity(arr.len());
    let mut seen_names = HashSet::with_capacity(arr.len());
    for item in arr {
        if !item.is_object() {
            bail!("each entry in `secrets` must be an object");
        }
        validate_object_args(
            item,
            &[
                "name",
                "allowed_hosts",
                "host_env_var",
                "host_file_path",
                "placeholder",
                "inject_query",
                "inject_body",
            ],
        )?;
        let name = req_string(item, "name")?;
        if name.trim().is_empty() {
            bail!("secret placeholder `name` must not be empty");
        }
        if matches!(
            name.to_ascii_uppercase().as_str(),
            "HTTP_PROXY" | "HTTPS_PROXY" | "NO_PROXY"
        ) {
            bail!("secret placeholder `{name}` conflicts with reserved proxy env var");
        }
        if !seen_names.insert(name.clone()) {
            bail!("duplicate secret placeholder `{name}`");
        }
        if caller_env.is_some_and(|env| env.contains_key(&name)) {
            bail!(
                "env var `{name}` conflicts with declared secret placeholder `{name}`; remove it \
                 from env"
            );
        }
        let secret_hosts = req_string_vec(item, "allowed_hosts")?;
        if secret_hosts.is_empty() || secret_hosts.iter().any(|h| h.trim().is_empty()) {
            bail!("secret `{name}` must declare at least one non-empty `allowed_hosts` entry");
        }
        let host_env_var = opt_string_strict(item, "host_env_var")?.unwrap_or_default();
        let raw_file = opt_string_strict(item, "host_file_path")?.unwrap_or_default();
        let has_env = !host_env_var.trim().is_empty();
        let has_file = !raw_file.trim().is_empty();
        if (!host_env_var.is_empty() && !has_env) || (!raw_file.is_empty() && !has_file) {
            bail!("secret `{name}` `host_env_var` / `host_file_path` must not be whitespace");
        }
        if has_env == has_file {
            bail!("secret `{name}` must specify exactly one of `host_env_var` or `host_file_path`");
        }
        let host_file_path = if !has_file {
            String::new()
        } else {
            resolve_host_path_string(Path::new(&raw_file))?
        };
        let placeholder = opt_string_strict(item, "placeholder")?.unwrap_or_default();
        if !placeholder.is_empty() && placeholder.trim().is_empty() {
            bail!("secret `{name}` `placeholder` must not be whitespace-only");
        }
        let inject_query = opt_bool(item, "inject_query", false)?;
        let inject_body = opt_bool(item, "inject_body", false)?;
        secrets.push(SecretPlaceholderConfig {
            name,
            allowed_hosts: secret_hosts,
            host_env_var,
            host_file_path,
            placeholder,
            inject_query,
            inject_body,
        });
    }
    Ok(secrets)
}

fn parse_network_config_object(
    obj: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<NetworkConfig> {
    if !obj.is_object() {
        bail!("argument `network` must be an object");
    }
    validate_object_args(
        obj,
        &[
            "enabled",
            "allowed_hosts",
            "deny_connect",
            "upstream_tls_mode",
            "upstream_tls_hosts",
            "enable_mitm",
            "mitm_hosts",
            "mitm_ca_guest_path",
            "secrets",
        ],
    )?;

    let enabled = opt_bool(obj, "enabled", true)?;
    let allowed_hosts = match obj.get("allowed_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "allowed_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.allowed_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    let deny_connect = opt_bool(obj, "deny_connect", false)?;
    let upstream_tls_mode = match obj.get("upstream_tls_mode") {
        None | Some(Value::Null) => ProxyUpstreamTlsMode::Unspecified,
        Some(Value::String(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "none" | "unspecified" => ProxyUpstreamTlsMode::Unspecified,
            "all" | "all_allowlisted" => ProxyUpstreamTlsMode::AllAllowlisted,
            "matched" | "matched_hosts" => ProxyUpstreamTlsMode::MatchedHosts,
            other => bail!(
                "invalid `network.upstream_tls_mode` '{other}' (expected 'none', 'all', or \
                 'matched')"
            ),
        },
        Some(_) => bail!("`network.upstream_tls_mode` must be a string"),
    };
    let upstream_tls_hosts = match obj.get("upstream_tls_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "upstream_tls_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.upstream_tls_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    if !upstream_tls_hosts.is_empty() && upstream_tls_mode != ProxyUpstreamTlsMode::MatchedHosts {
        bail!("`network.upstream_tls_hosts` requires `network.upstream_tls_mode` = \"matched\"");
    }
    if upstream_tls_mode == ProxyUpstreamTlsMode::MatchedHosts && upstream_tls_hosts.is_empty() {
        bail!(
            "`network.upstream_tls_mode` = \"matched\" requires non-empty `network.upstream_tls_hosts`"
        );
    }

    let enable_mitm = opt_bool(obj, "enable_mitm", false)?;
    let mitm_hosts = match obj.get("mitm_hosts") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => {
            let hosts = req_string_vec(obj, "mitm_hosts")?;
            if hosts.iter().any(|h| h.trim().is_empty()) {
                bail!("`network.mitm_hosts` must not contain empty entries");
            }
            hosts
        }
    };
    let mitm_ca_guest_path = match obj.get("mitm_ca_guest_path") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(raw)) => {
            if raw.trim().is_empty() {
                bail!("`network.mitm_ca_guest_path` must not be empty");
            }
            raw.clone()
        }
        Some(_) => bail!("`network.mitm_ca_guest_path` must be a string"),
    };
    if !enable_mitm && !mitm_hosts.is_empty() {
        bail!("`network.mitm_hosts` requires `network.enable_mitm` = true");
    }
    if !enable_mitm && !mitm_ca_guest_path.is_empty() {
        bail!("`network.mitm_ca_guest_path` requires `network.enable_mitm` = true");
    }

    let secrets = match obj.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(raw_secrets) => parse_secrets_list(raw_secrets, caller_env)?,
    };

    if !enabled
        && (!allowed_hosts.is_empty()
            || !secrets.is_empty()
            || deny_connect
            || upstream_tls_mode != ProxyUpstreamTlsMode::Unspecified
            || !upstream_tls_hosts.is_empty()
            || enable_mitm
            || !mitm_hosts.is_empty()
            || !mitm_ca_guest_path.is_empty())
    {
        bail!(
            "`network.enabled` must be true when allowed_hosts, secrets, deny_connect, TLS, or \
             MITM options are set"
        );
    }

    if !enabled {
        return Ok(NetworkConfig {
            enabled: false,
            ..Default::default()
        });
    }

    Ok(NetworkConfig {
        enabled: true,
        allowed_hosts,
        secrets,
        deny_connect,
        upstream_tls_mode: upstream_tls_mode as i32,
        upstream_tls_hosts,
        enable_mitm,
        mitm_hosts,
        mitm_ca_guest_path,
    })
}

pub(super) fn parse_network_config(
    args: &Value,
    caller_env: Option<&HashMap<String, String>>,
) -> Result<Option<NetworkConfig>> {
    let Some(obj) = args.get("network") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    let cfg = parse_network_config_object(obj, caller_env)?;
    if !cfg.enabled {
        return Ok(None);
    }
    Ok(Some(cfg))
}

pub(super) fn parse_disk_config(args: &Value) -> Result<Option<PersistentDiskConfig>> {
    let Some(obj) = args.get("disk") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    if !obj.is_object() {
        bail!("argument `disk` must be an object");
    }
    let disk_id = req_string(obj, "disk_id")?;
    let trimmed_id = disk_id.trim();
    if trimmed_id.is_empty() || trimmed_id == "." || trimmed_id == ".." || trimmed_id.contains('/')
    {
        bail!("`disk.disk_id` must be a valid non-empty disk identifier");
    }
    let mount_path = match obj.get("mount_path") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.starts_with('/') {
                bail!("`disk.mount_path` must be an absolute path starting with '/'");
            }
            trimmed.to_string()
        }
        Some(_) => bail!("`disk.mount_path` must be a string"),
    };
    let read_only = match obj.get("read_only") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("`disk.read_only` must be a boolean"),
    };
    Ok(Some(PersistentDiskConfig {
        disk_id: trimmed_id.to_string(),
        mount_path,
        read_only,
        cache_key: String::new(),
    }))
}

pub(super) fn parse_workspace_config(args: &Value) -> Result<Option<WorkspaceConfig>> {
    let Some(obj) = args.get("workspace") else {
        return Ok(None);
    };
    if obj.is_null() {
        return Ok(None);
    }
    if !obj.is_object() {
        bail!("argument `workspace` must be an object");
    }
    let branch = opt_string(obj, "branch").unwrap_or_default();
    let raw_repo = opt_string(obj, "host_repo_path").unwrap_or_default();
    let has_branch = !branch.trim().is_empty();
    let has_repo = !raw_repo.trim().is_empty();
    if (!branch.is_empty() && !has_branch) || (!raw_repo.is_empty() && !has_repo) {
        bail!("`workspace.branch` and `workspace.host_repo_path` must not be whitespace");
    }
    if !has_branch && !has_repo {
        bail!("`workspace` requires at least one of `branch` or `host_repo_path`");
    }
    let host_repo_path = if !has_repo {
        String::new()
    } else {
        resolve_host_path_string(Path::new(&raw_repo))?
    };
    Ok(Some(WorkspaceConfig {
        host_repo_path,
        mount_path: opt_string(obj, "mount_path").unwrap_or_default(),
        read_only_anchor: obj
            .get("read_only_anchor")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        branch,
        git_repo: obj
            .get("git_repo")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }))
}

pub(super) fn validate_object_args(args: &Value, allowed_keys: &[&str]) -> Result<()> {
    let obj = args
        .as_object()
        .ok_or_else(|| anyhow!("tool arguments must be a JSON object"))?;
    for key in obj.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            bail!("unexpected argument `{key}`");
        }
    }
    Ok(())
}

fn validate_pty_session_id_arg(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        bail!("argument `session_id` must be 1..=64 bytes");
    }
    if id == "." || id == ".." {
        bail!("invalid `session_id` `{id}`");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!(
            "argument `session_id` `{id}` contains invalid characters; only ASCII letters, \
             digits, '-', '_', and '.' are allowed"
        );
    }
    Ok(())
}

pub(super) fn parse_pty_session_list_request(args: &Value) -> Result<ListPtySessionsRequest> {
    validate_object_args(args, &["sandbox_id"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    Ok(ListPtySessionsRequest { sandbox_id })
}

pub(super) fn parse_pty_session_close_request(args: &Value) -> Result<ClosePtySessionRequest> {
    validate_object_args(args, &["sandbox_id", "session_id", "signal"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let session_id = req_string(args, "session_id")?;
    validate_pty_session_id_arg(&session_id)?;
    let signal = match args.get("signal") {
        None | Some(Value::Null) => 0,
        Some(v) => {
            let raw = v
                .as_i64()
                .ok_or_else(|| anyhow!("argument `signal` must be a non-negative integer"))?;
            if raw < 0 {
                bail!("argument `signal` must be >= 0");
            }
            i32::try_from(raw).map_err(|_| anyhow!("argument `signal` out of i32 range: {raw}"))?
        }
    };
    Ok(ClosePtySessionRequest {
        sandbox_id,
        session_id,
        signal,
    })
}

pub(super) fn parse_update_sandbox_network_request(
    args: &Value,
) -> Result<UpdateSandboxNetworkRequest> {
    validate_object_args(args, &["sandbox_id", "network"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let network_val = args
        .get("network")
        .filter(|v| !v.is_null())
        .ok_or_else(|| anyhow!("missing required object argument `network`"))?;
    let network = parse_network_config_object(network_val, None)?;
    Ok(UpdateSandboxNetworkRequest {
        sandbox_id,
        network: Some(network),
    })
}

pub(super) fn parse_reload_secrets_request(args: &Value) -> Result<ReloadSecretsRequest> {
    validate_object_args(args, &["sandbox_id", "secrets"])?;
    let sandbox_id = req_string(args, "sandbox_id")?;
    if sandbox_id.trim().is_empty() {
        bail!("argument `sandbox_id` must not be empty");
    }
    let secrets = match args.get("secrets") {
        None | Some(Value::Null) => Vec::new(),
        Some(raw) => parse_secrets_list(raw, None)?,
    };
    Ok(ReloadSecretsRequest {
        sandbox_id,
        secrets,
    })
}

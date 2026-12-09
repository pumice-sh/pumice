use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use pumice_proto::v1::{
    CommandExit, CommandExitStatus, PersistentDiskConfig, SandboxState, SecretPlaceholderConfig,
};

use super::args::{CreateArgs, ForkArgs, SandboxExtensionArgs, UpstreamTlsModeArg};
use crate::exit_code_from_i32;
use crate::project_config::{LoadedProjectConfig, UpstreamTlsModeConfig};

fn extend_hosts_dedup(dst: &mut Vec<String>, extra: &[String]) {
    for host in extra {
        if !dst.contains(host) {
            dst.push(host.clone());
        }
    }
}

fn merge_kv_pairs(defaults: &BTreeMap<String, String>, cli: &mut Vec<(String, String)>) {
    if defaults.is_empty() {
        return;
    }
    let cli_keys: HashSet<&str> = cli.iter().map(|(k, _)| k.as_str()).collect();
    let mut merged: Vec<(String, String)> = defaults
        .iter()
        .filter(|(k, _)| !cli_keys.contains(k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    merged.append(cli);
    *cli = merged;
}

fn apply_project_config_to_extensions(
    ext: &mut SandboxExtensionArgs,
    loaded: &LoadedProjectConfig,
) {
    let net = &loaded.config.network;
    ext.network |= net.enabled;
    ext.deny_connect |= net.deny_connect;
    ext.enable_mitm |= net.enable_mitm;
    extend_hosts_dedup(&mut ext.allow_hosts, &net.allow_hosts);
    if ext.upstream_tls_mode.is_none() {
        ext.upstream_tls_mode = net.upstream_tls_mode.map(|mode| match mode {
            UpstreamTlsModeConfig::None => UpstreamTlsModeArg::None,
            UpstreamTlsModeConfig::All => UpstreamTlsModeArg::All,
            UpstreamTlsModeConfig::Matched => UpstreamTlsModeArg::Matched,
        });
    }
    if ext.upstream_tls_mode == Some(UpstreamTlsModeArg::Matched) {
        extend_hosts_dedup(&mut ext.upstream_tls_hosts, &net.upstream_tls_hosts);
    }
    if ext.enable_mitm {
        extend_hosts_dedup(&mut ext.mitm_hosts, &net.mitm_hosts);
        if ext.mitm_ca_guest_path.is_none() {
            ext.mitm_ca_guest_path = net.mitm_ca_guest_path.clone();
        }
    }

    let cli_secret_names: HashSet<String> = ext.secrets.iter().map(|s| s.name.clone()).collect();
    for secret in loaded.resolve_secret_configs() {
        if !cli_secret_names.contains(&secret.name) {
            ext.secrets.push(secret);
        }
    }

    if ext.mount.is_none() && ext.workspace_dir.is_none() && ext.workspace_branch.is_none() {
        if let Some(dir) = loaded.resolve_workspace_dir() {
            ext.workspace_dir = Some(dir);
        } else if let Some(ref branch) = loaded.config.workspace.branch {
            ext.workspace_branch = Some(branch.clone());
        }
        if ext.workspace_dir.is_some() || ext.workspace_branch.is_some() {
            if ext.workspace_mount.is_none() {
                ext.workspace_mount = loaded.config.workspace.mount_path.clone();
            }
            if !ext.workspace_git {
                ext.workspace_git = loaded.config.workspace.git.unwrap_or(false);
            }
        }
    }

    if ext.disk.is_none() && ext.cache.is_none() {
        ext.disk = loaded.resolve_disk_config();
    }
}

pub(super) fn merge_create_args_with_project(args: &mut CreateArgs, loaded: &LoadedProjectConfig) {
    let rt = &loaded.config.runtime;
    if args.vcpus.is_none() {
        args.vcpus = rt.vcpus;
    }
    if args.mem_mib.is_none() {
        args.mem_mib = rt.mem_mib;
    }
    if args.boot_timeout_ms.is_none() {
        args.boot_timeout_ms = rt.boot_timeout_ms;
    }
    if args.image.is_none() && args.assets_dir.is_none() {
        args.image = rt.image.clone();
    }
    merge_kv_pairs(&rt.env, &mut args.env);
    merge_kv_pairs(&rt.labels, &mut args.labels);
    apply_project_config_to_extensions(&mut args.extensions, loaded);
}

pub(super) fn merge_fork_args_with_project(
    args: &mut ForkArgs,
    loaded: Option<&LoadedProjectConfig>,
) -> Result<String> {
    if let Some(loaded) = loaded {
        merge_kv_pairs(&loaded.config.runtime.labels, &mut args.labels);
        apply_project_config_to_extensions(&mut args.extensions, loaded);
    }
    if let Some(cp) = args
        .checkpoint_id
        .take()
        .filter(|s| !s.is_empty())
        .or_else(|| loaded.and_then(|cfg| cfg.config.runtime.checkpoint.clone()))
    {
        return Ok(cp);
    }
    bail!(
        "missing <CHECKPOINT_ID>: pass a checkpoint ID argument or set `[runtime].checkpoint` in pumice.toml"
    )
}

/// Convert a guest `CommandExit` into the CLI process exit code.
pub fn map_command_exit_code(exit: &CommandExit) -> ExitCode {
    match CommandExitStatus::try_from(exit.status).unwrap_or(CommandExitStatus::Unspecified) {
        CommandExitStatus::Exited => exit_code_from_i32(exit.exit_code),
        CommandExitStatus::Signaled => {
            if exit.signal > 0 {
                exit_code_from_i32(128 + exit.signal)
            } else {
                ExitCode::FAILURE
            }
        }
        CommandExitStatus::Cancelled => ExitCode::from(130),
        CommandExitStatus::TimedOut => ExitCode::from(124),
        CommandExitStatus::SpawnError | CommandExitStatus::Unspecified => ExitCode::FAILURE,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CopyEndpoint {
    Local(PathBuf),
    Remote {
        sandbox_id: String,
        guest_path: String,
    },
}

pub(super) fn parse_copy_endpoint(raw: &str) -> CopyEndpoint {
    if raw.starts_with('/') || raw.starts_with("./") || raw.starts_with("../") {
        return CopyEndpoint::Local(PathBuf::from(raw));
    }
    if let Some((sandbox_id, guest_path)) = raw.split_once(':')
        && !sandbox_id.is_empty()
        && !sandbox_id.contains('/')
        && !guest_path.is_empty()
        && !Path::new(raw).exists()
    {
        return CopyEndpoint::Remote {
            sandbox_id: sandbox_id.to_string(),
            guest_path: guest_path.to_string(),
        };
    }
    CopyEndpoint::Local(PathBuf::from(raw))
}

/// Parse a zero-trust host-side secret placeholder specification:
/// `NAME=env:HOST_VAR@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`
/// or `NAME=file:/path/to/secret@HOST1[,HOST2...][;query][;body][;placeholder=TOKEN]`.
///
/// Raw inline secret literals are intentionally rejected so credentials never enter CLI argv.
pub fn parse_secret_placeholder_spec(raw: &str) -> Result<SecretPlaceholderConfig> {
    let Some((name, rhs)) = raw.split_once('=') else {
        bail!(
            "invalid --secret spec '{raw}': expected NAME=env:VAR@HOST1,HOST2 or \
             NAME=file:/path@HOST1,HOST2"
        );
    };
    let name = name.trim();
    if name.is_empty() {
        bail!("secret name cannot be empty in '{raw}'");
    }

    let Some((source_part, host_and_opts)) = rhs.rsplit_once('@') else {
        bail!(
            "invalid --secret spec '{raw}': missing '@HOST1[,HOST2...]' allowlist (secrets must \
             be scoped to explicit hosts)"
        );
    };

    let (host_env_var, host_file_path) = if let Some(var) = source_part.strip_prefix("env:") {
        let var = var.trim();
        if var.is_empty() {
            bail!("empty env var name in --secret spec '{raw}'");
        }
        (var.to_string(), String::new())
    } else if let Some(path) = source_part.strip_prefix("file:") {
        let path = path.trim();
        if path.is_empty() {
            bail!("empty file path in --secret spec '{raw}'");
        }
        (String::new(), path.to_string())
    } else {
        bail!(
            "invalid --secret source in '{raw}': must start with 'env:' or 'file:' (inline secret \
             literals are forbidden on the CLI)"
        );
    };

    let mut segments = host_and_opts.split(';');
    let hosts_raw = segments.next().unwrap_or("");
    let allowed_hosts: Vec<String> = hosts_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if allowed_hosts.is_empty() {
        bail!("--secret '{name}' must specify at least one host after '@'");
    }

    let mut inject_query = false;
    let mut inject_body = false;
    let mut placeholder = String::new();
    for opt in segments {
        let opt = opt.trim();
        if opt.is_empty() {
            continue;
        }
        if opt == "query" {
            inject_query = true;
        } else if opt == "body" {
            inject_body = true;
        } else if let Some(tok) = opt.strip_prefix("placeholder=") {
            if tok.trim().is_empty() {
                bail!("empty placeholder option in --secret '{name}'");
            }
            placeholder = tok.trim().to_string();
        } else {
            bail!("unknown --secret option '{opt}' (supported: query, body, placeholder=TOKEN)");
        }
    }

    Ok(SecretPlaceholderConfig {
        name: name.to_string(),
        allowed_hosts,
        host_env_var,
        host_file_path,
        placeholder,
        inject_query,
        inject_body,
    })
}

fn parse_mount_and_mode_tail(
    mut segments: std::str::Split<'_, char>,
    flag: &str,
    spec_usage: &str,
    raw: &str,
) -> Result<(String, bool)> {
    match (segments.next(), segments.next(), segments.next()) {
        (None, _, _) => Ok((String::new(), false)),
        (Some(seg1), None, _) => {
            let seg1 = seg1.trim();
            if seg1.is_empty() {
                bail!("invalid {flag} spec '{raw}': empty mount path after ':'");
            }
            if seg1 == "ro" {
                Ok((String::new(), true))
            } else if seg1 == "rw" {
                Ok((String::new(), false))
            } else {
                if seg1.contains('\0') {
                    bail!("invalid {flag} spec '{raw}': mount path cannot contain NUL bytes");
                }
                if !seg1.starts_with('/') {
                    bail!("invalid {flag} spec '{raw}': mount path '{seg1}' must start with '/'");
                }
                Ok((seg1.to_string(), false))
            }
        }
        (Some(seg1), Some(seg2), None) => {
            let mount = seg1.trim();
            let mode = seg2.trim();
            if mount.contains('\0') {
                bail!("invalid {flag} spec '{raw}': mount path cannot contain NUL bytes");
            }
            if !mount.is_empty() && !mount.starts_with('/') {
                bail!("invalid {flag} spec '{raw}': mount path '{mount}' must start with '/'");
            }
            let ro = match mode {
                "ro" => true,
                "rw" => false,
                other => bail!(
                    "invalid {flag} spec '{raw}': unknown mode '{other}' (expected 'ro' or 'rw')"
                ),
            };
            Ok((mount.to_string(), ro))
        }
        (Some(_), Some(_), Some(_)) => {
            bail!("invalid {flag} spec '{raw}': expected {spec_usage}");
        }
    }
}

pub(super) fn parse_disk_spec(raw: &str) -> Result<PersistentDiskConfig> {
    let mut segments = raw.split(':');
    let disk_id = segments.next().unwrap_or("").trim();
    if disk_id.is_empty() || disk_id == "." || disk_id == ".." || disk_id.contains('/') {
        bail!("invalid --disk spec '{raw}': invalid disk ID");
    }
    let (mount_path, read_only) =
        parse_mount_and_mode_tail(segments, "--disk", "<ID>[:<MOUNT_PATH>[:ro]]", raw)?;

    Ok(PersistentDiskConfig {
        disk_id: disk_id.to_string(),
        mount_path,
        read_only,
        cache_key: String::new(),
    })
}

pub(super) fn parse_cache_spec(raw: &str) -> Result<PersistentDiskConfig> {
    let mut segments = raw.split(':');
    let cache_key = segments.next().unwrap_or("").trim();
    if cache_key.is_empty()
        || cache_key == "."
        || cache_key == ".."
        || cache_key.contains('/')
        || cache_key.chars().any(char::is_whitespace)
    {
        bail!("invalid --cache spec '{raw}': invalid cache key");
    }
    let (mount_path, read_only) =
        parse_mount_and_mode_tail(segments, "--cache", "<KEY>[:<MOUNT_PATH>[:ro]]", raw)?;

    Ok(PersistentDiskConfig {
        disk_id: String::new(),
        mount_path,
        read_only,
        cache_key: cache_key.to_string(),
    })
}

fn validate_guest_mount_path(raw: &str, spec: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.contains('\0') {
        bail!("invalid --mount spec '{spec}': guest mount path cannot contain NUL bytes");
    }
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        bail!("invalid --mount spec '{spec}': guest mount path '{trimmed}' must start with '/'");
    }
    if Path::new(trimmed)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("invalid --mount spec '{spec}': guest mount path cannot contain '..'");
    }
    Ok(trimmed.to_string())
}

pub(super) fn parse_mount_spec(raw: &str) -> Result<(PathBuf, Option<String>)> {
    let mut segments = raw.split(':');
    let host_raw = segments.next().unwrap_or("").trim();
    if host_raw.is_empty() {
        bail!("invalid --mount spec '{raw}': empty host path");
    }
    if host_raw.contains('\0') {
        bail!("invalid --mount spec '{raw}': host path cannot contain NUL bytes");
    }
    let host_path = PathBuf::from(host_raw);

    let guest_path = match (segments.next(), segments.next(), segments.next()) {
        (None, _, _) => None,
        (Some(seg1), None, _) => {
            let trimmed = seg1.trim();
            if trimmed.is_empty() {
                bail!("invalid --mount spec '{raw}': empty guest path after ':'");
            }
            if trimmed == "rw" {
                None
            } else if trimmed == "ro" {
                bail!(
                    "CAS workspace mounts are isolated writable snapshots; for a read-only mount attach a disk with --disk <ID>:<PATH>:ro"
                );
            } else {
                Some(validate_guest_mount_path(trimmed, raw)?)
            }
        }
        (Some(seg1), Some(seg2), None) => {
            let guest = validate_guest_mount_path(seg1, raw)?;
            match seg2.trim() {
                "rw" => Some(guest),
                "ro" => bail!(
                    "CAS workspace mounts are isolated writable snapshots; for a read-only mount attach a disk with --disk <ID>:<PATH>:ro"
                ),
                other => {
                    bail!("invalid --mount spec '{raw}': unknown mode '{other}' (expected 'rw')")
                }
            }
        }
        (Some(_), Some(_), Some(_)) => {
            bail!("invalid --mount spec '{raw}': expected <HOST_DIR>[:<GUEST_DIR>[:rw]]");
        }
    };

    Ok((host_path, guest_path))
}

pub(super) fn parse_sandbox_state(raw: &str) -> Result<SandboxState> {
    match raw.to_ascii_uppercase().as_str() {
        "STARTING" => Ok(SandboxState::Starting),
        "READY" => Ok(SandboxState::Ready),
        "RUNNING" => Ok(SandboxState::Running),
        "CHECKPOINTING" => Ok(SandboxState::Checkpointing),
        "ROLLING_BACK" => Ok(SandboxState::RollingBack),
        "STOPPING" => Ok(SandboxState::Stopping),
        "STOPPED" => Ok(SandboxState::Stopped),
        "FAILED" => Ok(SandboxState::Failed),
        other => bail!("unknown sandbox state '{other}'"),
    }
}

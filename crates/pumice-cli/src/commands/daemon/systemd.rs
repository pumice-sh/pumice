//! `systemd --user` unit rendering, escaping, validation, and `systemctl` helpers.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

use super::RootfsFsMode;

/// Installed `systemd --user` unit filename.
pub const SYSTEMD_UNIT_NAME: &str = "pumiced.service";

/// Environment variable consumed by `pumiced` for strict persistent-disk checkpointing.
pub(super) const ENV_STRICT_DISK_CHECKPOINT: &str = "PUMICE_STRICT_DISK_CHECKPOINT";

#[derive(Debug, Clone)]
pub(super) struct SystemdUnitConfig {
    pub(super) pumiced_bin: PathBuf,
    pub(super) socket_path: PathBuf,
    pub(super) assets_dir: Option<PathBuf>,
    pub(super) state_dir: Option<PathBuf>,
    pub(super) vmm_bin: Option<PathBuf>,
    pub(super) metrics_addr: Option<SocketAddr>,
    pub(super) http_addr: Option<SocketAddr>,
    pub(super) http_auth_token_file: Option<PathBuf>,
    pub(super) rootfs_fs: Option<RootfsFsMode>,
    pub(super) warm_create: bool,
    pub(super) strict_disk_checkpoint: bool,
    pub(super) hub_tunnel_url: Option<String>,
    pub(super) hub_host_id: Option<String>,
    pub(super) hub_ca_cert: Option<PathBuf>,
    pub(super) hub_env_file: Option<PathBuf>,
}

#[derive(Debug)]
enum SystemctlOutcome {
    Ok,
    UnitNotFound(String),
    BusUnavailable(String),
    Failed { code: Option<i32>, stderr: String },
}

pub(super) fn validate_loopback_addr(addr: SocketAddr, flag: &str) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("{flag} must be loopback-bound (127.0.0.1 or ::1), got {addr}");
    }
    Ok(())
}

pub(super) fn validate_http_auth_token_file(path: &Path) -> Result<()> {
    let meta = fs::metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "--http-auth-token-file does not exist at {} \
                 (create a chmod 0600 file containing `PUMICE_HTTP_AUTH_TOKEN=<token>`)",
                path.display()
            )
        } else {
            anyhow::anyhow!(
                "failed to inspect --http-auth-token-file {}: {err}",
                path.display()
            )
        }
    })?;
    if !meta.is_file() {
        bail!(
            "--http-auth-token-file {} must be a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "--http-auth-token-file {} has overly permissive permissions {:04o}; \
                 group and other permissions must be unset (run `chmod 600 {}`)",
                path.display(),
                mode,
                path.display()
            );
        }
    }
    Ok(())
}

pub(super) fn resolve_unit_dir(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return resolve_absolute_path(dir, "--unit-dir");
    }
    if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME")
        && !xdg_config.is_empty()
    {
        validate_systemd_str(&xdg_config, "XDG_CONFIG_HOME")?;
        return resolve_absolute_path(
            &PathBuf::from(xdg_config).join("systemd").join("user"),
            "XDG_CONFIG_HOME",
        );
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        validate_systemd_str(&home, "HOME")?;
        return resolve_absolute_path(
            &PathBuf::from(home)
                .join(".config")
                .join("systemd")
                .join("user"),
            "HOME",
        );
    }
    bail!(
        "could not determine systemd user unit directory (set --unit-dir, XDG_CONFIG_HOME, or HOME)"
    )
}

pub(super) fn resolve_opt_path(path: Option<&Path>, label: &str) -> Result<Option<PathBuf>> {
    path.map(|p| resolve_absolute_path(p, label)).transpose()
}

pub(super) fn resolve_absolute_path(path: &Path, label: &str) -> Result<PathBuf> {
    if path.as_os_str().is_empty() {
        bail!("{label} cannot be empty");
    }
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} contains non-UTF-8 bytes"))?;
    validate_systemd_str(raw, label)?;
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = env::current_dir().context("failed to determine current working directory")?;
    let abs = cwd.join(path);
    let abs_str = abs
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} resolved to non-UTF-8 path"))?;
    validate_systemd_str(abs_str, label)?;
    Ok(abs)
}

fn validate_systemd_str(value: &str, label: &str) -> Result<()> {
    if value.is_empty() {
        bail!("{label} cannot be empty");
    }
    if let Some(ch) = value.chars().find(|c| c.is_control()) {
        bail!(
            "{label} contains forbidden control character {:?} (U+{:04X}); rejecting to prevent systemd unit directive injection",
            ch,
            ch as u32
        );
    }
    Ok(())
}

fn path_to_validated_str<'a>(path: &'a Path, label: &str) -> Result<&'a str> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{label} contains non-UTF-8 bytes"))?;
    validate_systemd_str(s, label)?;
    Ok(s)
}

const fn is_safe_systemd_bare_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | ',')
}

/// Escape the executable path (first token) for a systemd `ExecStart=` command line.
pub(super) fn escape_systemd_exec_path(path: &str, label: &str) -> Result<String> {
    validate_systemd_str(path, label)?;
    if !path.starts_with('/') {
        bail!("{label} must be an absolute path for systemd ExecStart=: {path}");
    }
    if let Some(bad) = path.chars().find(|c| matches!(c, '\\' | '"' | '\'')) {
        bail!(
            "{label} contains character {bad:?} forbidden in systemd ExecStart= executable paths"
        );
    }
    if path.chars().all(is_safe_systemd_bare_char) {
        return Ok(path.to_string());
    }
    let mut quoted = String::with_capacity(path.len() + 4);
    quoted.push('"');
    for ch in path.chars() {
        if ch == '%' {
            quoted.push_str("%%");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('"');
    Ok(quoted)
}

fn push_systemd_quoted_body(buf: &mut String, text: &str, escape_dollar: bool) {
    for ch in text.chars() {
        match ch {
            '\\' => buf.push_str("\\\\"),
            '"' => buf.push_str("\\\""),
            '%' => buf.push_str("%%"),
            '$' if escape_dollar => buf.push_str("$$"),
            _ => buf.push(ch),
        }
    }
}

/// Escape an argument for a systemd `ExecStart=` command line.
pub(super) fn escape_systemd_exec_arg(arg: &str, label: &str) -> Result<String> {
    validate_systemd_str(arg, label)?;
    if arg.chars().all(is_safe_systemd_bare_char) {
        return Ok(arg.to_string());
    }
    let mut quoted = String::with_capacity(arg.len() + 4);
    quoted.push('"');
    push_systemd_quoted_body(&mut quoted, arg, true);
    quoted.push('"');
    Ok(quoted)
}

/// Escape a `KEY=VALUE` assignment for a systemd `Environment=` directive.
pub(super) fn escape_systemd_env_assignment(key: &str, value: &str) -> Result<String> {
    validate_systemd_str(key, "environment variable name")?;
    if !key.chars().enumerate().all(|(idx, c)| {
        (idx == 0 && (c.is_ascii_alphabetic() || c == '_'))
            || (idx > 0 && (c.is_ascii_alphanumeric() || c == '_'))
    }) {
        bail!("invalid systemd Environment variable name: {key:?}");
    }
    validate_systemd_str(value, key)?;
    if value.chars().all(is_safe_systemd_bare_char) {
        return Ok(format!("{key}={value}"));
    }
    let mut quoted = String::with_capacity(key.len() + value.len() + 5);
    quoted.push('"');
    quoted.push_str(key);
    quoted.push('=');
    push_systemd_quoted_body(&mut quoted, value, false);
    quoted.push('"');
    Ok(quoted)
}

/// Escape an absolute path for a systemd `EnvironmentFile=` directive.
///
/// Per `systemd.exec(5)`, `EnvironmentFile=` takes a literal path (without double quotes),
/// expands `%` specifiers (`%%` escapes `%`), treats trailing `\` as a line continuation,
/// and strips trailing whitespace.
pub(super) fn escape_systemd_env_file_path(path: &str, label: &str) -> Result<String> {
    validate_systemd_str(path, label)?;
    if !path.starts_with('/') {
        bail!("{label} must be an absolute path for systemd EnvironmentFile=: {path}");
    }
    if path.ends_with('\\') || path.trim_end() != path {
        bail!("{label} cannot end with backslash or whitespace in systemd EnvironmentFile=");
    }
    Ok(path.replace('%', "%%"))
}

fn push_path_arg(exec_parts: &mut Vec<String>, flag: &str, path: Option<&Path>) -> Result<()> {
    if let Some(p) = path {
        exec_parts.push(flag.to_string());
        exec_parts.push(escape_systemd_exec_arg(
            path_to_validated_str(p, flag)?,
            flag,
        )?);
    }
    Ok(())
}

fn push_addr_arg(exec_parts: &mut Vec<String>, flag: &str, addr: Option<SocketAddr>) -> Result<()> {
    if let Some(a) = addr {
        exec_parts.push(flag.to_string());
        exec_parts.push(escape_systemd_exec_arg(&a.to_string(), flag)?);
    }
    Ok(())
}

pub(super) fn render_systemd_unit(config: &SystemdUnitConfig) -> Result<String> {
    if let Some(addr) = config.metrics_addr {
        validate_loopback_addr(addr, "--metrics-addr")?;
    }
    if let Some(addr) = config.http_addr {
        validate_loopback_addr(addr, "--http-addr")?;
    }

    if (config.hub_host_id.is_some() || config.hub_ca_cert.is_some())
        && config.hub_tunnel_url.is_none()
    {
        bail!("--hub-host-id and --hub-ca-cert require --hub-tunnel-url");
    }
    if let Some(ref raw_url) = config.hub_tunnel_url {
        let trimmed = raw_url.trim();
        validate_systemd_str(trimmed, "--hub-tunnel-url")?;
        if trimmed != raw_url
            || trimmed.chars().any(char::is_whitespace)
            || !(trimmed.starts_with("https://")
                || trimmed.starts_with("http://")
                || trimmed.starts_with("wss://")
                || trimmed.starts_with("ws://"))
        {
            bail!("--hub-tunnel-url must be a valid http(s):// or ws(s):// URL without whitespace");
        }
    }

    let mut exec_parts = Vec::with_capacity(22);
    exec_parts.push(escape_systemd_exec_path(
        path_to_validated_str(&config.pumiced_bin, "--pumiced-bin")?,
        "--pumiced-bin",
    )?);
    push_path_arg(&mut exec_parts, "--socket", Some(&config.socket_path))?;
    push_path_arg(
        &mut exec_parts,
        "--assets-dir",
        config.assets_dir.as_deref(),
    )?;
    push_path_arg(&mut exec_parts, "--state-dir", config.state_dir.as_deref())?;
    push_path_arg(&mut exec_parts, "--vmm-bin", config.vmm_bin.as_deref())?;
    push_addr_arg(&mut exec_parts, "--metrics-addr", config.metrics_addr)?;
    push_addr_arg(&mut exec_parts, "--http-addr", config.http_addr)?;
    if let Some(rootfs_fs) = config.rootfs_fs {
        exec_parts.push("--rootfs-fs".to_string());
        exec_parts.push(rootfs_fs.as_str().to_string());
    }
    if config.warm_create {
        exec_parts.push("--warm-create".to_string());
    }
    if let Some(ref url) = config.hub_tunnel_url {
        exec_parts.push("--hub-tunnel-url".to_string());
        exec_parts.push(escape_systemd_exec_arg(url, "--hub-tunnel-url")?);
    }
    if let Some(ref host_id) = config.hub_host_id {
        let trimmed = host_id.trim();
        validate_systemd_str(trimmed, "--hub-host-id")?;
        if trimmed != host_id || trimmed.chars().any(char::is_whitespace) {
            bail!("--hub-host-id must not contain leading, trailing, or internal whitespace");
        }
        exec_parts.push("--hub-host-id".to_string());
        exec_parts.push(escape_systemd_exec_arg(trimmed, "--hub-host-id")?);
    }
    push_path_arg(
        &mut exec_parts,
        "--hub-ca-cert",
        config.hub_ca_cert.as_deref(),
    )?;

    let mut unit = String::new();
    let _ = writeln!(unit, "[Unit]");
    let _ = writeln!(unit, "Description=Pumice local microVM sandbox daemon");
    let _ = writeln!(unit);
    let _ = writeln!(unit, "[Service]");
    let _ = writeln!(unit, "Type=simple");
    let _ = writeln!(unit, "ExecStart={}", exec_parts.join(" "));
    if let Some(ref token_file) = config.http_auth_token_file {
        let escaped = escape_systemd_env_file_path(
            path_to_validated_str(token_file, "--http-auth-token-file")?,
            "--http-auth-token-file",
        )?;
        let _ = writeln!(unit, "EnvironmentFile={escaped}");
    }
    if let Some(ref hub_env) = config.hub_env_file {
        let escaped = escape_systemd_env_file_path(
            path_to_validated_str(hub_env, "--hub-env-file")?,
            "--hub-env-file",
        )?;
        let _ = writeln!(unit, "EnvironmentFile={escaped}");
    }
    if config.strict_disk_checkpoint {
        let env_line = escape_systemd_env_assignment(ENV_STRICT_DISK_CHECKPOINT, "1")?;
        let _ = writeln!(unit, "Environment={env_line}");
    }
    unit.push_str(
        "Delegate=yes\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         TimeoutStopSec=30\n\
         NoNewPrivileges=yes\n\
         RestrictSUIDSGID=yes\n\
         RestrictRealtime=yes\n\
         LockPersonality=yes\n\
         LimitNOFILE=65536\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
    );
    Ok(unit)
}

pub(super) async fn disable_unit_if_present(unit_name: &str) -> Result<bool> {
    match invoke_systemctl_user(&["disable", "--now", unit_name]).await? {
        SystemctlOutcome::Ok => Ok(true),
        SystemctlOutcome::UnitNotFound(_) => Ok(false),
        SystemctlOutcome::BusUnavailable(detail) => bail!(
            "{}",
            format_bus_unavailable_error(
                &format!("disable --now {unit_name}"),
                &detail,
                "--no-reload"
            )
        ),
        SystemctlOutcome::Failed { code, stderr } => bail!(
            "`systemctl --user disable --now {unit_name}` failed (exit {code:?}): {stderr} \
             (pass --no-reload to remove the unit file without calling systemctl)"
        ),
    }
}

pub(super) async fn run_systemctl_required(args: &[&str], context_note: &str) -> Result<()> {
    let cmd_str = args.join(" ");
    match invoke_systemctl_user(args).await? {
        SystemctlOutcome::Ok => Ok(()),
        SystemctlOutcome::BusUnavailable(detail) => bail!(
            "{} ({context_note})",
            format_bus_unavailable_error(&cmd_str, &detail, "--no-enable")
        ),
        SystemctlOutcome::UnitNotFound(detail)
        | SystemctlOutcome::Failed { stderr: detail, .. } => {
            bail!("`systemctl --user {cmd_str}` failed: {detail} ({context_note})")
        }
    }
}

async fn invoke_systemctl_user(args: &[&str]) -> Result<SystemctlOutcome> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "failed to execute `systemctl --user {}`: `systemctl` binary not found in PATH \
                     (pass --no-enable / --no-reload to skip systemctl)",
                    args.join(" ")
                )
            } else {
                anyhow::anyhow!(
                    "failed to execute `systemctl --user {}`: {err}",
                    args.join(" ")
                )
            }
        })?;
    if output.status.success() {
        return Ok(SystemctlOutcome::Ok);
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let combined = if stderr.is_empty() { stdout } else { stderr };
    if is_systemd_bus_unavailable(&combined) {
        return Ok(SystemctlOutcome::BusUnavailable(combined));
    }
    if is_systemd_unit_missing(&combined) {
        return Ok(SystemctlOutcome::UnitNotFound(combined));
    }
    Ok(SystemctlOutcome::Failed {
        code: output.status.code(),
        stderr: combined,
    })
}

fn is_systemd_bus_unavailable(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("failed to connect to bus")
        || lower.contains("failed to connect to user scope bus")
        || lower.contains("no medium found")
        || lower.contains("not been booted with systemd")
        || lower.contains("dbus_session_bus_address")
}

fn is_systemd_unit_missing(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("does not exist")
        || lower.contains("not loaded")
        || lower.contains("not-found")
        || lower.contains("no such file or directory")
}

fn format_bus_unavailable_error(cmd: &str, detail: &str, skip_flag: &str) -> String {
    format!(
        "systemd user bus is unavailable while running `systemctl --user {cmd}`: {detail}\n\
         hint: ensure `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` point to an active systemd --user session \
         (or enable lingering with `loginctl enable-linger $USER`), or pass `{skip_flag}` to skip systemctl"
    )
}

//! Local remote profile store (`$PUMICE_CONFIG`, `$XDG_CONFIG_HOME/pumice/config.json`,
//! or `$HOME/.config/pumice/config.json`).

use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::builder::{OsStringValueParser, TypedValueParser};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::remote_http::{normalize_bearer_token, validate_remote_url};

/// Current schema version for `pumice` remote profile config files.
pub const PROFILE_CONFIG_VERSION: u32 = 1;

/// Actionable setup hint emitted when a remote-only command is invoked without a URL or active profile.
pub const REMOTE_SETUP_HINT: &str =
    "Run: pumice remote add home --url https://... --token ... --use";

/// Actionable setup hint emitted when a `pumice fleet` command lacks a hub URL or active hub profile.
pub const HUB_SETUP_HINT: &str =
    "Run: pumice fleet profile add prod --url https://... --token ... --use";

fn default_config_version() -> u32 {
    PROFILE_CONFIG_VERSION
}

/// On-disk JSON store for named remote `pumiced` gateway profiles and `pumice-hub` profiles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileConfig {
    #[serde(default = "default_config_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, RemoteProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_hub_profile: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hub_profiles: BTreeMap<String, RemoteProfile>,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            version: PROFILE_CONFIG_VERSION,
            active_profile: None,
            profiles: BTreeMap::new(),
            active_hub_profile: None,
            hub_profiles: BTreeMap::new(),
        }
    }
}

/// Stored connection parameters for a single named remote `pumiced` gateway.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteProfile {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
}

impl fmt::Debug for RemoteProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteProfile")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert", &self.ca_cert)
            .finish()
    }
}

/// Resolved remote connection parameters merged from CLI overrides, env vars, and a stored profile.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedRemoteConnection {
    pub url: String,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub profile_name: Option<String>,
}

impl fmt::Debug for ResolvedRemoteConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedRemoteConnection")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("ca_cert", &self.ca_cert)
            .field("profile_name", &self.profile_name)
            .finish()
    }
}

/// Resolve the local profile configuration file path:
/// `PUMICE_CONFIG` -> `$XDG_CONFIG_HOME/pumice/config.json` -> `$HOME/.config/pumice/config.json`.
///
/// # Errors
/// Returns an error if none of `PUMICE_CONFIG`, `XDG_CONFIG_HOME`, or `HOME` are set and non-empty.
pub fn resolve_config_path() -> Result<PathBuf> {
    if let Ok(path) = env::var("PUMICE_CONFIG")
        && !path.is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME")
        && !xdg_config.is_empty()
    {
        return Ok(PathBuf::from(xdg_config).join("pumice").join("config.json"));
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("pumice")
            .join("config.json"));
    }
    bail!("cannot determine pumice config path: set PUMICE_CONFIG, XDG_CONFIG_HOME, or HOME");
}

/// Validate a remote profile name (`[a-zA-Z0-9._-]`, non-empty, no `/` or `..`).
///
/// # Errors
/// Returns an error if `name` is empty, `.`, contains `..`, contains path separators, or uses
/// characters outside `[a-zA-Z0-9._-]`.
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("profile name must not be empty");
    }
    if name == "." || name.contains("..") {
        bail!("invalid profile name `{name}`: `.` and `..` are not allowed");
    }
    if name.contains('/') || name.contains('\\') {
        bail!("invalid profile name `{name}`: path separators are not allowed");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!(
            "invalid profile name `{name}`: only ASCII letters, digits, `.`, `_`, and `-` are allowed"
        );
    }
    Ok(())
}

/// Clap value parser for `--ca-cert` that defers empty-string handling to
/// [`ignore_empty_env_path`] so `PUMICE_CA_CERT=""` behaves as unset instead of failing parsing.
#[must_use]
pub fn ca_cert_value_parser() -> impl TypedValueParser<Value = PathBuf> {
    OsStringValueParser::new().map(PathBuf::from)
}

/// Treat an empty string as unset when it comes from an empty environment variable (`VAR=""`),
/// while preserving an explicit empty CLI argument (`--flag ""`) so validation rejects it.
#[must_use]
pub fn ignore_empty_env_str(val: Option<String>, env_var: &str) -> Option<String> {
    match val {
        Some(ref s) if s.is_empty() && env::var_os(env_var).is_some_and(|v| v.is_empty()) => None,
        other => other,
    }
}

/// Treat an empty path as unset when it comes from an empty environment variable (`VAR=""`),
/// while preserving an explicit empty CLI argument (`--ca-cert ""`) so validation rejects it.
#[must_use]
pub fn ignore_empty_env_path(val: Option<PathBuf>, env_var: &str) -> Option<PathBuf> {
    match val {
        Some(ref p)
            if p.as_os_str().is_empty() && env::var_os(env_var).is_some_and(|v| v.is_empty()) =>
        {
            None
        }
        other => other,
    }
}

fn validate_ca_cert_path(ca_cert: Option<PathBuf>) -> Result<Option<PathBuf>> {
    match ca_cert {
        Some(path)
            if path.as_os_str().is_empty()
                || path.to_str().is_some_and(|s| s.trim().is_empty()) =>
        {
            bail!("--ca-cert path must not be empty");
        }
        other => Ok(other),
    }
}

impl ProfileConfig {
    /// Load profile config from the resolved config path, returning [`ProfileConfig::default`] if
    /// the file does not yet exist.
    ///
    /// # Errors
    /// Returns an error if the path cannot be resolved, read, or parsed as JSON.
    pub fn load_or_default() -> Result<Self> {
        let path = resolve_config_path()?;
        Self::load_or_default_from_path(&path)
    }

    /// Load profile config from `path`, returning [`ProfileConfig::default`] if `path` does not
    /// exist.
    ///
    /// # Errors
    /// Returns an error if `path` exists but cannot be read or parsed as JSON.
    pub fn load_or_default_from_path(path: &Path) -> Result<Self> {
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to read pumice config `{}`", path.display()));
            }
        };
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse pumice config `{}`", path.display()))?;
        Ok(cfg)
    }

    /// Save profile config atomically (temp file + rename) to the resolved config path with `0o600`
    /// file permissions and `0o700` parent directory permissions on Unix.
    ///
    /// # Errors
    /// Returns an error if the path cannot be resolved, directory creation/chmod fails, or atomic
    /// write fails.
    pub fn save(&self) -> Result<PathBuf> {
        let path = resolve_config_path()?;
        self.save_to_path(&path)?;
        Ok(path)
    }

    /// Save profile config atomically (temp file + rename) to `path` with `0o600` file permissions
    /// and `0o700` parent directory permissions on Unix.
    ///
    /// # Errors
    /// Returns an error if directory creation/chmod, serialization, or atomic persist fails.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;

        let mut json_bytes =
            serde_json::to_vec_pretty(self).context("failed to serialize pumice profile config")?;
        json_bytes.push(b'\n');

        let mut tmp = NamedTempFile::new_in(parent).with_context(|| {
            format!(
                "failed to create temporary config file in `{}`",
                parent.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .context("failed to set 0600 permissions on temporary config file")?;
        }
        tmp.write_all(&json_bytes)
            .context("failed to write temporary config file")?;
        tmp.as_file()
            .sync_all()
            .context("failed to sync temporary config file")?;
        tmp.persist(path).map_err(|err| {
            anyhow::anyhow!(
                "failed to persist config file `{}`: {}",
                path.display(),
                err.error
            )
        })?;
        Ok(())
    }

    /// Insert or update a validated remote profile and optionally mark it active.
    ///
    /// # Errors
    /// Returns an error if `name`, `url`, or `token` are invalid, or if resolving a relative
    /// `ca_cert` path fails.
    pub fn upsert_profile(
        &mut self,
        name: &str,
        url: &str,
        token: Option<String>,
        ca_cert: Option<PathBuf>,
        set_active: bool,
    ) -> Result<()> {
        self.upsert_for_kind(ProfileKind::Remote, name, url, token, ca_cert, set_active)
    }

    /// Set the active remote profile to an existing profile `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.profiles`.
    pub fn set_active(&mut self, name: &str) -> Result<()> {
        self.set_active_for_kind(ProfileKind::Remote, name)
    }

    /// Remove a remote profile `name`, clearing `active_profile` if it pointed to `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.profiles`.
    pub fn remove_profile(&mut self, name: &str) -> Result<bool> {
        self.remove_for_kind(ProfileKind::Remote, name)
    }

    /// Insert or update a validated `pumice-hub` profile and optionally mark it active.
    ///
    /// # Errors
    /// Returns an error if `name`, `url`, or `token` are invalid, or if resolving a relative
    /// `ca_cert` path fails.
    pub fn upsert_hub_profile(
        &mut self,
        name: &str,
        url: &str,
        token: Option<String>,
        ca_cert: Option<PathBuf>,
        set_active: bool,
    ) -> Result<()> {
        self.upsert_for_kind(ProfileKind::Hub, name, url, token, ca_cert, set_active)
    }

    /// Set the active `pumice-hub` profile to an existing profile `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.hub_profiles`.
    pub fn set_active_hub(&mut self, name: &str) -> Result<()> {
        self.set_active_for_kind(ProfileKind::Hub, name)
    }

    /// Remove a `pumice-hub` profile `name`, clearing `active_hub_profile` if it pointed to `name`.
    ///
    /// # Errors
    /// Returns an error if `name` is invalid or does not exist in `self.hub_profiles`.
    pub fn remove_hub_profile(&mut self, name: &str) -> Result<bool> {
        self.remove_for_kind(ProfileKind::Hub, name)
    }

    pub(crate) fn upsert_for_kind(
        &mut self,
        kind: ProfileKind,
        name: &str,
        url: &str,
        token: Option<String>,
        ca_cert: Option<PathBuf>,
        set_active: bool,
    ) -> Result<()> {
        let (active, profiles) = kind.select_mut(self);
        upsert_named_profile(profiles, active, name, url, token, ca_cert, set_active)
    }

    pub(crate) fn set_active_for_kind(&mut self, kind: ProfileKind, name: &str) -> Result<()> {
        let (active, profiles) = kind.select_mut(self);
        set_active_named(profiles, active, kind.label(), kind.list_command(), name)
    }

    pub(crate) fn remove_for_kind(&mut self, kind: ProfileKind, name: &str) -> Result<bool> {
        let (active, profiles) = kind.select_mut(self);
        remove_named_profile(profiles, active, kind.label(), name)
    }
}

fn upsert_named_profile(
    profiles: &mut BTreeMap<String, RemoteProfile>,
    active: &mut Option<String>,
    name: &str,
    url: &str,
    token: Option<String>,
    ca_cert: Option<PathBuf>,
    set_active: bool,
) -> Result<()> {
    validate_profile_name(name)?;
    let trimmed_url = url.trim().to_owned();
    validate_remote_url(&trimmed_url)?;
    let normalized_token = normalize_bearer_token(token)?;
    let validated_ca = validate_ca_cert_path(ca_cert)?;
    let resolved_ca = match validated_ca {
        Some(path) if path.is_relative() => {
            let cwd = env::current_dir()
                .context("failed to determine current working directory for --ca-cert")?;
            Some(cwd.join(path))
        }
        other => other,
    };

    profiles.insert(
        name.to_owned(),
        RemoteProfile {
            url: trimmed_url,
            token: normalized_token,
            ca_cert: resolved_ca,
        },
    );
    if set_active {
        *active = Some(name.to_owned());
    }
    Ok(())
}

fn set_active_named(
    profiles: &BTreeMap<String, RemoteProfile>,
    active: &mut Option<String>,
    kind: &str,
    ls_cmd: &str,
    name: &str,
) -> Result<()> {
    validate_profile_name(name)?;
    if !profiles.contains_key(name) {
        bail!("{kind} profile `{name}` not found (run `{ls_cmd}` to inspect configured profiles)");
    }
    *active = Some(name.to_owned());
    Ok(())
}

fn remove_named_profile(
    profiles: &mut BTreeMap<String, RemoteProfile>,
    active: &mut Option<String>,
    kind: &str,
    name: &str,
) -> Result<bool> {
    validate_profile_name(name)?;
    if profiles.remove(name).is_none() {
        bail!("{kind} profile `{name}` not found");
    }
    let was_active = active.as_deref() == Some(name);
    if was_active {
        *active = None;
    }
    Ok(was_active)
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() || dir == Path::new(".") {
        return Ok(());
    }
    let existed = dir.exists();
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create config directory `{}`", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !existed || dir.file_name().is_some_and(|n| n == "pumice") {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| {
                format!("failed to set 0700 permissions on `{}`", dir.display())
            })?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProfileKind {
    Remote,
    Hub,
}

impl ProfileKind {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Remote => "remote",
            Self::Hub => "hub",
        }
    }

    pub(crate) const fn setup_hint(self) -> &'static str {
        match self {
            Self::Remote => REMOTE_SETUP_HINT,
            Self::Hub => HUB_SETUP_HINT,
        }
    }

    pub(crate) const fn list_command(self) -> &'static str {
        match self {
            Self::Remote => "pumice remote ls",
            Self::Hub => "pumice fleet profile ls",
        }
    }

    const fn env_var(self) -> &'static str {
        match self {
            Self::Remote => "PUMICE_PROFILE",
            Self::Hub => "PUMICE_HUB_PROFILE",
        }
    }

    pub(crate) fn select(
        self,
        cfg: &ProfileConfig,
    ) -> (Option<&str>, &BTreeMap<String, RemoteProfile>) {
        match self {
            Self::Remote => (cfg.active_profile.as_deref(), &cfg.profiles),
            Self::Hub => (cfg.active_hub_profile.as_deref(), &cfg.hub_profiles),
        }
    }

    fn select_mut(
        self,
        cfg: &mut ProfileConfig,
    ) -> (&mut Option<String>, &mut BTreeMap<String, RemoteProfile>) {
        match self {
            Self::Remote => (&mut cfg.active_profile, &mut cfg.profiles),
            Self::Hub => (&mut cfg.active_hub_profile, &mut cfg.hub_profiles),
        }
    }
}

/// Resolve remote HTTP/HTTPS gateway connection details from explicit CLI/env flags and the
/// local remote profile store.
///
/// - When `explicit_profile` (or `PUMICE_PROFILE`) is set, loads that named profile and allows
///   `explicit_url`, `explicit_token`, and `explicit_ca_cert` to override individual fields.
/// - When `explicit_profile` is absent and `explicit_url` is set, returns the explicit overrides
///   without consulting `active_profile`.
/// - When both `explicit_profile` and `explicit_url` are absent:
///   - If `allow_active_default` is `false` (used by `workspace` and `pumice mcp` server so local
///     UDS/gRPC behavior stays 100% unchanged), returns `Ok(None)`.
///   - If `allow_active_default` is `true` (used by `pumice token` and `pumice mcp config`), falls
///     back to `active_profile` if configured, or returns `Ok(None)`.
///
/// # Errors
/// Returns an error if a named profile is invalid or missing, if `active_profile` references a
/// nonexistent entry, or if reading/parsing the config file fails.
pub fn resolve_remote_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
    allow_active_default: bool,
) -> Result<Option<ResolvedRemoteConnection>> {
    resolve_connection_for_kind(
        ProfileKind::Remote,
        explicit_url,
        explicit_token,
        explicit_ca_cert,
        explicit_profile,
        allow_active_default,
    )
}

/// Resolve `pumice-hub` HTTP/HTTPS connection details from explicit CLI/env flags and stored hub
/// profiles (`active_hub_profile` / `hub_profiles`).
///
/// # Errors
/// Returns an error if a named hub profile is invalid or missing, if `active_hub_profile`
/// references a nonexistent entry, or if reading/parsing the config file fails.
pub fn resolve_hub_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
    allow_active_default: bool,
) -> Result<Option<ResolvedRemoteConnection>> {
    resolve_connection_for_kind(
        ProfileKind::Hub,
        explicit_url,
        explicit_token,
        explicit_ca_cert,
        explicit_profile,
        allow_active_default,
    )
}

fn resolve_connection_for_kind(
    kind: ProfileKind,
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
    allow_active_default: bool,
) -> Result<Option<ResolvedRemoteConnection>> {
    let config_path = resolve_config_path();
    let explicit_ca_cert = validate_ca_cert_path(explicit_ca_cert)?;
    let profile_arg =
        explicit_profile.or_else(|| env::var(kind.env_var()).ok().filter(|s| !s.is_empty()));
    match config_path {
        Ok(ref path) => resolve_named_connection_with_path(
            kind,
            Some(path.as_path()),
            explicit_url,
            explicit_token,
            explicit_ca_cert,
            profile_arg,
            allow_active_default,
            None,
        ),
        Err(err) => resolve_named_connection_with_path(
            kind,
            None,
            explicit_url,
            explicit_token,
            explicit_ca_cert,
            profile_arg,
            allow_active_default,
            Some(err),
        ),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal test seam mirrors public connection resolver args"
)]
fn resolve_named_connection_with_path(
    kind: ProfileKind,
    config_path: Option<&Path>,
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    profile_arg: Option<String>,
    allow_active_default: bool,
    path_err: Option<anyhow::Error>,
) -> Result<Option<ResolvedRemoteConnection>> {
    let label = kind.label();
    let hint = kind.setup_hint();

    if let Some(profile_name) = profile_arg {
        validate_profile_name(&profile_name)?;
        let path = match config_path {
            Some(p) => p,
            None => return Err(path_err.unwrap_or_else(|| anyhow::anyhow!("missing config path"))),
        };
        let cfg = ProfileConfig::load_or_default_from_path(path)?;
        let (_, profiles) = kind.select(&cfg);
        let Some(profile) = profiles.get(&profile_name) else {
            bail!(
                "{label} profile `{profile_name}` not found in `{}` ({hint})",
                path.display()
            );
        };
        return Ok(Some(ResolvedRemoteConnection {
            url: explicit_url.unwrap_or_else(|| profile.url.clone()),
            token: explicit_token.or_else(|| profile.token.clone()),
            ca_cert: explicit_ca_cert.or_else(|| profile.ca_cert.clone()),
            profile_name: Some(profile_name),
        }));
    }

    if let Some(url) = explicit_url {
        return Ok(Some(ResolvedRemoteConnection {
            url,
            token: explicit_token,
            ca_cert: explicit_ca_cert,
            profile_name: None,
        }));
    }

    if !allow_active_default {
        return Ok(None);
    }

    let Some(path) = config_path else {
        return Ok(None);
    };
    let cfg = ProfileConfig::load_or_default_from_path(path)?;
    let (active_opt, profiles) = kind.select(&cfg);
    let Some(active_name) = active_opt.map(str::to_owned) else {
        return Ok(None);
    };
    let Some(profile) = profiles.get(&active_name) else {
        bail!(
            "active {label} profile `{active_name}` not found in `{}` ({hint})",
            path.display()
        );
    };

    Ok(Some(ResolvedRemoteConnection {
        url: profile.url.clone(),
        token: explicit_token.or_else(|| profile.token.clone()),
        ca_cert: explicit_ca_cert.or_else(|| profile.ca_cert.clone()),
        profile_name: Some(active_name),
    }))
}

/// Resolve a required remote connection (falling back to `active_profile`), failing with an
/// actionable setup hint if neither a URL nor an active profile is configured.
///
/// # Errors
/// Returns an error if resolution fails or if no remote URL or active profile is configured.
pub fn require_remote_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
) -> Result<ResolvedRemoteConnection> {
    match resolve_remote_connection(
        explicit_url,
        explicit_token,
        explicit_ca_cert,
        explicit_profile,
        true,
    )? {
        Some(conn) => Ok(conn),
        None => bail!("no remote URL or active profile configured. {REMOTE_SETUP_HINT}"),
    }
}

/// Resolve a required `pumice-hub` connection (falling back to `active_hub_profile`), failing with
/// an actionable setup hint if neither a hub URL nor an active hub profile is configured.
///
/// # Errors
/// Returns an error if resolution fails or if no hub URL or active hub profile is configured.
pub fn require_hub_connection(
    explicit_url: Option<String>,
    explicit_token: Option<String>,
    explicit_ca_cert: Option<PathBuf>,
    explicit_profile: Option<String>,
) -> Result<ResolvedRemoteConnection> {
    match resolve_hub_connection(
        explicit_url,
        explicit_token,
        explicit_ca_cert,
        explicit_profile,
        true,
    )? {
        Some(conn) => Ok(conn),
        None => bail!("no hub URL or active hub profile configured. {HUB_SETUP_HINT}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn validates_profile_names_strictly() {
        for valid in ["home", "prod-eu.1_a", "a", ".hidden", "v2_box"] {
            validate_profile_name(valid).unwrap_or_else(|e| panic!("expected valid {valid}: {e}"));
        }
        for invalid in [
            "", ".", "..", "a..b", "..a", "a/b", "a\\b", "bad name", "bad@name",
        ] {
            assert!(
                validate_profile_name(invalid).is_err(),
                "expected invalid profile name: {invalid:?}"
            );
        }
    }

    #[test]
    fn debug_redacts_tokens() {
        let profile = RemoteProfile {
            url: "https://kvm-host:8443".to_owned(),
            token: Some("secret-operator-token".to_owned()),
            ca_cert: None,
        };
        let p_dbg = format!("{profile:?}");
        assert!(!p_dbg.contains("secret-operator-token"));
        assert!(p_dbg.contains("[REDACTED]"));

        let resolved = ResolvedRemoteConnection {
            url: "https://kvm-host:8443".to_owned(),
            token: Some("secret-agent-token".to_owned()),
            ca_cert: None,
            profile_name: Some("home".to_owned()),
        };
        let r_dbg = format!("{resolved:?}");
        assert!(!r_dbg.contains("secret-agent-token"));
        assert!(r_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn atomic_save_sets_private_permissions_and_round_trips() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("pumice").join("config.json");

        let mut cfg = ProfileConfig::default();
        cfg.upsert_profile(
            "home",
            "https://kvm-host:8443",
            Some("tok-123".to_owned()),
            Some(PathBuf::from("/etc/pumice/ca.pem")),
            true,
        )
        .unwrap();
        cfg.save_to_path(&cfg_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(cfg_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        let loaded = ProfileConfig::load_or_default_from_path(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(loaded.active_profile.as_deref(), Some("home"));
    }

    #[test]
    fn resolves_connection_with_overrides_and_active_default_rules() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("config.json");
        let mut cfg = ProfileConfig::default();
        cfg.upsert_profile(
            "home",
            "https://home.example:8443",
            Some("home-tok".to_owned()),
            Some(PathBuf::from("/etc/pumice/home.pem")),
            true,
        )
        .unwrap();
        cfg.upsert_profile(
            "lab",
            "http://127.0.0.1:8080",
            Some("lab-tok".to_owned()),
            None,
            false,
        )
        .unwrap();
        cfg.save_to_path(&cfg_path).unwrap();

        let uds = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .unwrap();
        assert!(uds.is_none());

        let active = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(active.url, "https://home.example:8443");
        assert_eq!(active.token.as_deref(), Some("home-tok"));
        assert_eq!(active.ca_cert, Some(PathBuf::from("/etc/pumice/home.pem")));
        assert_eq!(active.profile_name.as_deref(), Some("home"));

        let explicit_only = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            Some("https://other.example:8443".to_owned()),
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(explicit_only.url, "https://other.example:8443");
        assert_eq!(explicit_only.token, None);
        assert_eq!(explicit_only.ca_cert, None);
        assert_eq!(explicit_only.profile_name, None);

        let overridden = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            Some("https://override.example:9443".to_owned()),
            Some("override-tok".to_owned()),
            Some(PathBuf::from("/tmp/override.pem")),
            Some("lab".to_owned()),
            false,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(overridden.url, "https://override.example:9443");
        assert_eq!(overridden.token.as_deref(), Some("override-tok"));
        assert_eq!(overridden.ca_cert, Some(PathBuf::from("/tmp/override.pem")));
        assert_eq!(overridden.profile_name.as_deref(), Some("lab"));
    }

    #[test]
    fn legacy_config_and_hub_profile_isolation_and_precedence() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("config.json");
        fs::write(
            &cfg_path,
            r#"{"version":1,"active_profile":"home","profiles":{"home":{"url":"https://home.example:8443"}}}"#,
        )
        .unwrap();

        let mut cfg = ProfileConfig::load_or_default_from_path(&cfg_path).unwrap();
        assert_eq!(cfg.active_profile.as_deref(), Some("home"));
        assert!(cfg.active_hub_profile.is_none());
        assert!(cfg.hub_profiles.is_empty());

        cfg.upsert_hub_profile(
            "prod",
            "https://hub.example:8444",
            Some("pm_hub_secret".to_owned()),
            Some(PathBuf::from("/etc/pumice/hub-ca.pem")),
            true,
        )
        .unwrap();
        cfg.upsert_hub_profile("staging", "http://127.0.0.1:8444", None, None, false)
            .unwrap();
        cfg.save_to_path(&cfg_path).unwrap();

        let reloaded = ProfileConfig::load_or_default_from_path(&cfg_path).unwrap();
        assert_eq!(reloaded.active_profile.as_deref(), Some("home"));
        assert_eq!(reloaded.active_hub_profile.as_deref(), Some("prod"));

        let from_active = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(from_active.url, "https://hub.example:8444");
        assert_eq!(from_active.token.as_deref(), Some("pm_hub_secret"));
        assert_eq!(from_active.profile_name.as_deref(), Some("prod"));

        let from_url = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            Some("http://127.0.0.1:9999".to_owned()),
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(from_url.url, "http://127.0.0.1:9999");
        assert!(from_url.token.is_none());

        let from_named_override = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            Some("https://override-hub:8444".to_owned()),
            Some("override-hub-tok".to_owned()),
            None,
            Some("staging".to_owned()),
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(from_named_override.url, "https://override-hub:8444");
        assert_eq!(
            from_named_override.token.as_deref(),
            Some("override-hub-tok")
        );
        assert_eq!(from_named_override.profile_name.as_deref(), Some("staging"));

        let mut mutable = reloaded;
        mutable.set_active_hub("staging").unwrap();
        assert_eq!(mutable.active_profile.as_deref(), Some("home"));
        assert!(mutable.remove_hub_profile("staging").unwrap());
        assert!(mutable.active_hub_profile.is_none());
        let _ = mutable.remove_hub_profile("missing").unwrap_err();
    }

    #[test]
    fn remote_and_hub_profiles_are_strictly_isolated() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("config.json");

        // Store only a hub profile with a hub token; remote resolution must not see it.
        let mut hub_only = ProfileConfig::default();
        hub_only
            .upsert_for_kind(
                ProfileKind::Hub,
                "hub-only",
                "https://hub.example:8444",
                Some("pm_hub_only_secret".to_owned()),
                None,
                true,
            )
            .unwrap();
        hub_only.save_to_path(&cfg_path).unwrap();

        let remote_default = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap();
        assert!(
            remote_default.is_none(),
            "remote default resolution must not fall back to an active hub profile"
        );
        let remote_named_err = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            None,
            None,
            None,
            Some("hub-only".to_owned()),
            true,
            None,
        )
        .unwrap_err();
        assert!(remote_named_err.to_string().contains("not found"));

        // Now store only a remote profile with a remote token; hub resolution must not see it.
        let mut remote_only = ProfileConfig::default();
        remote_only
            .upsert_for_kind(
                ProfileKind::Remote,
                "remote-only",
                "https://daemon.example:8443",
                Some("pm_remote_only_secret".to_owned()),
                None,
                true,
            )
            .unwrap();
        remote_only.save_to_path(&cfg_path).unwrap();

        let hub_default = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            None,
            None,
            None,
            None,
            true,
            None,
        )
        .unwrap();
        assert!(
            hub_default.is_none(),
            "hub default resolution must not fall back to an active remote profile"
        );
        let hub_named_err = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            None,
            None,
            None,
            Some("remote-only".to_owned()),
            true,
            None,
        )
        .unwrap_err();
        assert!(hub_named_err.to_string().contains("not found"));

        // When both kinds define a profile with the same name, each resolves strictly its own token.
        let mut both = remote_only;
        both.upsert_for_kind(
            ProfileKind::Remote,
            "prod",
            "https://daemon-prod.example:8443",
            Some("remote-prod-token".to_owned()),
            None,
            true,
        )
        .unwrap();
        both.upsert_for_kind(
            ProfileKind::Hub,
            "prod",
            "https://hub-prod.example:8444",
            Some("hub-prod-token".to_owned()),
            None,
            true,
        )
        .unwrap();
        both.save_to_path(&cfg_path).unwrap();

        let remote_prod = resolve_named_connection_with_path(
            ProfileKind::Remote,
            Some(&cfg_path),
            None,
            None,
            None,
            Some("prod".to_owned()),
            false,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(remote_prod.url, "https://daemon-prod.example:8443");
        assert_eq!(remote_prod.token.as_deref(), Some("remote-prod-token"));

        let hub_prod = resolve_named_connection_with_path(
            ProfileKind::Hub,
            Some(&cfg_path),
            None,
            None,
            None,
            Some("prod".to_owned()),
            false,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(hub_prod.url, "https://hub-prod.example:8444");
        assert_eq!(hub_prod.token.as_deref(), Some("hub-prod-token"));
    }
}

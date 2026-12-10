//! Canonical declarative `WarmSpec` hashing and `CacheKey` refresh specifications.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Checkpoint label key promoted into `pumiced`'s `warm_spec_hash` telemetry field.
pub const LABEL_WARM_SPEC_HASH: &str = "pumice.warm_spec_hash";
/// Maximum allowed `WarmCacheSpec::timeout_secs`.
pub const MAX_CACHE_REFRESH_TIMEOUT_SECS: u64 = 3600;
/// Minimum allowed guest memory for a `WarmSpec` microVM.
pub const MIN_WARM_MEM_MIB: u64 = 64;
/// Minimum allowed cache disk size in MiB.
pub const MIN_CACHE_DISK_MIB: u64 = 64;

const EMPTY_SHA256_PREFIXED: &str =
    "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Declarative warm baseline specification hashed deterministically per host `C0` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmSpec {
    pub oci_image_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_script: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_script_hash: Option<String>,
    pub arch: String,
    pub mem_mib: u64,
    pub vcpu: u32,
}

impl WarmSpec {
    /// Validate field syntax, bounds, and script-vs-hash consistency.
    ///
    /// # Errors
    /// Returns an error if any field is empty, malformed, out of range, or mismatched.
    pub fn validate(&self) -> Result<()> {
        let digest = self.oci_image_digest.trim();
        if digest.is_empty() || digest.chars().any(char::is_control) {
            bail!("`oci_image_digest` must be non-empty without control characters");
        }
        let arch = self.arch.trim();
        if arch.is_empty() || arch.chars().any(|c| c.is_whitespace() || c.is_control()) {
            bail!("`arch` must be non-empty without whitespace or control characters");
        }
        if self.mem_mib < MIN_WARM_MEM_MIB {
            bail!("`mem_mib` must be at least {MIN_WARM_MEM_MIB}");
        }
        if self.vcpu == 0 {
            bail!("`vcpu` must be at least 1");
        }
        let _ = self.canonical_setup_script_hash()?;
        Ok(())
    }

    /// Return the normalized `sha256:<hex>` digest of the setup script (or empty script hash).
    ///
    /// # Errors
    /// Returns an error if `setup_script_hash` is malformed or disagrees with `setup_script`.
    pub fn canonical_setup_script_hash(&self) -> Result<String> {
        let computed = self.setup_script.as_deref().map(sha256_normalized_script);
        match (computed, self.setup_script_hash.as_deref()) {
            (Some(c), Some(explicit)) => {
                let norm = validate_sha256_prefixed("setup_script_hash", explicit)?;
                if norm != c {
                    bail!("`setup_script_hash` ({norm}) does not match `setup_script` ({c})");
                }
                Ok(c)
            }
            (Some(c), None) => Ok(c),
            (None, Some(explicit)) => validate_sha256_prefixed("setup_script_hash", explicit),
            (None, None) => Ok(EMPTY_SHA256_PREFIXED.to_owned()),
        }
    }

    /// Compute the canonical `sha256:<hex>` identifier for this [`WarmSpec`].
    ///
    /// # Errors
    /// Returns an error if validation fails.
    pub fn compute_hash(&self) -> Result<String> {
        self.validate()?;
        let script_hash = self.canonical_setup_script_hash()?;
        let canonical = format!(
            "pumice.warm_spec.v1\noci_image_digest={}\nsetup_script_hash={script_hash}\narch={}\nmem_mib={}\nvcpu={}\n",
            self.oci_image_digest.trim(),
            self.arch.trim(),
            self.mem_mib,
            self.vcpu,
        );
        Ok(sha256_prefixed(canonical.as_bytes()))
    }
}

/// Declarative specification for populating/refreshing an immutable `0o444` `FICLONE` `CacheKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmCacheSpec {
    pub cache_key: String,
    pub refresh_script: String,
    #[serde(default = "default_cache_mount_path")]
    pub mount_path: String,
    #[serde(default = "default_cache_size_mib")]
    pub size_mib: u64,
    #[serde(default = "default_cache_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub force_refresh: bool,
}

fn default_cache_mount_path() -> String {
    "/cache".to_owned()
}

const fn default_cache_size_mib() -> u64 {
    4096
}

const fn default_cache_timeout_secs() -> u64 {
    600
}

impl WarmCacheSpec {
    /// Validate safe `cache_key`, mount path, size, timeout, and non-empty refresh script.
    ///
    /// # Errors
    /// Returns an error if any field violates safety or range constraints.
    pub fn validate(&self) -> Result<()> {
        validate_cache_key(&self.cache_key)?;
        if self.refresh_script.trim().is_empty() {
            bail!("`cache.refresh_script` must not be empty");
        }
        let mount = self.mount_path.trim();
        if !mount.starts_with('/') || mount.contains("..") || mount.chars().any(char::is_control) {
            bail!("invalid `cache.mount_path`: `{}`", self.mount_path);
        }
        if self.size_mib < MIN_CACHE_DISK_MIB {
            bail!("`cache.size_mib` must be at least {MIN_CACHE_DISK_MIB}");
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_CACHE_REFRESH_TIMEOUT_SECS {
            bail!("`cache.timeout_secs` must be within 1..={MAX_CACHE_REFRESH_TIMEOUT_SECS}");
        }
        Ok(())
    }
}

/// Validate a safe `CacheKey` identifier matching `[a-zA-Z0-9._-]`.
///
/// # Errors
/// Returns an error if the key is empty, contains `..`, or uses disallowed characters.
pub fn validate_cache_key(raw: &str) -> Result<()> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("invalid `cache_key` `{raw}` (allowed: [a-zA-Z0-9._-], no `..`)");
    }
    Ok(())
}

/// Normalize CRLF line endings to LF before hashing shell setup scripts.
#[must_use]
pub fn sha256_normalized_script(script: &str) -> String {
    let normalized = script.replace("\r\n", "\n");
    sha256_prefixed(normalized.as_bytes())
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    format!("sha256:{digest:x}")
}

fn validate_sha256_prefixed(field: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let Some(hex_part) = trimmed.strip_prefix("sha256:") else {
        bail!("`{field}` must start with `sha256:`");
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("`{field}` must contain 64 lowercase hex chars after `sha256:`");
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> WarmSpec {
        WarmSpec {
            oci_image_digest: "sha256:img-abc123".to_owned(),
            setup_script: Some("cargo fetch\necho ready\n".to_owned()),
            setup_script_hash: None,
            arch: "x86_64".to_owned(),
            mem_mib: 1024,
            vcpu: 2,
        }
    }

    #[test]
    fn compute_hash_is_deterministic_and_normalizes_crlf() {
        let a = sample_spec();
        let mut b = sample_spec();
        b.setup_script = Some("cargo fetch\r\necho ready\r\n".to_owned());

        let ha = a.compute_hash().unwrap();
        let hb = b.compute_hash().unwrap();
        assert_eq!(ha, hb);
        assert!(ha.starts_with("sha256:"));
        assert_eq!(ha.len(), 71);
    }

    #[test]
    fn compute_hash_changes_on_every_dimension() {
        let base = sample_spec();
        let h_base = base.compute_hash().unwrap();

        let mut d_img = base.clone();
        d_img.oci_image_digest = "sha256:img-other".to_owned();
        assert_ne!(d_img.compute_hash().unwrap(), h_base);

        let mut d_script = base.clone();
        d_script.setup_script = Some("cargo fetch\n".to_owned());
        assert_ne!(d_script.compute_hash().unwrap(), h_base);

        let mut d_arch = base.clone();
        d_arch.arch = "aarch64".to_owned();
        assert_ne!(d_arch.compute_hash().unwrap(), h_base);

        let mut d_mem = base.clone();
        d_mem.mem_mib = 2048;
        assert_ne!(d_mem.compute_hash().unwrap(), h_base);

        let mut d_vcpu = base.clone();
        d_vcpu.vcpu = 4;
        assert_ne!(d_vcpu.compute_hash().unwrap(), h_base);
    }

    #[test]
    fn hash_matches_explicit_hash_without_inline_script() {
        let with_script = sample_spec();
        let script_hash = with_script.canonical_setup_script_hash().unwrap();

        let hash_only = WarmSpec {
            oci_image_digest: with_script.oci_image_digest.clone(),
            setup_script: None,
            setup_script_hash: Some(script_hash),
            arch: with_script.arch.clone(),
            mem_mib: with_script.mem_mib,
            vcpu: with_script.vcpu,
        };
        assert_eq!(
            with_script.compute_hash().unwrap(),
            hash_only.compute_hash().unwrap()
        );

        let mut mismatched = with_script;
        mismatched.setup_script_hash = Some(EMPTY_SHA256_PREFIXED.to_owned());
        let _ = mismatched.compute_hash().unwrap_err();
    }

    #[test]
    fn validates_cache_spec_boundaries() {
        let ok = WarmCacheSpec {
            cache_key: "cargo-main_v1.0".to_owned(),
            refresh_script: "cargo fetch --locked".to_owned(),
            mount_path: "/cache".to_owned(),
            size_mib: 1024,
            timeout_secs: 600,
            force_refresh: false,
        };
        ok.validate().unwrap();

        for bad_key in ["", ".", "..", "a/b", "a..b", "bad key"] {
            let mut bad = ok.clone();
            bad.cache_key = bad_key.to_owned();
            let _ = bad.validate().unwrap_err();
        }
        let mut bad_mount = ok.clone();
        bad_mount.mount_path = "relative/path".to_owned();
        let _ = bad_mount.validate().unwrap_err();

        let mut bad_timeout = ok;
        bad_timeout.timeout_secs = 0;
        let _ = bad_timeout.validate().unwrap_err();
    }
}

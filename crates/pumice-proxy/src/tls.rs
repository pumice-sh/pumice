use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use std::{fmt, fs};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber,
};
use rustls::client::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::default_provider as aws_lc_default_provider;
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, sign};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::{PolicyError, TlsError};
use crate::policy::{AllowRule, HostPattern, normalize_host};

const DEFAULT_MITM_CA_VALIDITY: Duration = Duration::from_secs(30 * 24 * 3600);

const DEFAULT_MITM_LEAF_VALIDITY: Duration = Duration::from_secs(24 * 3600);

const DEFAULT_MAX_CACHED_LEAF_CERTS: usize = 256;

const CERT_NOT_BEFORE_BACKDATE: Duration = Duration::from_secs(3600);

const LEAF_REFRESH_MARGIN: Duration = Duration::from_secs(300);

/// Upstream port selection when upgrading a plain HTTP guest request to TLS (Mode 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamTlsPort {
    /// Upgrade default HTTP port `80` to standard HTTPS port `443`; preserve explicit non-80 ports.
    #[default]
    DefaultHttps,
    /// Upgrade default HTTP port `80` to the configured non-zero TLS port; preserve explicit non-80
    /// ports.
    Fixed(NonZeroU16),
}

impl UpstreamTlsPort {
    /// Standard HTTPS upgrade (`80 -> 443`, preserving other explicit ports).
    #[must_use]
    pub const fn default_https() -> Self {
        Self::DefaultHttps
    }

    /// Upgrade default HTTP port `80` to `port`.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if `port == 0`.
    pub fn fixed(port: u16) -> Result<Self, PolicyError> {
        NonZeroU16::new(port)
            .map(Self::Fixed)
            .ok_or_else(|| PolicyError::InvalidPort {
                input: "0".to_owned(),
                reason: "TLS target port cannot be 0",
            })
    }

    /// Return the fixed override port, if configured.
    #[must_use]
    pub const fn fixed_port(self) -> Option<u16> {
        match self {
            Self::DefaultHttps => None,
            Self::Fixed(p) => Some(p.get()),
        }
    }

    /// Resolve the effective upstream TLS port given the guest request's destination port.
    #[must_use]
    pub const fn resolve(self, guest_port: u16) -> u16 {
        if guest_port != 80 {
            return guest_port;
        }
        match self {
            Self::DefaultHttps => 443,
            Self::Fixed(p) => p.get(),
        }
    }
}

/// Per-host rule enabling transparent HTTP -> HTTPS upstream TLS upgrade (Mode 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTlsRule {
    /// Destination host or CIDR pattern matched against the normalized request host.
    pub pattern: HostPattern,
    /// Upstream TLS port mapping for requests matching `pattern`.
    pub port: UpstreamTlsPort,
}

impl UpstreamTlsRule {
    /// Create a TLS upgrade rule for `pattern` targeting standard HTTPS (`443`).
    #[must_use]
    pub const fn new(pattern: HostPattern) -> Self {
        Self {
            pattern,
            port: UpstreamTlsPort::DefaultHttps,
        }
    }

    /// Create a TLS upgrade rule for `pattern` upgrading port `80` to `tls_port`.
    ///
    /// # Errors
    /// Returns [`PolicyError::InvalidPort`] if `tls_port == 0`.
    pub fn with_port(pattern: HostPattern, tls_port: u16) -> Result<Self, PolicyError> {
        Ok(Self {
            pattern,
            port: UpstreamTlsPort::fixed(tls_port)?,
        })
    }

    /// Parse a compact host/port upgrade spec such as `"api.openai.com"`, `"*.github.com"`,
    /// `"api.example.com:8443"`, or `"[2606:4700:4700::1111]:8443"`.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if the host pattern or port is invalid.
    pub fn parse_spec(spec: &str) -> Result<Self, PolicyError> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(PolicyError::InvalidHostPattern {
                input: spec.to_owned(),
                reason: "upstream TLS upgrade rule cannot be empty",
            });
        }

        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some((ip_part, after)) = rest.split_once(']') else {
                return Err(PolicyError::InvalidHostPattern {
                    input: spec.to_owned(),
                    reason: "unclosed `[` in IPv6 host spec",
                });
            };
            let pattern: HostPattern = format!("[{ip_part}]").parse()?;
            if after.is_empty() {
                return Ok(Self::new(pattern));
            }
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(PolicyError::InvalidPort {
                    input: spec.to_owned(),
                    reason: "expected `:port` after bracketed IPv6 address",
                });
            };
            let port = parse_nonzero_port(port_str)?;
            return Self::with_port(pattern, port);
        }

        if trimmed.matches(':').count() > 1 {
            let pattern: HostPattern = trimmed.parse()?;
            return Ok(Self::new(pattern));
        }

        if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
            let pattern: HostPattern = host_part.parse()?;
            let port = parse_nonzero_port(port_part)?;
            return Self::with_port(pattern, port);
        }

        let pattern: HostPattern = trimmed.parse()?;
        Ok(Self::new(pattern))
    }

    /// Return `true` if this rule matches the normalized `host`.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        self.pattern.matches_host(host)
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, PolicyError> {
    let trimmed = raw.trim();
    let port: u16 = trimmed.parse().map_err(|_| PolicyError::InvalidPort {
        input: raw.to_owned(),
        reason: "expected numeric port in 1..=65535",
    })?;
    if port == 0 {
        return Err(PolicyError::InvalidPort {
            input: raw.to_owned(),
            reason: "port 0 is not valid",
        });
    }
    Ok(port)
}

/// Mode 1 policy controlling transparent plain HTTP -> upstream HTTPS TLS upgrade.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum UpstreamTlsPolicy {
    /// Do not upgrade plain HTTP requests to upstream HTTPS (default).
    #[default]
    Disabled,
    /// Upgrade plain HTTP requests only when the destination host matches one of `rules`.
    MatchedHosts {
        /// Per-host TLS upgrade rules.
        rules: Vec<UpstreamTlsRule>,
    },
    /// Upgrade all allowlisted plain HTTP requests to upstream HTTPS (`443` by default), using
    /// `overrides` for any custom per-host TLS ports.
    AllAllowlisted {
        /// Optional per-host TLS port overrides.
        overrides: Vec<UpstreamTlsRule>,
    },
}

impl UpstreamTlsPolicy {
    /// Resolve whether a plain HTTP request to `(normalized_host, guest_port)` should upgrade to
    /// upstream TLS and on which destination port.
    ///
    /// Returns `Some(upstream_tls_port)` when Mode 1 upgrade applies, or `None` for plain HTTP.
    #[must_use]
    pub fn resolve_upgrade(&self, normalized_host: &str, guest_port: u16) -> Option<u16> {
        match self {
            Self::Disabled => None,
            Self::MatchedHosts { rules } => rules
                .iter()
                .find(|r| r.matches_host(normalized_host))
                .map(|r| r.port.resolve(guest_port)),
            Self::AllAllowlisted { overrides } => {
                if let Some(rule) = overrides.iter().find(|r| r.matches_host(normalized_host)) {
                    Some(rule.port.resolve(guest_port))
                } else {
                    Some(UpstreamTlsPort::DefaultHttps.resolve(guest_port))
                }
            }
        }
    }
}

/// Mode 2 policy controlling opt-in TLS MITM on `CONNECT` tunnels.
///
/// Default is [`MitmPolicy::Disabled`], keeping all `CONNECT` tunnels as opaque TCP passthrough.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MitmPolicy {
    /// Never MITM `CONNECT` tunnels; all allowlisted `CONNECT` targets stay opaque TCP passthrough.
    #[default]
    Disabled,
    /// Opt-in TLS MITM ONLY for `CONNECT` targets matching `rules`. Non-matching allowlisted hosts
    /// remain opaque `CONNECT` TCP passthrough.
    AllowlistedHosts {
        /// Host/port rules explicitly opted into TLS MITM.
        rules: Vec<AllowRule>,
    },
}

impl MitmPolicy {
    /// Return `true` if `(normalized_host, port)` is explicitly opted into `CONNECT` TLS MITM.
    #[must_use]
    pub fn matches_target(&self, normalized_host: &str, port: u16) -> bool {
        match self {
            Self::Disabled => false,
            Self::AllowlistedHosts { rules } => rules
                .iter()
                .any(|rule| rule.matches_host_and_port(normalized_host, port)),
        }
    }
}

/// Per-sandbox TLS upgrade (Mode 1) and opt-in `CONNECT` MITM (Mode 2) policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxTlsPolicy {
    /// Mode 1 policy for upgrading plain HTTP requests to upstream HTTPS.
    pub upstream_tls: UpstreamTlsPolicy,
    /// Mode 2 policy for opting specific `CONNECT` targets into local-CA TLS MITM.
    pub mitm: MitmPolicy,
}

impl SandboxTlsPolicy {
    /// Construct a policy with both Mode 1 and Mode 2 disabled.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            upstream_tls: UpstreamTlsPolicy::Disabled,
            mitm: MitmPolicy::Disabled,
        }
    }

    /// Construct a [`SandboxTlsPolicy`] with explicit Mode 1 and Mode 2 policies.
    #[must_use]
    pub const fn new(upstream_tls: UpstreamTlsPolicy, mitm: MitmPolicy) -> Self {
        Self { upstream_tls, mitm }
    }
}

/// Trust root policy for verifying upstream TLS server certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RootTrustPolicy {
    /// Trust Mozilla's embedded CA bundle (`webpki-roots`) plus any custom CAs added.
    #[default]
    WebpkiAndCustom,
    /// Trust ONLY caller-supplied custom root CA certificates (for hermetic local tests or private
    /// PKIs). Fails closed if zero custom root CAs are configured.
    CustomOnly,
}

/// Upstream TLS client configuration shared across Mode 1 upgrades and Mode 2 MITM upstream dials.
#[derive(Clone)]
pub struct UpstreamTlsConfig {
    root_policy: RootTrustPolicy,
    custom_root_count: usize,
    client_config: Arc<ClientConfig>,
}

impl fmt::Debug for UpstreamTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamTlsConfig")
            .field("root_policy", &self.root_policy)
            .field("custom_root_count", &self.custom_root_count)
            .finish_non_exhaustive()
    }
}

impl UpstreamTlsConfig {
    /// Start building an [`UpstreamTlsConfig`].
    #[must_use]
    pub fn builder() -> UpstreamTlsConfigBuilder {
        UpstreamTlsConfigBuilder::default()
    }

    /// Build the default production configuration trusting Mozilla `webpki-roots`.
    ///
    /// # Errors
    /// Returns [`TlsError`] if rustls fails to initialize with the `aws-lc-rs` crypto provider.
    pub fn webpki_default() -> Result<Self, TlsError> {
        Self::builder().build()
    }

    /// Return the configured [`RootTrustPolicy`].
    #[must_use]
    pub const fn root_policy(&self) -> RootTrustPolicy {
        self.root_policy
    }

    /// Return the number of custom root CA certificates added beyond `webpki-roots`.
    #[must_use]
    pub const fn custom_root_count(&self) -> usize {
        self.custom_root_count
    }

    /// Perform an upstream TLS client handshake over an already-connected, SSRF-pinned TCP stream
    /// using `host` for SNI and X.509 SAN verification.
    ///
    /// # Errors
    /// Returns [`TlsError`] if `host` is invalid as a TLS server name, the handshake times out, or
    /// certificate/TLS verification fails.
    pub async fn connect_stream(
        &self,
        stream: TcpStream,
        host: &str,
        connect_timeout: Duration,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TlsError> {
        let server_name =
            ServerName::try_from(host.to_owned()).map_err(|_| TlsError::InvalidServerName {
                host: host.to_owned(),
            })?;
        let connector = TlsConnector::from(Arc::clone(&self.client_config));
        timeout(connect_timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| TlsError::Handshake("upstream TLS handshake timed out".to_owned()))?
            .map_err(|err| TlsError::Handshake(format!("upstream TLS handshake failed: {err}")))
    }
}

/// Builder for [`UpstreamTlsConfig`].
#[derive(Debug, Default)]
pub struct UpstreamTlsConfigBuilder {
    root_policy: RootTrustPolicy,
    custom_roots: Vec<CertificateDer<'static>>,
}

impl UpstreamTlsConfigBuilder {
    /// Set the upstream root certificate trust policy.
    pub fn root_policy(&mut self, policy: RootTrustPolicy) -> &mut Self {
        self.root_policy = policy;
        self
    }

    /// Parse and append one or more X.509 root CA certificates from PEM bytes.
    ///
    /// # Errors
    /// Returns [`TlsError::InvalidCertificate`] if no valid `CERTIFICATE` blocks exist or PEM
    /// decoding fails.
    pub fn add_custom_ca_pem(&mut self, pem_bytes: &[u8]) -> Result<&mut Self, TlsError> {
        let mut count = 0usize;
        for item in CertificateDer::pem_slice_iter(pem_bytes) {
            let cert = item.map_err(|err| {
                TlsError::InvalidCertificate(format!("failed to parse PEM root CA: {err}"))
            })?;
            self.custom_roots.push(cert);
            count += 1;
        }
        if count == 0 {
            return Err(TlsError::InvalidCertificate(
                "PEM input contained no X.509 CERTIFICATE sections".to_owned(),
            ));
        }
        Ok(self)
    }

    /// Read and append one or more X.509 root CA certificates from a PEM file on the host.
    ///
    /// # Errors
    /// Returns [`TlsError::Io`] or [`TlsError::InvalidCertificate`] on read or parse failure.
    pub fn add_custom_ca_pem_file(
        &mut self,
        path: impl AsRef<Path>,
    ) -> Result<&mut Self, TlsError> {
        let path_ref = path.as_ref();
        let bytes = fs::read(path_ref).map_err(|source| TlsError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        self.add_custom_ca_pem(&bytes)
    }

    /// Append a DER-encoded X.509 root CA certificate.
    pub fn add_custom_ca_der(&mut self, der: impl AsRef<[u8]>) -> &mut Self {
        self.custom_roots
            .push(CertificateDer::from(der.as_ref().to_vec()));
        self
    }

    /// Construct the validated [`UpstreamTlsConfig`].
    ///
    /// # Errors
    /// Returns [`TlsError::EmptyRootStore`] if [`RootTrustPolicy::CustomOnly`] is selected with no
    /// custom root CAs, or [`TlsError::InvalidCertificate`] if a custom CA is invalid X.509 DER.
    pub fn build(&self) -> Result<UpstreamTlsConfig, TlsError> {
        let mut root_store = RootCertStore::empty();
        if self.root_policy == RootTrustPolicy::WebpkiAndCustom {
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for cert in &self.custom_roots {
            root_store.add(cert.clone()).map_err(|err| {
                TlsError::InvalidCertificate(format!("rejected custom root CA certificate: {err}"))
            })?;
        }
        if root_store.is_empty() {
            return Err(TlsError::EmptyRootStore);
        }

        let provider = Arc::new(aws_lc_default_provider());
        let mut client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| TlsError::RustlsConfig(err.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        Ok(UpstreamTlsConfig {
            root_policy: self.root_policy,
            custom_root_count: self.custom_roots.len(),
            client_config: Arc::new(client_config),
        })
    }
}

/// Configuration for generating a host-only ephemeral MITM root CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MitmCaConfig {
    /// Common Name (CN) placed in the generated root CA subject.
    pub common_name: String,
    /// Validity window for the ephemeral root CA certificate.
    pub ca_validity: Duration,
    /// Validity window for minted per-host leaf certificates.
    pub leaf_validity: Duration,
    /// Maximum number of per-host leaf certificates cached in memory.
    pub max_cached_leaf_certs: usize,
}

impl Default for MitmCaConfig {
    fn default() -> Self {
        Self {
            common_name: "Pumice Ephemeral MITM Root CA".to_owned(),
            ca_validity: DEFAULT_MITM_CA_VALIDITY,
            leaf_validity: DEFAULT_MITM_LEAF_VALIDITY,
            max_cached_leaf_certs: DEFAULT_MAX_CACHED_LEAF_CERTS,
        }
    }
}

/// Non-sensitive metadata snapshot describing an active [`EphemeralMitmCa`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitmCaInfo {
    /// Common Name of the ephemeral root CA certificate.
    pub common_name: String,
    /// Colon-free lowercase hex SHA-256 fingerprint of the root CA DER certificate.
    pub sha256_fingerprint_hex: String,
    /// Number of per-host leaf certificates currently held in the bounded cache.
    pub cached_leaf_count: usize,
    /// Configured capacity of the leaf certificate cache.
    pub max_cached_leaf_certs: usize,
    /// Total number of per-host leaf certificates minted over this CA's lifetime.
    pub leaf_minted_total: u64,
}

struct CaSigningMaterial {
    ca_params: CertificateParams,
    ca_key: KeyPair,
}

impl Drop for CaSigningMaterial {
    fn drop(&mut self) {
        self.ca_key.zeroize();
    }
}

struct CachedLeafCert {
    certified_key: Arc<CertifiedKey>,
    expires_at: SystemTime,
}

struct LeafCertCache {
    capacity: usize,
    refresh_margin: Duration,
    order: VecDeque<String>,
    entries: HashMap<String, CachedLeafCert>,
}

impl LeafCertCache {
    fn new(capacity: usize, leaf_validity: Duration) -> Self {
        let cap = capacity.max(1);
        let refresh_margin = LEAF_REFRESH_MARGIN.min(leaf_validity / 4);
        Self {
            capacity: cap,
            refresh_margin,
            order: VecDeque::with_capacity(cap),
            entries: HashMap::with_capacity(cap),
        }
    }

    fn get_valid(&mut self, host: &str, now: SystemTime) -> Option<Arc<CertifiedKey>> {
        let entry = self.entries.get(host)?;
        let refresh_deadline = now.checked_add(self.refresh_margin).unwrap_or(now);
        if entry.expires_at <= refresh_deadline {
            self.entries.remove(host);
            self.order.retain(|k| k != host);
            return None;
        }
        let cert = Arc::clone(&entry.certified_key);
        self.order.retain(|k| k != host);
        self.order.push_back(host.to_owned());
        Some(cert)
    }

    fn insert(&mut self, host: String, certified_key: Arc<CertifiedKey>, expires_at: SystemTime) {
        if self.entries.contains_key(&host) {
            self.order.retain(|k| k != &host);
        } else if self.entries.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(host.clone());
        self.entries.insert(
            host,
            CachedLeafCert {
                certified_key,
                expires_at,
            },
        );
    }
}

struct MitmCaInner {
    common_name: String,
    sha256_fingerprint_hex: String,
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    ca_not_after: SystemTime,
    signing: CaSigningMaterial,
    leaf_validity: Duration,
    max_cached_leaf_certs: usize,
    leaf_cache: Mutex<LeafCertCache>,
    leaf_minted_total: AtomicU64,
    provider: Arc<CryptoProvider>,
}

/// Host-only ephemeral root CA and bounded per-host leaf certificate minter for Mode 2 MITM.
///
/// The root CA private key never leaves host memory, is excluded from `Debug`, has no public
/// accessor, and is zeroized on drop when the last handle is released.
#[derive(Clone)]
pub struct EphemeralMitmCa {
    inner: Arc<MitmCaInner>,
}

impl fmt::Debug for EphemeralMitmCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let info = self.ca_info();
        f.debug_struct("EphemeralMitmCa")
            .field("common_name", &info.common_name)
            .field("sha256_fingerprint_hex", &info.sha256_fingerprint_hex)
            .field("cached_leaf_count", &info.cached_leaf_count)
            .field("max_cached_leaf_certs", &info.max_cached_leaf_certs)
            .field("ca_private_key", &"[REDACTED]")
            .finish()
    }
}

impl EphemeralMitmCa {
    /// Generate a fresh ephemeral local root CA with default validity and cache bounds.
    ///
    /// # Errors
    /// Returns [`TlsError::CertGeneration`] if X.509 generation fails.
    pub fn generate_default() -> Result<Self, TlsError> {
        Self::generate(MitmCaConfig::default())
    }

    /// Generate a fresh ephemeral local root CA with explicit [`MitmCaConfig`].
    ///
    /// # Errors
    /// Returns [`TlsError::CertGeneration`] if `common_name` is empty, validity is zero, or
    /// X.509 generation fails.
    pub fn generate(config: MitmCaConfig) -> Result<Self, TlsError> {
        let common_name = config.common_name.trim().to_owned();
        if common_name.is_empty() {
            return Err(TlsError::CertGeneration(
                "MITM CA common_name cannot be empty".to_owned(),
            ));
        }
        if config.ca_validity.is_zero() || config.leaf_validity.is_zero() {
            return Err(TlsError::CertGeneration(
                "CA and leaf certificate validity durations must be non-zero".to_owned(),
            ));
        }

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|err| TlsError::CertGeneration(format!("failed to generate CA key: {err}")))?;

        let now = SystemTime::now();
        let not_before = now
            .checked_sub(CERT_NOT_BEFORE_BACKDATE)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let not_after = now
            .checked_add(config.ca_validity)
            .ok_or_else(|| TlsError::CertGeneration("CA validity duration overflow".to_owned()))?;

        let mut ca_params = CertificateParams::default();
        ca_params.not_before = time::OffsetDateTime::from(not_before);
        ca_params.not_after = time::OffsetDateTime::from(not_after);
        ca_params.serial_number = Some(random_serial_number()?);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &common_name);
        dn.push(DnType::OrganizationName, "Pumice");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let ca_cert = ca_params.self_signed(&ca_key).map_err(|err| {
            TlsError::CertGeneration(format!("failed to self-sign CA cert: {err}"))
        })?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = CertificateDer::from(ca_cert);
        let sha256_fingerprint_hex = sha256_hex(ca_cert_der.as_ref());
        let max_cached_leaf_certs = config.max_cached_leaf_certs.max(1);

        Ok(Self {
            inner: Arc::new(MitmCaInner {
                common_name,
                sha256_fingerprint_hex,
                ca_cert_pem,
                ca_cert_der,
                ca_not_after: not_after,
                signing: CaSigningMaterial { ca_params, ca_key },
                leaf_validity: config.leaf_validity,
                max_cached_leaf_certs,
                leaf_cache: Mutex::new(LeafCertCache::new(
                    max_cached_leaf_certs,
                    config.leaf_validity,
                )),
                leaf_minted_total: AtomicU64::new(0),
                provider: Arc::new(aws_lc_default_provider()),
            }),
        })
    }

    /// Return the exportable public root CA certificate in PEM format for guest trust injection.
    ///
    /// Never contains any private key material.
    #[must_use]
    pub fn root_cert_pem(&self) -> &str {
        &self.inner.ca_cert_pem
    }

    /// Return the exportable public root CA certificate in DER format.
    #[must_use]
    pub fn root_cert_der(&self) -> &[u8] {
        self.inner.ca_cert_der.as_ref()
    }

    /// Return a non-sensitive metadata snapshot for this CA and its leaf cache.
    #[must_use]
    pub fn ca_info(&self) -> MitmCaInfo {
        let cached_leaf_count = self
            .inner
            .leaf_cache
            .lock()
            .expect("leaf cert cache mutex poisoned")
            .entries
            .len();
        MitmCaInfo {
            common_name: self.inner.common_name.clone(),
            sha256_fingerprint_hex: self.inner.sha256_fingerprint_hex.clone(),
            cached_leaf_count,
            max_cached_leaf_certs: self.inner.max_cached_leaf_certs,
            leaf_minted_total: self.inner.leaf_minted_total.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, TlsError> {
        let normalized = normalize_host(host).map_err(|_| TlsError::InvalidServerName {
            host: host.to_owned(),
        })?;
        let certified_key = self.mint_or_get_leaf(&normalized)?;
        let resolver = Arc::new(SingleHostCertResolver {
            expected_host: normalized,
            certified_key,
        });
        let mut server_config =
            ServerConfig::builder_with_provider(Arc::clone(&self.inner.provider))
                .with_safe_default_protocol_versions()
                .map_err(|err| TlsError::RustlsConfig(err.to_string()))?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Arc::new(server_config))
    }

    pub(crate) fn mint_or_get_leaf(
        &self,
        normalized_host: &str,
    ) -> Result<Arc<CertifiedKey>, TlsError> {
        let now = SystemTime::now();
        {
            let mut guard = self
                .inner
                .leaf_cache
                .lock()
                .expect("leaf cert cache mutex poisoned");
            if let Some(cached) = guard.get_valid(normalized_host, now) {
                return Ok(cached);
            }
        }

        let (certified_key, expires_at) = self.mint_leaf_uncached(normalized_host, now)?;
        self.inner.leaf_minted_total.fetch_add(1, Ordering::Relaxed);

        let mut guard = self
            .inner
            .leaf_cache
            .lock()
            .expect("leaf cert cache mutex poisoned");
        if let Some(cached) = guard.get_valid(normalized_host, now) {
            return Ok(cached);
        }
        guard.insert(
            normalized_host.to_owned(),
            Arc::clone(&certified_key),
            expires_at,
        );
        Ok(certified_key)
    }

    fn mint_leaf_uncached(
        &self,
        normalized_host: &str,
        now: SystemTime,
    ) -> Result<(Arc<CertifiedKey>, SystemTime), TlsError> {
        if now >= self.inner.ca_not_after {
            return Err(TlsError::CertGeneration(
                "ephemeral MITM root CA has expired".to_owned(),
            ));
        }
        let not_before = now
            .checked_sub(CERT_NOT_BEFORE_BACKDATE)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let requested_not_after = now.checked_add(self.inner.leaf_validity).ok_or_else(|| {
            TlsError::CertGeneration("leaf certificate validity duration overflow".to_owned())
        })?;
        let not_after = requested_not_after.min(self.inner.ca_not_after);

        let san = match normalized_host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => {
                let dns = normalized_host.to_owned().try_into().map_err(|_| {
                    TlsError::InvalidServerName {
                        host: normalized_host.to_owned(),
                    }
                })?;
                SanType::DnsName(dns)
            }
        };

        let mut params = CertificateParams::default();
        params.not_before = time::OffsetDateTime::from(not_before);
        params.not_after = time::OffsetDateTime::from(not_after);
        params.serial_number = Some(random_serial_number()?);
        params.subject_alt_names = vec![san];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized_host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let mut leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|err| {
            TlsError::CertGeneration(format!("failed to generate leaf key: {err}"))
        })?;

        let issuer = Issuer::from_params(&self.inner.signing.ca_params, &self.inner.signing.ca_key);
        let leaf_cert = params.signed_by(&leaf_key, &issuer).map_err(|err| {
            leaf_key.zeroize();
            TlsError::CertGeneration(format!("failed to sign leaf cert: {err}"))
        })?;

        let der_bytes = Zeroizing::new(leaf_key.serialize_der());
        leaf_key.zeroize();

        let private_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_bytes.to_vec()));
        let signing_key = self
            .inner
            .provider
            .key_provider
            .load_private_key(private_key_der)
            .map_err(|err| {
                TlsError::CertGeneration(format!("failed to load leaf signing key: {err}"))
            })?;

        let certified_key = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(leaf_cert)],
            signing_key,
        ));
        Ok((certified_key, not_after))
    }
}

#[derive(Debug)]
struct SingleHostCertResolver {
    expected_host: String,
    certified_key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for SingleHostCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<sign::CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            let Ok(normalized_sni) = normalize_host(sni) else {
                return None;
            };
            if normalized_sni != self.expected_host {
                return None;
            }
        }
        Some(Arc::clone(&self.certified_key))
    }
}

/// Read-only runtime TLS and MITM inspection snapshot exposed on [`crate::server::ProxyServer`]
/// and listener handles for daemon trust-bundle export and observability.
#[derive(Debug, Clone)]
pub struct ProxyTlsInspector {
    upstream_root_policy: RootTrustPolicy,
    upstream_custom_root_count: usize,
    mitm_ca: Option<EphemeralMitmCa>,
}

impl ProxyTlsInspector {
    pub(crate) fn new(upstream_tls: &UpstreamTlsConfig, mitm_ca: Option<&EphemeralMitmCa>) -> Self {
        Self {
            upstream_root_policy: upstream_tls.root_policy(),
            upstream_custom_root_count: upstream_tls.custom_root_count(),
            mitm_ca: mitm_ca.cloned(),
        }
    }

    /// Trust policy enforced on upstream TLS server certificates.
    #[must_use]
    pub const fn upstream_root_policy(&self) -> RootTrustPolicy {
        self.upstream_root_policy
    }

    /// Number of custom upstream root CA certificates loaded beyond `webpki-roots`.
    #[must_use]
    pub const fn upstream_custom_root_count(&self) -> usize {
        self.upstream_custom_root_count
    }

    /// Whether an ephemeral MITM root CA is active on this proxy instance.
    #[must_use]
    pub const fn is_mitm_enabled(&self) -> bool {
        self.mitm_ca.is_some()
    }

    /// Export the ephemeral MITM root CA certificate in PEM format for guest trust injection.
    ///
    /// Returns `None` if MITM is not enabled on this proxy instance. Never exposes private keys.
    #[must_use]
    pub fn mitm_root_cert_pem(&self) -> Option<&str> {
        self.mitm_ca.as_ref().map(EphemeralMitmCa::root_cert_pem)
    }

    /// Export the ephemeral MITM root CA certificate in DER format.
    #[must_use]
    pub fn mitm_root_cert_der(&self) -> Option<&[u8]> {
        self.mitm_ca.as_ref().map(EphemeralMitmCa::root_cert_der)
    }

    /// Snapshot metadata and bounded leaf-cache counters for the active MITM root CA.
    #[must_use]
    pub fn mitm_ca_info(&self) -> Option<MitmCaInfo> {
        self.mitm_ca.as_ref().map(EphemeralMitmCa::ca_info)
    }
}

fn random_serial_number() -> Result<SerialNumber, TlsError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| TlsError::CertGeneration("CSPRNG failure generating serial".to_owned()))?;
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write as _;
    let d = digest(&SHA256, data);
    let mut out = String::with_capacity(d.as_ref().len() * 2);
    for b in d.as_ref() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_tls_policy_resolves_default_and_custom_ports() {
        let r_std = UpstreamTlsRule::parse_spec("api.openai.com").expect("valid rule");
        let r_custom = UpstreamTlsRule::parse_spec("*.example.com:8443").expect("valid rule");
        let policy = UpstreamTlsPolicy::MatchedHosts {
            rules: vec![r_std, r_custom],
        };

        assert_eq!(policy.resolve_upgrade("api.openai.com", 80), Some(443));
        assert_eq!(policy.resolve_upgrade("api.openai.com", 9443), Some(9443));
        assert_eq!(policy.resolve_upgrade("sub.example.com", 80), Some(8443));
        assert_eq!(policy.resolve_upgrade("example.com", 80), None);
        assert_eq!(policy.resolve_upgrade("other.org", 80), None);
    }

    #[test]
    fn custom_only_empty_root_store_is_rejected() {
        let mut builder = UpstreamTlsConfig::builder();
        builder.root_policy(RootTrustPolicy::CustomOnly);
        let err = builder.build().expect_err("empty custom store must fail");
        assert!(matches!(err, TlsError::EmptyRootStore));
    }

    #[test]
    fn ephemeral_mitm_ca_redacts_debug_exports_pem_caches_bounded_and_zeroizes_on_drop() {
        let ca = EphemeralMitmCa::generate(MitmCaConfig {
            max_cached_leaf_certs: 2,
            ..Default::default()
        })
        .expect("generate CA");

        let pem = ca.root_cert_pem();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(!pem.contains("PRIVATE KEY"));
        let dbg = format!("{ca:?}");
        assert!(dbg.contains("[REDACTED]"));

        let c1 = ca.mint_or_get_leaf("a.example.com").expect("leaf a");
        let c1_hit = ca.mint_or_get_leaf("a.example.com").expect("leaf a hit");
        assert!(Arc::ptr_eq(&c1, &c1_hit), "cache hit must reuse leaf");
        let _c2 = ca.mint_or_get_leaf("b.example.com").expect("leaf b");
        let _c3 = ca.mint_or_get_leaf("c.example.com").expect("leaf c");

        let info = ca.ca_info();
        assert_eq!(info.cached_leaf_count, 2);
        assert_eq!(info.max_cached_leaf_certs, 2);
        assert_eq!(info.leaf_minted_total, 3);
        assert_eq!(info.sha256_fingerprint_hex.len(), 64);

        let mut kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("kp");
        assert!(kp.serialized_der().iter().any(|&b| b != 0));
        kp.zeroize();
        assert!(kp.serialized_der().iter().all(|&b| b == 0));
    }

    #[test]
    fn short_leaf_validity_caches_hits_and_clamps_to_ca_validity() {
        let ca = EphemeralMitmCa::generate(MitmCaConfig {
            ca_validity: Duration::from_secs(600),
            leaf_validity: Duration::from_secs(60),
            max_cached_leaf_certs: 4,
            ..Default::default()
        })
        .expect("generate CA");

        let k1 = ca.mint_or_get_leaf("api.example.com").expect("leaf 1");
        let k2 = ca.mint_or_get_leaf("api.example.com").expect("leaf 2");
        assert!(Arc::ptr_eq(&k1, &k2));
        assert_eq!(ca.ca_info().leaf_minted_total, 1);

        let clamped_ca = EphemeralMitmCa::generate(MitmCaConfig {
            ca_validity: Duration::from_secs(30),
            leaf_validity: Duration::from_secs(3600),
            max_cached_leaf_certs: 2,
            ..Default::default()
        })
        .expect("generate clamped CA");
        let (_cert, expires_at) = clamped_ca
            .mint_leaf_uncached("clamped.example.com", SystemTime::now())
            .expect("clamped leaf");
        assert!(expires_at <= clamped_ca.inner.ca_not_after);

        let mut builder = UpstreamTlsConfig::builder();
        builder.root_policy(RootTrustPolicy::CustomOnly);
        builder.add_custom_ca_der(ca.root_cert_der());
        let upstream = builder.build().expect("custom DER trust store");
        assert_eq!(upstream.custom_root_count(), 1);
    }

    #[tokio::test]
    async fn upstream_tls_handshake_timeout_returns_handshake_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let _accept = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let stream = TcpStream::connect(addr).await.expect("connect");
        let cfg = UpstreamTlsConfig::webpki_default().expect("cfg");
        let err = cfg
            .connect_stream(stream, "api.openai.com", Duration::from_millis(50))
            .await
            .expect_err("silent peer must time out");
        assert!(matches!(err, TlsError::Handshake(_)), "got {err:?}");
        assert!(err.to_string().contains("TLS handshake failed"));
    }
}

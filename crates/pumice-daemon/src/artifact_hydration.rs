//! S3/R2 lazy CAS blob & CacheKey hydration and background publish for `pumiced`.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use pumice_cas::{Digest, WorkspaceStore};
use pumice_disk::{CacheBaseInfo, CacheKey, OverwritePolicy};
use pumice_s3::{S3Client, S3Config, SigV4Credentials};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::config::{DaemonConfig, ensure_private_dir};
use crate::disk_manager::DiskManager;

const CAS_BLOB_MAX_BYTES: usize = 64 * 1024 * 1024;
const CACHE_MANIFEST_MAX_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_UNCOMPRESSED_CACHE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_CONCURRENT_CAS_OPS: usize = 8;
const GZIP_IO_CHUNK_BYTES: usize = 64 * 1024;

static HYDRATION_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Published metadata manifest (`caches/v1/<key>.json`) written after uploading `.img.gz`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheManifestJson {
    pub cache_key: String,
    pub sha256: String,
    pub logical_bytes: u64,
    pub compressed_bytes: u64,
    pub updated_at_ms: u64,
}

/// Outcome returned by [`ArtifactHydrator::hydrate_cache_base`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheHydrationStatus {
    LocalHit,
    Hydrated,
    NotFound,
}

impl CacheHydrationStatus {
    /// Wire representation exposed by `POST /v1/caches/{key}/hydrate`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalHit => "local_hit",
            Self::Hydrated => "hydrated",
            Self::NotFound => "not_found",
        }
    }
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// S3/R2-backed lazy artifact hydrator and publisher attached to [`crate::sandbox::SandboxManager`].
#[derive(Debug)]
pub struct ArtifactHydrator {
    client: S3Client,
    temp_dir: PathBuf,
    cache_locks: AsyncMutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    cas_sem: Arc<Semaphore>,
}

/// Construct an [`ArtifactHydrator`] when S3 artifact flags are configured on [`DaemonConfig`].
///
/// # Errors
/// Returns an error if `--artifact-s3-endpoint` / `--artifact-s3-bucket` / credentials are
/// incomplete, invalid, or the CA PEM file cannot be loaded.
pub fn build_hydrator_from_config(config: &DaemonConfig) -> Result<Option<Arc<ArtifactHydrator>>> {
    let endpoint = config
        .artifact_s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let bucket = config
        .artifact_s3_bucket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (endpoint, bucket) {
        (None, None) => return Ok(None),
        (Some(_), None) | (None, Some(_)) => {
            bail!("--artifact-s3-endpoint and --artifact-s3-bucket must be provided together");
        }
        (Some(_), Some(_)) => {}
    }

    let endpoint = endpoint.expect("checked Some");
    let bucket = bucket.expect("checked Some");
    let access_key = config
        .artifact_s3_access_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("--artifact-s3-access-key is required when artifact S3 is enabled")
        })?;
    let secret_key = config
        .artifact_s3_secret_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("--artifact-s3-secret-key is required when artifact S3 is enabled")
        })?;
    let ca_cert_pem = match config.artifact_s3_ca_cert {
        Some(ref path) => Some(
            fs::read_to_string(path)
                .with_context(|| format!("reading --artifact-s3-ca-cert {}", path.display()))?,
        ),
        None => None,
    };

    let creds = SigV4Credentials::new(
        access_key,
        secret_key,
        config.artifact_s3_session_token.clone(),
    )?;
    let s3_cfg = S3Config::new(
        endpoint,
        bucket,
        config.artifact_s3_region.clone(),
        config.artifact_s3_prefix.clone(),
        creds,
        ca_cert_pem,
        config.artifact_s3_allow_http,
    )?;
    let client = S3Client::new(s3_cfg)?;
    let temp_dir = config.state_dir.join("tmp");
    ensure_private_dir(&temp_dir)?;

    Ok(Some(Arc::new(ArtifactHydrator {
        client,
        temp_dir,
        cache_locks: AsyncMutex::new(HashMap::new()),
        cas_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CAS_OPS)),
    })))
}

impl ArtifactHydrator {
    fn cas_blob_key(digest: Digest) -> String {
        let hex = digest.to_hex();
        format!("cas/v1/{}/{}/{hex}", &hex[0..2], &hex[2..4])
    }

    fn cache_manifest_key(key: &CacheKey) -> String {
        format!("caches/v1/{}.json", key.as_str())
    }

    fn cache_image_key(key: &CacheKey) -> String {
        format!("caches/v1/{}.img.gz", key.as_str())
    }

    fn next_temp_path(&self, tag: &str) -> PathBuf {
        let seq = HYDRATION_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        self.temp_dir
            .join(format!("pumice-hydrate-{tag}-{}-{seq}", std::process::id()))
    }

    async fn lock_for_cache_key(&self, key: &CacheKey) -> Arc<AsyncMutex<()>> {
        let mut guard = self.cache_locks.lock().await;
        guard
            .entry(key.as_str().to_owned())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Concurrently pull any `missing` CAS blobs present in S3/R2 into `store`, verifying SHA-256.
    ///
    /// Returns the digests that remain missing (not found remotely or failed verification).
    pub async fn hydrate_cas_blobs(
        &self,
        store: &WorkspaceStore,
        missing: &[Digest],
    ) -> Vec<Digest> {
        if missing.is_empty() {
            return Vec::new();
        }
        let mut set = JoinSet::new();
        for &digest in missing {
            let client = self.client.clone();
            let sem = Arc::clone(&self.cas_sem);
            let store = store.clone();
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return Some(digest);
                };
                match fetch_and_verify_cas_blob(&client, &store, digest).await {
                    Ok(Some(_)) => None,
                    Ok(None) => Some(digest),
                    Err(err) => {
                        warn!(
                            digest = %digest.to_hex(),
                            error = %err,
                            "lazy CAS blob hydration failed; leaving digest missing"
                        );
                        Some(digest)
                    }
                }
            });
        }

        let mut still_missing = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(d)) = joined {
                still_missing.push(d);
            }
        }
        still_missing
    }

    /// Fetch and verify one missing CAS blob from S3/R2, persisting it into `store`.
    ///
    /// # Errors
    /// Returns an error if S3 transport fails, the object exceeds bounds, or SHA-256 mismatches.
    pub async fn hydrate_cas_blob(
        &self,
        store: &WorkspaceStore,
        digest: Digest,
    ) -> Result<Option<Vec<u8>>> {
        let _permit = self
            .cas_sem
            .acquire()
            .await
            .map_err(|_| anyhow::anyhow!("CAS hydration semaphore closed"))?;
        fetch_and_verify_cas_blob(&self.client, store, digest).await
    }

    /// Best-effort bounded background upload of a newly verified CAS blob (`PUT /v1/cas/blobs/{digest}`).
    pub fn publish_cas_blob_async(self: &Arc<Self>, digest: Digest, data: Bytes) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(_permit) = Arc::clone(&this.cas_sem).acquire_owned().await else {
                return;
            };
            let key = Self::cas_blob_key(digest);
            match this.client.head_object(&key).await {
                Ok(Some(_)) => return,
                Ok(None) => {}
                Err(err) => {
                    debug!(key = %key, error = %err, "HEAD before CAS S3 upload failed");
                }
            }
            if let Err(err) = this
                .client
                .put_object(&key, data, "application/octet-stream")
                .await
            {
                warn!(key = %key, error = %err, "failed background CAS blob publish to S3");
            }
        });
    }

    /// Ensure immutable cache base `key` exists locally, hydrating lazily from S3/R2 on miss.
    ///
    /// # Errors
    /// Returns an error on malformed manifest, decompression bomb, SHA-256 mismatch, quota failure,
    /// or S3 transport errors.
    pub async fn hydrate_cache_base(
        &self,
        disks: &DiskManager,
        key: &CacheKey,
    ) -> Result<(CacheHydrationStatus, Option<CacheBaseInfo>)> {
        let key_owned = key.clone();
        let store = disks.store_arc();
        if let Ok((info, _)) =
            tokio::task::spawn_blocking(move || store.open_cache_base_readonly(&key_owned)).await?
        {
            return Ok((CacheHydrationStatus::LocalHit, Some(info)));
        }

        let key_lock = self.lock_for_cache_key(key).await;
        let _single_flight = key_lock.lock().await;

        let key_owned = key.clone();
        let store = disks.store_arc();
        if let Ok((info, _)) =
            tokio::task::spawn_blocking(move || store.open_cache_base_readonly(&key_owned)).await?
        {
            return Ok((CacheHydrationStatus::LocalHit, Some(info)));
        }

        let manifest_key = Self::cache_manifest_key(key);
        let Some(manifest_bytes) = self
            .client
            .get_object(&manifest_key, CACHE_MANIFEST_MAX_BYTES)
            .await?
        else {
            return Ok((CacheHydrationStatus::NotFound, None));
        };
        let manifest: CacheManifestJson = serde_json::from_slice(&manifest_bytes)
            .with_context(|| format!("invalid CacheManifestJson at {manifest_key}"))?;
        if manifest.cache_key != key.as_str() {
            bail!(
                "manifest cache_key {:?} mismatches requested {:?}",
                manifest.cache_key,
                key.as_str()
            );
        }

        let max_logical = disks
            .store()
            .config()
            .max_disk_logical_bytes
            .unwrap_or(DEFAULT_MAX_UNCOMPRESSED_CACHE_BYTES);
        if manifest.logical_bytes > max_logical {
            bail!(
                "remote cache '{}' logical size {} exceeds quota {}",
                key.as_str(),
                manifest.logical_bytes,
                max_logical
            );
        }

        let gz_tmp = self.next_temp_path("dl.gz");
        let _gz_guard = TempPathGuard(gz_tmp.clone());
        let img_key = Self::cache_image_key(key);
        let Some(_obj_meta) = self
            .client
            .get_object_to_file(&img_key, &gz_tmp, max_logical.saturating_add(1024 * 1024))
            .await?
        else {
            return Ok((CacheHydrationStatus::NotFound, None));
        };

        let raw_tmp = self.next_temp_path("raw.img");
        let _raw_guard = TempPathGuard(raw_tmp.clone());
        let gz_src = gz_tmp.clone();
        let raw_dst = raw_tmp.clone();
        let expected_logical = manifest.logical_bytes;
        let decompressed_len = tokio::task::spawn_blocking(move || {
            decompress_gzip_bounded(&gz_src, &raw_dst, max_logical)
        })
        .await
        .context("gzip decompress task panicked")??;
        if expected_logical > 0 && decompressed_len != expected_logical {
            bail!(
                "decompressed cache '{}' length {} mismatches manifest logical_bytes {}",
                key.as_str(),
                decompressed_len,
                expected_logical
            );
        }

        let store = disks.store_arc();
        let key_import = key.clone();
        let expected_sha = manifest.sha256.clone();
        let info = tokio::task::spawn_blocking(move || {
            store.import_cache_base(
                &key_import,
                &raw_tmp,
                Some(&expected_sha),
                OverwritePolicy::Replace,
            )
        })
        .await
        .context("cache import task panicked")??;

        Ok((CacheHydrationStatus::Hydrated, Some(info)))
    }

    /// Compress and publish local cache base `key` to S3/R2 (`.img.gz` uploaded before `.json`).
    ///
    /// # Errors
    /// Returns an error if opening the local base, compressing, or uploading fails.
    pub async fn publish_cache_base(
        &self,
        disks: &DiskManager,
        key: &CacheKey,
    ) -> Result<CacheManifestJson> {
        let key_lock = self.lock_for_cache_key(key).await;
        let _single_flight = key_lock.lock().await;

        let store = disks.store_arc();
        let key_owned = key.clone();
        let gz_tmp = self.next_temp_path("pub.gz");
        let _gz_guard = TempPathGuard(gz_tmp.clone());
        let gz_dst = gz_tmp.clone();

        let (info, compressed_bytes) = tokio::task::spawn_blocking(move || {
            let (info, mut src_file) = store.open_cache_base_readonly(&key_owned)?;
            let compressed_bytes = compress_file_gzip(&mut src_file, &gz_dst)?;
            Ok::<_, anyhow::Error>((info, compressed_bytes))
        })
        .await
        .context("cache compress task panicked")??;

        let img_key = Self::cache_image_key(key);
        self.client
            .put_object_from_file(&img_key, &gz_tmp, "application/gzip")
            .await
            .with_context(|| format!("uploading cache image {img_key}"))?;

        let manifest = CacheManifestJson {
            cache_key: key.as_str().to_owned(),
            sha256: info.digest_sha256,
            logical_bytes: info.logical_bytes,
            compressed_bytes,
            updated_at_ms: now_unix_ms(),
        };
        let manifest_key = Self::cache_manifest_key(key);
        let manifest_body = Bytes::from(serde_json::to_vec(&manifest)?);
        self.client
            .put_object(&manifest_key, manifest_body, "application/json")
            .await
            .with_context(|| format!("uploading cache manifest {manifest_key}"))?;

        Ok(manifest)
    }
}

async fn fetch_and_verify_cas_blob(
    client: &S3Client,
    store: &WorkspaceStore,
    digest: Digest,
) -> Result<Option<Vec<u8>>> {
    let key = ArtifactHydrator::cas_blob_key(digest);
    let Some(bytes) = client.get_object(&key, CAS_BLOB_MAX_BYTES).await? else {
        return Ok(None);
    };
    let raw = bytes.to_vec();
    let store = store.clone();
    let raw_for_put = raw.clone();
    tokio::task::spawn_blocking(move || store.put_verified_blob(digest, &raw_for_put))
        .await
        .context("CAS put_verified_blob task panicked")?
        .with_context(|| format!("verifying hydrated CAS blob {}", digest.to_hex()))?;
    Ok(Some(raw))
}

fn decompress_gzip_bounded(src_gz: &Path, dst_raw: &Path, max_bytes: u64) -> Result<u64> {
    let gz_file = File::open(src_gz).with_context(|| format!("open {}", src_gz.display()))?;
    let mut decoder = GzDecoder::new(gz_file).take(max_bytes.saturating_add(1));
    let mut out = File::create(dst_raw).with_context(|| format!("create {}", dst_raw.display()))?;
    let mut buf = vec![0_u8; GZIP_IO_CHUNK_BYTES];
    let mut written: u64 = 0;

    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written = written.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if written > max_bytes {
            bail!("decompressed cache image exceeds maximum bound {max_bytes} bytes");
        }
        out.write_all(&buf[..n])?;
    }
    out.flush()?;
    out.sync_all()?;
    Ok(written)
}

fn compress_file_gzip(src: &mut File, dst_gz: &Path) -> Result<u64> {
    let out = File::create(dst_gz).with_context(|| format!("create {}", dst_gz.display()))?;
    let mut encoder = GzEncoder::new(out, Compression::fast());
    io::copy(src, &mut encoder)?;
    let mut inner = encoder.finish()?;
    inner.flush()?;
    inner.sync_all()?;
    Ok(inner.metadata()?.len())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

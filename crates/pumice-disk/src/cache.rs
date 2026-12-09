//! Anti-poisoning immutable cache volumes with CoW ephemeral session clones.
//!
//! Cache bases are promoted from workspace disks into `<root>/cache-bases/<key>.img` with
//! read-only `0o444` permissions and a SHA-256 content digest. Ephemeral session disks are
//! materialized from a cache base via `FICLONE` (with sparse fallback) into writable `0o600`
//! images under `<root>/disks/<session_disk_id>.raw`, keeping the shared base untouched.

use std::fmt::{self, Write as _};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::cow::{clone_image, clone_image_with_mode, file_usage, usage_from_metadata};
use crate::error::{DiskError, Result};
use crate::format::DiskFormatter;
use crate::lock::DiskLock;
use crate::path_guard::{open_regular_readonly_nofollow, resolve_single_child};
use crate::store::{DiskStore, remove_regular_nofollow};
use crate::types::{CloneReport, DiskId, OverwritePolicy};

const MAX_CACHE_KEY_LEN: usize = 128;
const CACHE_BASE_MODE: u32 = 0o444;
const HASH_BUF_LEN: usize = 64 * 1024;

/// Validated cache volume key (lowercase ASCII, digits, `-`, `_`, `.`; no traversal).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CacheKey(String);

impl CacheKey {
    /// Construct a validated [`CacheKey`].
    ///
    /// # Errors
    /// Returns [`DiskError::InvalidName`] if `raw` is empty, exceeds 128 bytes, contains
    /// uppercase or path separator characters, starts with `.` or `-`, or contains `..`.
    pub fn try_new(raw: impl Into<String>) -> Result<Self> {
        let s = raw.into();
        validate_cache_key(&s)?;
        Ok(Self(s))
    }

    /// Returns the cache key as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CacheKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for CacheKey {
    type Err = DiskError;

    fn from_str(s: &str) -> Result<Self> {
        Self::try_new(s)
    }
}

impl TryFrom<&str> for CacheKey {
    type Error = DiskError;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_new(value)
    }
}

impl TryFrom<String> for CacheKey {
    type Error = DiskError;

    fn try_from(value: String) -> Result<Self> {
        Self::try_new(value)
    }
}

fn validate_cache_key(raw: &str) -> Result<()> {
    if raw.is_empty() || raw.len() > MAX_CACHE_KEY_LEN {
        return Err(DiskError::InvalidName(format!(
            "cache key must be 1..={MAX_CACHE_KEY_LEN} bytes"
        )));
    }
    if raw == "." || raw == ".." || raw.starts_with('.') || raw.starts_with('-') {
        return Err(DiskError::InvalidName(format!(
            "cache key {raw:?} has disallowed prefix or dot segment"
        )));
    }
    if raw.contains("..") {
        return Err(DiskError::InvalidName(format!(
            "cache key {raw:?} must not contain '..'"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(DiskError::InvalidName(format!(
            "cache key {raw:?} contains disallowed characters"
        )));
    }
    Ok(())
}

/// Metadata and content digest for a read-only cache base volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheBaseInfo {
    /// Cache volume key.
    pub key: CacheKey,
    /// Host path to `<root>/cache-bases/<key>.img`.
    pub path: PathBuf,
    /// Lowercase hex SHA-256 digest of the base image.
    pub digest_sha256: String,
    /// Logical image size (`st_size`) in bytes.
    pub logical_bytes: u64,
    /// Physical allocated bytes on disk (`st_blocks * 512`).
    pub allocated_bytes: u64,
    /// Filesystem preferred I/O block size (`st_blksize`) in bytes.
    pub block_size: u64,
}

impl<F: DiskFormatter> DiskStore<F> {
    /// Atomically import an external regular file `src_path` as immutable `0o444` cache base `key`.
    ///
    /// Computes SHA-256 of `src_path`, rejects mismatches against `expected_sha256` without mutating
    /// any existing base, checks quotas, and atomically installs `<root>/cache-bases/<key>.img`.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn import_cache_base(
        &self,
        key: &CacheKey,
        src_path: &Path,
        expected_sha256: Option<&str>,
        overwrite: OverwritePolicy,
    ) -> Result<CacheBaseInfo> {
        let _cache_lock = self.acquire_cache_lock_exclusive(key)?;
        let mut src_file = open_regular_readonly_nofollow(src_path)?;
        let src_meta = src_file
            .metadata()
            .map_err(|e| DiskError::io(format!("stat {}", src_path.display()), e))?;
        let src_usage = usage_from_metadata(&src_meta, None);

        if let Some(max_logical) = self.config().max_disk_logical_bytes
            && src_usage.logical_bytes > max_logical
        {
            return Err(DiskError::QuotaExceeded {
                allocated_bytes: src_usage.allocated_bytes,
                logical_bytes: src_usage.logical_bytes,
                quota_bytes: max_logical,
            });
        }

        let actual_sha256 = sha256_reader(&mut src_file)
            .map_err(|e| DiskError::io(format!("hashing {}", src_path.display()), e))?;
        if let Some(expected) = expected_sha256
            && !expected.trim().eq_ignore_ascii_case(&actual_sha256)
        {
            return Err(DiskError::io(
                format!("SHA-256 mismatch importing cache base '{}'", key.as_str()),
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected {expected}, got {actual_sha256}"),
                ),
            ));
        }

        let dst_path = self.validated_cache_base_path(key)?;
        let prev_logical = match fs::symlink_metadata(&dst_path) {
            Ok(meta) => {
                if overwrite == OverwritePolicy::FailIfExists {
                    return Err(DiskError::AlreadyExists(dst_path));
                }
                meta.len()
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => 0,
            Err(err) => {
                return Err(DiskError::io(
                    format!("checking cache base {}", dst_path.display()),
                    err,
                ));
            }
        };

        let additional = src_usage.logical_bytes.saturating_sub(prev_logical);
        if additional > 0 {
            self.check_total_quota(additional)?;
        }

        clone_image_with_mode(
            src_path,
            &dst_path,
            overwrite,
            self.config().max_total_allocated_bytes,
            CACHE_BASE_MODE,
        )?;
        inspect_cache_base(key, &dst_path)
    }

    /// Open an existing read-only cache base `<root>/cache-bases/<key>.img` without following symlinks
    /// and return its verified metadata alongside an open file handle rewound to offset 0.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn open_cache_base_readonly(&self, key: &CacheKey) -> Result<(CacheBaseInfo, File)> {
        let _cache_lock = self.acquire_cache_lock_shared(key)?;
        let base_path = self.validated_cache_base_path(key)?;
        let mut file = open_regular_readonly_nofollow(&base_path)?;
        let info = inspect_opened_file(key, &base_path, &mut file)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| DiskError::io(format!("rewinding {}", base_path.display()), e))?;
        Ok((info, file))
    }

    /// Expected path of read-only cache base `key` (`<root>/cache-bases/<key>.img`).
    #[must_use]
    pub fn cache_base_path(&self, key: &CacheKey) -> PathBuf {
        self.cache_bases_dir().join(format!("{}.img", key.as_str()))
    }

    /// Promote `src_disk_id` into an immutable `0o444` cache base at `<root>/cache-bases/<key>.img`.
    ///
    /// Atomically CoW-clones `src_disk_id` without mutating the source disk, sets permissions to
    /// `0o444`, computes the SHA-256 digest and byte usage, and enforces configured quotas.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn promote_cache_base(
        &self,
        src_disk_id: &DiskId,
        key: &CacheKey,
    ) -> Result<CacheBaseInfo> {
        let _cache_lock = self.acquire_cache_lock_exclusive(key)?;
        let _src_lock = self.acquire_lock(src_disk_id)?;

        let src_path = self.validated_disk_path(src_disk_id)?;
        let dst_path = self.validated_cache_base_path(key)?;
        let src_usage = file_usage(&src_path, None)?;

        if let Some(max_logical) = self.config().max_disk_logical_bytes
            && src_usage.logical_bytes > max_logical
        {
            return Err(DiskError::QuotaExceeded {
                allocated_bytes: src_usage.allocated_bytes,
                logical_bytes: src_usage.logical_bytes,
                quota_bytes: max_logical,
            });
        }

        match fs::symlink_metadata(&dst_path) {
            Ok(_) => return Err(DiskError::AlreadyExists(dst_path)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(DiskError::io(
                    format!("checking cache base {}", dst_path.display()),
                    err,
                ));
            }
        }

        let report = clone_image_with_mode(
            &src_path,
            &dst_path,
            OverwritePolicy::FailIfExists,
            self.config().max_total_allocated_bytes,
            CACHE_BASE_MODE,
        )?;
        if let Err(err) = self.check_total_quota(report.usage.logical_bytes) {
            let _ = remove_regular_nofollow(&dst_path);
            return Err(err);
        }

        inspect_cache_base(key, &dst_path)
    }

    /// Create an isolated writable `0o600` session disk (`disks/<session_disk_id>.raw`) via
    /// zero-copy `FICLONE` CoW clone (or sparse fallback) from read-only cache base `key`.
    ///
    /// Never mutates the cache base and fails cleanly if the base is missing or the target exists.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::AlreadyExists`],
    /// [`DiskError::QuotaExceeded`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn clone_ephemeral_cache(
        &self,
        key: &CacheKey,
        session_disk_id: &DiskId,
    ) -> Result<CloneReport> {
        let _cache_lock = self.acquire_cache_lock_shared(key)?;
        let _dst_lock = self.acquire_lock(session_disk_id)?;

        let base_path = self.validated_cache_base_path(key)?;
        let dst_path = self.validated_disk_path(session_disk_id)?;
        let base_usage = file_usage(&base_path, None)?;

        if let Some(max_logical) = self.config().max_disk_logical_bytes
            && base_usage.logical_bytes > max_logical
        {
            return Err(DiskError::QuotaExceeded {
                allocated_bytes: base_usage.allocated_bytes,
                logical_bytes: base_usage.logical_bytes,
                quota_bytes: max_logical,
            });
        }

        let report = clone_image(
            &base_path,
            &dst_path,
            OverwritePolicy::FailIfExists,
            self.config().max_total_allocated_bytes,
        )?;
        if let Err(err) = self.check_total_quota(report.usage.logical_bytes) {
            let _ = remove_regular_nofollow(&dst_path);
            return Err(err);
        }
        Ok(report)
    }

    /// List all cache bases under `<root>/cache-bases/`, sorted by key.
    ///
    /// # Errors
    /// Returns [`DiskError::UnsafePath`] if a symlink is found, or [`DiskError::Io`].
    pub fn list_cache_bases(&self) -> Result<Vec<CacheBaseInfo>> {
        let dir = self.cache_bases_dir();
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)
            .map_err(|e| DiskError::io(format!("reading cache bases dir {}", dir.display()), e))?
        {
            let entry = entry.map_err(|e| DiskError::io("iterating cache bases dir", e))?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| DiskError::io(format!("stat {}", path.display()), e))?;
            if meta.file_type().is_symlink() {
                return Err(DiskError::UnsafePath(format!(
                    "unexpected symlink in cache bases dir: {}",
                    path.display()
                )));
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if let Some(stem) = name_str.strip_suffix(".img")
                && let Ok(key) = CacheKey::try_new(stem)
            {
                out.push(inspect_cache_base(&key, &path)?);
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// Safely unlink a read-only cache base `<root>/cache-bases/<key>.img` without following symlinks.
    ///
    /// # Errors
    /// Returns [`DiskError::NotFound`], [`DiskError::Locked`], [`DiskError::UnsafePath`],
    /// or [`DiskError::Io`].
    pub fn delete_cache_base(&self, key: &CacheKey) -> Result<()> {
        let lock = self.acquire_cache_lock_exclusive(key)?;
        let path = self.validated_cache_base_path(key)?;
        remove_regular_nofollow(&path)?;

        let lock_path = lock.path().to_path_buf();
        let _ = fs::remove_file(&lock_path);
        drop(lock);
        Ok(())
    }

    fn validated_cache_base_path(&self, key: &CacheKey) -> Result<PathBuf> {
        resolve_single_child(self.cache_bases_dir(), &format!("{}.img", key.as_str()))
    }

    fn acquire_cache_lock_exclusive(&self, key: &CacheKey) -> Result<DiskLock> {
        DiskLock::try_acquire(self.locks_dir(), &format!("cache@{}.lock", key.as_str()))
    }

    fn acquire_cache_lock_shared(&self, key: &CacheKey) -> Result<DiskLock> {
        DiskLock::try_acquire_shared(self.locks_dir(), &format!("cache@{}.lock", key.as_str()))
    }
}

fn inspect_cache_base(key: &CacheKey, path: &Path) -> Result<CacheBaseInfo> {
    let mut file = open_regular_readonly_nofollow(path)?;
    inspect_opened_file(key, path, &mut file)
}

fn inspect_opened_file(key: &CacheKey, path: &Path, file: &mut File) -> Result<CacheBaseInfo> {
    let meta = file
        .metadata()
        .map_err(|e| DiskError::io(format!("stat cache base {}", path.display()), e))?;
    let usage = usage_from_metadata(&meta, None);
    let digest_sha256 = sha256_reader(file)
        .map_err(|e| DiskError::io(format!("hashing cache base {}", path.display()), e))?;
    Ok(CacheBaseInfo {
        key: key.clone(),
        path: path.to_path_buf(),
        digest_sha256,
        logical_bytes: usage.logical_bytes,
        allocated_bytes: usage.allocated_bytes,
        block_size: usage.block_size,
    })
}

fn sha256_reader(reader: &mut impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_LEN];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const INIT: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    const fn new() -> Self {
        Self {
            state: Self::INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            Self::compress(&mut self.state, block);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = u128::from(self.total_bytes).wrapping_mul(8).to_be_bytes();
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len[8..16]);
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            let _ = write!(out, "{word:08x}");
        }
        out
    }

    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for (slot, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter().take(16)) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k_i, &w_i) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k_i)
                .wrapping_add(w_i);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            Sha256::new().finalize_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h = Sha256::new();
        h.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            h.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let mut h = Sha256::new();
        let million_a = vec![b'a'; 1_000_000];
        h.update(&million_a[..12345]);
        h.update(&million_a[12345..]);
        assert_eq!(
            h.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn import_and_open_cache_base_enforce_sha256_overwrite_and_readonly() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let store = DiskStore::open(tmp.path().join("store")).unwrap();
        let key = CacheKey::try_new("cargo-hydration").unwrap();

        let src1 = tmp.path().join("src1.img");
        fs::write(&src1, [0xAA_u8; 8192]).unwrap();
        let mut h1 = Sha256::new();
        h1.update(&[0xAA_u8; 8192]);
        let sha1 = h1.finalize_hex();

        store
            .import_cache_base(
                &key,
                &src1,
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
                OverwritePolicy::FailIfExists,
            )
            .unwrap_err();
        assert!(!store.cache_base_path(&key).exists());

        let info = store
            .import_cache_base(&key, &src1, Some(&sha1), OverwritePolicy::FailIfExists)
            .unwrap();
        assert_eq!(info.digest_sha256, sha1);
        assert_eq!(
            fs::metadata(&info.path).unwrap().permissions().mode() & 0o777,
            CACHE_BASE_MODE
        );

        store
            .import_cache_base(&key, &src1, Some(&sha1), OverwritePolicy::FailIfExists)
            .unwrap_err();

        let src2 = tmp.path().join("src2.img");
        let payload2 = vec![0xBB_u8; 12_288];
        fs::write(&src2, &payload2).unwrap();
        let updated = store
            .import_cache_base(&key, &src2, None, OverwritePolicy::Replace)
            .unwrap();
        assert_eq!(updated.logical_bytes, 12_288);

        let (opened_info, mut fh) = store.open_cache_base_readonly(&key).unwrap();
        assert_eq!(opened_info.digest_sha256, updated.digest_sha256);
        let mut read_back = Vec::new();
        fh.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, payload2);
    }
}

//! Canonical SHA-256 bearer token hashing and constant-time digest comparison helpers.

use sha2::{Digest, Sha256};

/// Compute the 32-byte SHA-256 digest of a raw bearer token.
#[must_use]
pub fn token_sha256(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

/// Compute both the 32-byte SHA-256 digest and byte length of a raw bearer token.
#[must_use]
pub fn token_digest(token: &str) -> ([u8; 32], usize) {
    (token_sha256(token), token.len())
}

/// Constant-time comparison across two fixed 32-byte SHA-256 digests.
#[must_use]
pub fn constant_time_hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time comparison of two 32-byte SHA-256 token digests and their original byte lengths.
#[must_use]
pub fn constant_time_token_hash_eq(
    expected_digest: &[u8; 32],
    expected_len: usize,
    provided_digest: &[u8; 32],
    provided_len: usize,
) -> bool {
    constant_time_hash_eq(expected_digest, provided_digest) && expected_len == provided_len
}

/// Hash `provided` and compare it in constant time against a pre-hashed expected token.
#[must_use]
pub fn constant_time_digest_eq(
    expected_digest: &[u8; 32],
    expected_len: usize,
    provided: &str,
) -> bool {
    let (provided_digest, provided_len) = token_digest(provided);
    constant_time_token_hash_eq(
        expected_digest,
        expected_len,
        &provided_digest,
        provided_len,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_helpers_match_exact_tokens_only() {
        let (digest, len) = token_digest("secret-token-123");
        assert!(constant_time_digest_eq(&digest, len, "secret-token-123"));
        assert!(!constant_time_digest_eq(&digest, len, "secret-token-124"));
        assert!(!constant_time_digest_eq(&digest, len, "secret-token-12"));
        assert!(!constant_time_digest_eq(&digest, len, ""));

        let a = token_sha256("alpha");
        let b = token_sha256("alpha");
        let c = token_sha256("bravo");
        assert!(constant_time_hash_eq(&a, &b));
        assert!(!constant_time_hash_eq(&a, &c));
    }
}

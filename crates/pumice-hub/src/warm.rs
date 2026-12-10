//! Canonical declarative `WarmSpec` hashing and `CacheKey` refresh specifications.

pub use pumice_api::warm::{
    LABEL_WARM_SPEC_HASH, MAX_CACHE_REFRESH_TIMEOUT_SECS, MIN_CACHE_DISK_MIB, MIN_WARM_MEM_MIB,
    WarmCacheSpec, WarmSpec, sha256_normalized_script, validate_cache_key,
};

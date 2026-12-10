//! Shared API wire contracts, declarative `WarmSpec` hashing/validation, and constant-time
//! bearer token digest helpers used across `pumiced`, `pumice-hub`, and `pumice-cli`.

pub mod auth;
pub mod warm;
pub mod wire;

pub use auth::{
    constant_time_digest_eq, constant_time_hash_eq, constant_time_token_hash_eq, token_digest,
    token_sha256,
};
pub use warm::{
    LABEL_WARM_SPEC_HASH, MAX_CACHE_REFRESH_TIMEOUT_SECS, MIN_CACHE_DISK_MIB, MIN_WARM_MEM_MIB,
    WarmCacheSpec, WarmSpec, sha256_normalized_script, validate_cache_key,
};
pub use wire::{
    CreateHostSandboxReq, DEFAULT_LEASE_TOKEN_TTL_SECS, HostSandboxDiskReq, HostSandboxNetworkReq,
    MintHostLeaseTokenReq, MintHostLeaseTokenResp, NodeStatusResponse, WarmCheckpointSummary,
};

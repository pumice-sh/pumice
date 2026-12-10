use std::sync::Arc;

use pumice_disk::{CacheBaseInfo, CacheKey, DiskId};
use pumice_proto::v1::{
    CacheBaseInfo as ProtoCacheBaseInfo, DeleteCacheBaseResponse, ListCacheBasesResponse,
    PromoteCacheBaseResponse,
};

use super::{DiskManager, map_disk_error, run_blocking};
use crate::sandbox_state::SandboxError;

impl DiskManager {
    /// Promote an unattached or read-only-attached disk into an immutable `0o444` cache base
    /// volume (`PromoteCacheBase`).
    pub async fn promote_cache_base(
        &self,
        raw_source_disk_id: &str,
        raw_cache_key: &str,
    ) -> Result<PromoteCacheBaseResponse, SandboxError> {
        if raw_source_disk_id.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "source_disk_id must not be empty".to_string(),
            ));
        }
        if raw_cache_key.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "cache_key must not be empty".to_string(),
            ));
        }
        let src_id = DiskId::try_new(raw_source_disk_id)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid source_disk_id: {e}")))?;
        let key = CacheKey::try_new(raw_cache_key)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid cache_key: {e}")))?;

        let maint = self.acquire_maint(
            src_id.as_str(),
            "promote_cache",
            false,
            "cannot promote cache base while source disk is attached read-write; detach or use read-only attachment",
        )?;

        let store = Arc::clone(&self.store);
        let info = run_blocking(move || {
            let _maint = maint;
            store
                .promote_cache_base(&src_id, &key)
                .map_err(map_disk_error)
        })
        .await?;

        Ok(PromoteCacheBaseResponse {
            cache: Some(map_cache_base_info(info)),
        })
    }

    /// List all immutable `0o444` cache base volumes (`ListCacheBases`).
    pub async fn list_cache_bases(&self) -> Result<ListCacheBasesResponse, SandboxError> {
        let store = Arc::clone(&self.store);
        let caches = run_blocking(move || store.list_cache_bases().map_err(map_disk_error)).await?;
        Ok(ListCacheBasesResponse {
            caches: caches.into_iter().map(map_cache_base_info).collect(),
        })
    }

    /// Delete an immutable `0o444` cache base volume (`DeleteCacheBase`).
    pub async fn delete_cache_base(
        &self,
        raw_cache_key: &str,
    ) -> Result<DeleteCacheBaseResponse, SandboxError> {
        if raw_cache_key.is_empty() {
            return Err(SandboxError::InvalidArgument(
                "cache_key must not be empty".to_string(),
            ));
        }
        let key = CacheKey::try_new(raw_cache_key)
            .map_err(|e| SandboxError::InvalidArgument(format!("invalid cache_key: {e}")))?;

        let store = Arc::clone(&self.store);
        let key_clone = key.clone();
        run_blocking(move || store.delete_cache_base(&key_clone).map_err(map_disk_error)).await?;

        Ok(DeleteCacheBaseResponse {
            cache_key: key.as_str().to_string(),
            deleted: true,
        })
    }
}

fn map_cache_base_info(info: CacheBaseInfo) -> ProtoCacheBaseInfo {
    ProtoCacheBaseInfo {
        key: info.key.as_str().to_string(),
        digest_sha256: info.digest_sha256,
        logical_bytes: info.logical_bytes,
        allocated_bytes: info.allocated_bytes,
        block_size: info.block_size,
    }
}

//! Host-side Copy-on-Write (CoW) persistent workspace disk tier for Pumice.
//!
//! Provides sparse ext4 raw disk creation, O(1) `FICLONE` reflink snapshots and clones with
//! automatic `SEEK_DATA`/`SEEK_HOLE` sparse-copy fallback, atomic snapshot rollback,
//! logical vs. physical (`st_blocks * 512`) quota accounting, and advisory `flock` locking.

mod cache;
mod cow;
mod error;
mod format;
mod lock;
mod path_guard;
mod store;
mod types;

pub use cache::{CacheBaseInfo, CacheKey};
pub use cow::{clone_image, clone_image_sparse_only, file_usage};
pub use error::{DiskError, Result};
pub use format::{DiskFormatter, MkfsExt4Formatter};
pub use lock::DiskLock;
pub use store::DiskStore;
pub use types::{
    CloneMethod, CloneReport, DiskFormatOptions, DiskId, DiskInfo, DiskStoreConfig, DiskUsage,
    OverwritePolicy, SnapshotId,
};

const _: () = {
    const fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<DiskError>();
    assert_send_sync::<DiskStore>();
    assert_send_sync::<DiskStoreConfig>();
    assert_send_sync::<DiskId>();
    assert_send_sync::<SnapshotId>();
    assert_send_sync::<DiskInfo>();
    assert_send_sync::<DiskUsage>();
    assert_send_sync::<DiskFormatOptions>();
    assert_send_sync::<CloneMethod>();
    assert_send_sync::<CloneReport>();
    assert_send_sync::<OverwritePolicy>();
    assert_send_sync::<CacheBaseInfo>();
    assert_send_sync::<CacheKey>();
    assert_send_sync::<DiskLock>();
    assert_send_sync::<MkfsExt4Formatter>();
};

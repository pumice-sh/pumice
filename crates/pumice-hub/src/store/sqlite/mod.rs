//! Embedded SQLite WAL implementation of [`FleetStore`].

mod hosts;
mod leases;
mod policies;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, params};

use crate::state::{HostState, LeaseState};

use super::{
    ApiTokenRecord, FleetStore, HostArtifact, HostHeartbeatUpdate, HostRecord, LeaseRecord,
    NewHostRecord, NewLeaseRecord, OidcPolicyRecord, StoreError, StoreResult, now_unix_ms,
};

const SCHEMA_V1: &str = r"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    host_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    auth_token_ref TEXT NOT NULL,
    ca_cert_pem TEXT,
    state TEXT NOT NULL,
    arch TEXT NOT NULL,
    labels_json TEXT NOT NULL,
    mem_total_mib INTEGER NOT NULL DEFAULT 0,
    mem_available_mib INTEGER NOT NULL DEFAULT 0,
    mem_reserve_mib INTEGER NOT NULL DEFAULT 1024,
    active_sandboxes INTEGER NOT NULL DEFAULT 0,
    max_sandboxes INTEGER NOT NULL DEFAULT 64,
    spare_pool_warm INTEGER NOT NULL DEFAULT 0,
    ficlone_supported INTEGER NOT NULL DEFAULT 0,
    last_heartbeat_ms INTEGER,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS host_artifacts (
    host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    artifact_key TEXT NOT NULL,
    checkpoint_id TEXT,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (host_id, kind, artifact_key)
);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    state TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    owner_subject TEXT NOT NULL DEFAULT '',
    owner_kind TEXT NOT NULL DEFAULT '',
    repo TEXT,
    pr_number INTEGER,
    host_id TEXT REFERENCES hosts(host_id) ON DELETE SET NULL,
    sandbox_id TEXT,
    workspace_branch TEXT,
    host_token_id TEXT,
    access_mode TEXT NOT NULL,
    cache_mode TEXT NOT NULL,
    mem_mib INTEGER NOT NULL,
    vcpu INTEGER NOT NULL,
    ttl_secs INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(org_id, owner_subject, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_leases_active_repo ON leases(org_id, state, repo, pr_number);
CREATE INDEX IF NOT EXISTS idx_leases_host_state ON leases(host_id, state);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    token_sha256 BLOB NOT NULL UNIQUE,
    allowed_tiers_json TEXT NOT NULL,
    expires_at_ms INTEGER,
    revoked_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_policies (
    policy_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    repo_pattern TEXT NOT NULL,
    events_json TEXT NOT NULL,
    ref_pattern TEXT,
    workflow_ref_pattern TEXT,
    target_tier TEXT NOT NULL,
    egress_profile TEXT NOT NULL,
    cache_mode TEXT NOT NULL,
    max_concurrent_per_repo INTEGER NOT NULL,
    max_concurrent_per_pr INTEGER NOT NULL,
    max_lease_ttl_secs INTEGER NOT NULL,
    max_vcpu INTEGER NOT NULL,
    max_mem_mib INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL
);
";

/// Thread-safe SQLite WAL store for `pumice-hub`.
#[derive(Debug)]
pub struct SqliteFleetStore {
    conn: Mutex<Connection>,
}

impl SqliteFleetStore {
    /// Open or initialize a SQLite WAL database at `path` (or `:memory:` in tests).
    ///
    /// # Errors
    /// Returns [`StoreError::Backend`] if creating directories, setting pragmas, or migrating fails.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let path_ref = path.as_ref();
        if path_ref != Path::new(":memory:")
            && let Some(parent) = path_ref.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| StoreError::Backend(format!("create db dir: {e}")))?;
        }
        let conn = Connection::open(path_ref)
            .map_err(|e| StoreError::Backend(format!("open sqlite db: {e}")))?;
        Self::init_connection(conn)
    }

    /// Open an isolated in-memory SQLite database for tests.
    ///
    /// # Errors
    /// Returns [`StoreError::Backend`] if initialization fails.
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| StoreError::Backend(format!("open memory db: {e}")))?;
        Self::init_connection(conn)
    }

    fn init_connection(conn: Connection) -> StoreResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| StoreError::Backend(format!("sqlite pragma: {e}")))?;
        conn.execute_batch(SCHEMA_V1)
            .map_err(|e| StoreError::Backend(format!("sqlite schema migration: {e}")))?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
            params![1_i64, to_i64(now_unix_ms())?],
        )
        .map_err(map_sqlite_err)?;

        Self::migrate_v2_lease_ownership(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn migrate_v2_lease_ownership(conn: &Connection) -> StoreResult<()> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(leases)")
            .map_err(map_sqlite_err)?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_sqlite_err)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(map_sqlite_err)?;
        if !cols.iter().any(|c| c == "owner_subject") {
            conn.execute(
                "ALTER TABLE leases ADD COLUMN owner_subject TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(map_sqlite_err)?;
        }
        if !cols.iter().any(|c| c == "owner_kind") {
            conn.execute(
                "ALTER TABLE leases ADD COLUMN owner_kind TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(map_sqlite_err)?;
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_leases_org_owner_idem ON leases(org_id, owner_subject, idempotency_key)",
            [],
        )
        .map_err(map_sqlite_err)?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
            params![2_i64, to_i64(now_unix_ms())?],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub(super) fn lock_conn(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Backend("sqlite mutex poisoned".to_owned()))
    }
}

pub(super) fn map_sqlite_err(err: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, _) = &err
        && inner.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::AlreadyExists(err.to_string());
    }
    StoreError::Backend(err.to_string())
}

pub(super) fn to_i64(v: u64) -> StoreResult<i64> {
    i64::try_from(v).map_err(|_| StoreError::InvalidInput(format!("integer {v} exceeds i64")))
}

pub(super) fn to_u64(v: i64) -> StoreResult<u64> {
    u64::try_from(v).map_err(|_| StoreError::Backend(format!("negative integer {v} in db")))
}

pub(super) fn to_u32(v: i64) -> StoreResult<u32> {
    u32::try_from(v).map_err(|_| StoreError::Backend(format!("out-of-range u32 {v} in db")))
}

impl FleetStore for SqliteFleetStore {
    fn enroll_host(&self, host: NewHostRecord) -> StoreResult<HostRecord> {
        hosts::enroll_host(self, host)
    }

    fn get_host(&self, host_id: &str) -> StoreResult<HostRecord> {
        hosts::get_host(self, host_id)
    }

    fn list_hosts(&self, org_id: Option<&str>) -> StoreResult<Vec<HostRecord>> {
        hosts::list_hosts(self, org_id)
    }

    fn delete_host(&self, host_id: &str) -> StoreResult<()> {
        hosts::delete_host(self, host_id)
    }

    fn transition_host_state(
        &self,
        host_id: &str,
        expected: HostState,
        next: HostState,
    ) -> StoreResult<HostRecord> {
        hosts::transition_host_state(self, host_id, expected, next)
    }

    fn record_heartbeat(&self, update: HostHeartbeatUpdate) -> StoreResult<HostRecord> {
        hosts::record_heartbeat(self, update)
    }

    fn mark_stale_hosts_offline(&self, cutoff_ms: u64) -> StoreResult<usize> {
        hosts::mark_stale_hosts_offline(self, cutoff_ms)
    }

    fn list_host_artifacts(&self, host_id: &str) -> StoreResult<Vec<HostArtifact>> {
        hosts::list_host_artifacts(self, host_id)
    }

    fn list_all_host_artifacts(&self) -> StoreResult<BTreeMap<String, Vec<HostArtifact>>> {
        hosts::list_all_host_artifacts(self)
    }

    fn create_or_get_lease_with_quota(
        &self,
        req: NewLeaseRecord,
    ) -> StoreResult<(LeaseRecord, bool)> {
        leases::create_or_get_lease_with_quota(self, req)
    }

    fn get_lease(&self, lease_id: &str) -> StoreResult<LeaseRecord> {
        leases::get_lease(self, lease_id)
    }

    fn list_leases(&self, org_id: Option<&str>) -> StoreResult<Vec<LeaseRecord>> {
        leases::list_leases(self, org_id)
    }

    fn place_lease(&self, lease_id: &str, host_id: &str, mem_mib: u64) -> StoreResult<LeaseRecord> {
        leases::place_lease(self, lease_id, host_id, mem_mib)
    }

    fn mark_lease_running(
        &self,
        lease_id: &str,
        sandbox_id: &str,
        host_token_id: &str,
    ) -> StoreResult<LeaseRecord> {
        leases::mark_lease_running(self, lease_id, sandbox_id, host_token_id)
    }

    fn transition_lease_state(
        &self,
        lease_id: &str,
        expected: LeaseState,
        next: LeaseState,
    ) -> StoreResult<LeaseRecord> {
        leases::transition_lease_state(self, lease_id, expected, next)
    }

    fn list_expired_active_leases(&self, now_ms: u64) -> StoreResult<Vec<LeaseRecord>> {
        leases::list_expired_active_leases(self, now_ms)
    }

    fn list_placed_lease_loads(&self) -> StoreResult<BTreeMap<String, (u32, u64)>> {
        leases::list_placed_lease_loads(self)
    }

    fn insert_api_token(&self, token: ApiTokenRecord) -> StoreResult<()> {
        policies::insert_api_token(self, token)
    }

    fn find_api_token_by_sha256(&self, digest: &[u8; 32]) -> StoreResult<Option<ApiTokenRecord>> {
        policies::find_api_token_by_sha256(self, digest)
    }

    fn list_api_tokens(&self, org_id: Option<&str>) -> StoreResult<Vec<ApiTokenRecord>> {
        policies::list_api_tokens(self, org_id)
    }

    fn revoke_api_token(
        &self,
        org_id: &str,
        token_id: &str,
        revoked_at_ms: u64,
    ) -> StoreResult<bool> {
        policies::revoke_api_token(self, org_id, token_id, revoked_at_ms)
    }

    fn insert_oidc_policy(&self, policy: OidcPolicyRecord) -> StoreResult<OidcPolicyRecord> {
        policies::insert_oidc_policy(self, policy)
    }

    fn list_oidc_policies(&self, org_id: Option<&str>) -> StoreResult<Vec<OidcPolicyRecord>> {
        policies::list_oidc_policies(self, org_id)
    }

    fn delete_oidc_policy(&self, org_id: &str, policy_id: &str) -> StoreResult<bool> {
        policies::delete_oidc_policy(self, org_id, policy_id)
    }
}

#[cfg(test)]
mod tests {
    use crate::state::{AccessMode, CacheMode};
    use crate::store::{ArtifactKind, DEFAULT_ORG_ID};

    use super::*;

    #[test]
    fn host_enrollment_heartbeat_drain_and_lease_idempotency_quota() {
        let store = SqliteFleetStore::open_in_memory().unwrap();
        let host = store
            .enroll_host(NewHostRecord {
                host_id: "host-a".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                endpoint_url: "http://127.0.0.1:9001".to_owned(),
                auth_token_ref: "env:HOST_A_TOK".to_owned(),
                ca_cert_pem: None,
                arch: "x86_64".to_owned(),
                labels: BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]),
                max_sandboxes: 16,
                mem_reserve_mib: 1024,
            })
            .unwrap();
        assert_eq!(host.state, HostState::Enrolling);

        let hb = store
            .record_heartbeat(HostHeartbeatUpdate {
                host_id: "host-a".to_owned(),
                arch: "x86_64".to_owned(),
                labels: BTreeMap::from([("tier".to_owned(), "untrusted-pr".to_owned())]),
                mem_total_mib: 65536,
                mem_available_mib: 40000,
                mem_reserve_mib: 1024,
                active_sandboxes: 1,
                max_sandboxes: 16,
                spare_pool_warm: 2,
                ficlone_supported: true,
                artifacts: vec![HostArtifact {
                    kind: ArtifactKind::WarmC0,
                    artifact_key: "sha256:warm1".to_owned(),
                    checkpoint_id: Some("cp-c0".to_owned()),
                }],
                ready_for_work: true,
                observed_at_ms: 1000,
            })
            .unwrap();
        assert_eq!(hb.state, HostState::Ready);
        assert_eq!(store.list_host_artifacts("host-a").unwrap().len(), 1);

        let drained = store
            .transition_host_state("host-a", HostState::Ready, HostState::Draining)
            .unwrap();
        assert_eq!(drained.state, HostState::Draining);
        assert_eq!(store.mark_stale_hosts_offline(2000).unwrap(), 1);
        assert_eq!(
            store.get_host("host-a").unwrap().state,
            HostState::DrainingOffline
        );

        let (l1, created) = store
            .create_or_get_lease_with_quota(NewLeaseRecord {
                lease_id: "ls-1".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                idempotency_key: "gh-run-1-job-1".to_owned(),
                principal_kind: "oidc".to_owned(),
                owner_subject: "oidc:repo:pumice-sh/pumice:pull_request:pr:42".to_owned(),
                owner_kind: "oidc".to_owned(),
                repo: Some("pumice-sh/pumice".to_owned()),
                pr_number: Some(42),
                workspace_branch: Some("pr/42".to_owned()),
                access_mode: AccessMode::Proxy,
                cache_mode: CacheMode::Ro,
                mem_mib: 512,
                vcpu: 2,
                ttl_secs: 600,
                expires_at_ms: now_unix_ms() + 600_000,
                max_concurrent_per_repo: Some(5),
                max_concurrent_per_pr: Some(1),
            })
            .unwrap();
        assert!(created);
        assert_eq!(l1.state, LeaseState::Pending);

        let (l1_dup, created_dup) = store
            .create_or_get_lease_with_quota(NewLeaseRecord {
                lease_id: "ls-different".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                idempotency_key: "gh-run-1-job-1".to_owned(),
                principal_kind: "oidc".to_owned(),
                owner_subject: "oidc:repo:pumice-sh/pumice:pull_request:pr:42".to_owned(),
                owner_kind: "oidc".to_owned(),
                repo: Some("pumice-sh/pumice".to_owned()),
                pr_number: Some(42),
                workspace_branch: Some("pr/42".to_owned()),
                access_mode: AccessMode::Proxy,
                cache_mode: CacheMode::Ro,
                mem_mib: 512,
                vcpu: 2,
                ttl_secs: 600,
                expires_at_ms: now_unix_ms() + 600_000,
                max_concurrent_per_repo: Some(5),
                max_concurrent_per_pr: Some(1),
            })
            .unwrap();
        assert!(!created_dup);
        assert_eq!(l1_dup.lease_id, "ls-1");

        let err = store
            .create_or_get_lease_with_quota(NewLeaseRecord {
                lease_id: "ls-2".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                idempotency_key: "gh-run-2-job-1".to_owned(),
                principal_kind: "oidc".to_owned(),
                owner_subject: "oidc:repo:pumice-sh/pumice:pull_request:pr:42".to_owned(),
                owner_kind: "oidc".to_owned(),
                repo: Some("pumice-sh/pumice".to_owned()),
                pr_number: Some(42),
                workspace_branch: Some("pr/42".to_owned()),
                access_mode: AccessMode::Proxy,
                cache_mode: CacheMode::Ro,
                mem_mib: 512,
                vcpu: 2,
                ttl_secs: 600,
                expires_at_ms: now_unix_ms() + 600_000,
                max_concurrent_per_repo: Some(5),
                max_concurrent_per_pr: Some(1),
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::QuotaExceeded(_)));
    }

    #[test]
    fn migrates_legacy_v1_leases_table_and_scopes_idempotency_by_owner() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("legacy-v1.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);
                 CREATE TABLE leases (
                     lease_id TEXT PRIMARY KEY,
                     org_id TEXT NOT NULL,
                     idempotency_key TEXT NOT NULL,
                     state TEXT NOT NULL,
                     principal_kind TEXT NOT NULL,
                     repo TEXT,
                     pr_number INTEGER,
                     host_id TEXT,
                     sandbox_id TEXT,
                     workspace_branch TEXT,
                     host_token_id TEXT,
                     access_mode TEXT NOT NULL,
                     cache_mode TEXT NOT NULL,
                     mem_mib INTEGER NOT NULL,
                     vcpu INTEGER NOT NULL,
                     ttl_secs INTEGER NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     created_at_ms INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 INSERT INTO leases (
                     lease_id, org_id, idempotency_key, state, principal_kind, access_mode,
                     cache_mode, mem_mib, vcpu, ttl_secs, expires_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (
                     'ls-legacy', 'default', 'k-old', 'COMPLETED', 'oidc', 'PROXY',
                     'RO', 512, 2, 600, 1000, 1000, 1000
                 );",
            )
            .unwrap();
        }

        // Open twice to prove migration is idempotent.
        let store = SqliteFleetStore::open(&db_path).unwrap();
        let legacy = store.get_lease("ls-legacy").unwrap();
        assert_eq!(legacy.owner_subject, "");
        assert_eq!(legacy.owner_kind, "");
        drop(store);

        let store2 = SqliteFleetStore::open(&db_path).unwrap();
        assert_eq!(store2.get_lease("ls-legacy").unwrap().lease_id, "ls-legacy");

        // Fresh DB allows two different owners in the same org to use the same idempotency_key.
        let fresh = SqliteFleetStore::open_in_memory().unwrap();
        let (a, created_a) = fresh
            .create_or_get_lease_with_quota(NewLeaseRecord {
                lease_id: "ls-a".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                idempotency_key: "shared-idem".to_owned(),
                principal_kind: "oidc".to_owned(),
                owner_subject: "oidc:repo:acme/app:pull_request:pr:1".to_owned(),
                owner_kind: "oidc".to_owned(),
                repo: Some("acme/app".to_owned()),
                pr_number: Some(1),
                workspace_branch: None,
                access_mode: AccessMode::Proxy,
                cache_mode: CacheMode::Ro,
                mem_mib: 512,
                vcpu: 2,
                ttl_secs: 600,
                expires_at_ms: now_unix_ms() + 600_000,
                max_concurrent_per_repo: Some(4),
                max_concurrent_per_pr: Some(2),
            })
            .unwrap();
        assert!(created_a);

        let (b, created_b) = fresh
            .create_or_get_lease_with_quota(NewLeaseRecord {
                lease_id: "ls-b".to_owned(),
                org_id: DEFAULT_ORG_ID.to_owned(),
                idempotency_key: "shared-idem".to_owned(),
                principal_kind: "oidc".to_owned(),
                owner_subject: "oidc:repo:acme/app:pull_request:pr:2".to_owned(),
                owner_kind: "oidc".to_owned(),
                repo: Some("acme/app".to_owned()),
                pr_number: Some(2),
                workspace_branch: None,
                access_mode: AccessMode::Proxy,
                cache_mode: CacheMode::Ro,
                mem_mib: 512,
                vcpu: 2,
                ttl_secs: 600,
                expires_at_ms: now_unix_ms() + 600_000,
                max_concurrent_per_repo: Some(4),
                max_concurrent_per_pr: Some(2),
            })
            .unwrap();
        assert!(created_b);
        assert_ne!(a.lease_id, b.lease_id);
    }
}

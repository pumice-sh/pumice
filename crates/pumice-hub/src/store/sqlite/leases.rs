use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::state::{AccessMode, CacheMode, LeaseState};
use crate::store::{LeaseRecord, NewLeaseRecord, StoreError, StoreResult, now_unix_ms};

use super::{SqliteFleetStore, map_sqlite_err, to_i64, to_u32, to_u64};

const LEASE_COLS: &str = "lease_id, org_id, idempotency_key, state, principal_kind, owner_subject, owner_kind, \
    repo, pr_number, host_id, sandbox_id, workspace_branch, host_token_id, access_mode, cache_mode, \
    mem_mib, vcpu, ttl_secs, expires_at_ms, created_at_ms, updated_at_ms";

fn parse_lease_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LeaseRecord> {
    let state_str: String = row.get(3)?;
    let state = LeaseState::parse(&state_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown LeaseState `{state_str}`").into(),
        )
    })?;
    let access_str: String = row.get(13)?;
    let access_mode = AccessMode::parse(&access_str).unwrap_or(AccessMode::Hybrid);
    let cache_str: String = row.get(14)?;
    let cache_mode = CacheMode::parse(&cache_str).unwrap_or(CacheMode::Ro);

    Ok(LeaseRecord {
        lease_id: row.get(0)?,
        org_id: row.get(1)?,
        idempotency_key: row.get(2)?,
        state,
        principal_kind: row.get(4)?,
        owner_subject: row.get(5)?,
        owner_kind: row.get(6)?,
        repo: row.get(7)?,
        pr_number: row
            .get::<_, Option<i64>>(8)?
            .and_then(|v| u64::try_from(v).ok()),
        host_id: row.get(9)?,
        sandbox_id: row.get(10)?,
        workspace_branch: row.get(11)?,
        host_token_id: row.get(12)?,
        access_mode,
        cache_mode,
        mem_mib: u64::try_from(row.get::<_, i64>(15)?).unwrap_or(0),
        vcpu: u32::try_from(row.get::<_, i64>(16)?).unwrap_or(1),
        ttl_secs: u64::try_from(row.get::<_, i64>(17)?).unwrap_or(0),
        expires_at_ms: u64::try_from(row.get::<_, i64>(18)?).unwrap_or(0),
        created_at_ms: u64::try_from(row.get::<_, i64>(19)?).unwrap_or(0),
        updated_at_ms: u64::try_from(row.get::<_, i64>(20)?).unwrap_or(0),
    })
}

pub(super) fn create_or_get_lease_with_quota(
    store: &SqliteFleetStore,
    req: NewLeaseRecord,
) -> StoreResult<(LeaseRecord, bool)> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;

    let find_sql = format!(
        "SELECT {LEASE_COLS} FROM leases WHERE org_id = ?1 AND owner_subject = ?2 AND idempotency_key = ?3"
    );
    if let Some(existing) = tx
        .query_row(
            &find_sql,
            params![req.org_id, req.owner_subject, req.idempotency_key],
            parse_lease_row,
        )
        .optional()
        .map_err(map_sqlite_err)?
    {
        tx.commit().map_err(map_sqlite_err)?;
        return Ok((existing, false));
    }

    if let Some(max_repo) = req.max_concurrent_per_repo
        && let Some(ref repo) = req.repo
    {
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM leases
                 WHERE org_id = ?1 AND repo = ?2 AND state IN ('PENDING', 'PLACED', 'RUNNING')",
                params![req.org_id, repo],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if to_u32(count)? >= max_repo {
            return Err(StoreError::QuotaExceeded(format!(
                "repo `{repo}` active lease limit ({max_repo}) reached"
            )));
        }
    }

    if let Some(max_pr) = req.max_concurrent_per_pr
        && let (Some(repo), Some(pr)) = (req.repo.as_ref(), req.pr_number)
    {
        let count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM leases
                 WHERE org_id = ?1 AND repo = ?2 AND pr_number = ?3
                   AND state IN ('PENDING', 'PLACED', 'RUNNING')",
                params![req.org_id, repo, to_i64(pr)?],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if to_u32(count)? >= max_pr {
            return Err(StoreError::QuotaExceeded(format!(
                "PR `{repo}#{pr}` active lease limit ({max_pr}) reached"
            )));
        }
    }

    let now = now_unix_ms();
    let pr_i64 = req.pr_number.map(to_i64).transpose()?;
    tx.execute(
        "INSERT INTO leases (
            lease_id, org_id, idempotency_key, state, principal_kind, owner_subject, owner_kind,
            repo, pr_number, workspace_branch, access_mode, cache_mode, mem_mib, vcpu, ttl_secs,
            expires_at_ms, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
        params![
            req.lease_id,
            req.org_id,
            req.idempotency_key,
            LeaseState::Pending.as_str(),
            req.principal_kind,
            req.owner_subject,
            req.owner_kind,
            req.repo,
            pr_i64,
            req.workspace_branch,
            req.access_mode.as_str(),
            req.cache_mode.as_str(),
            to_i64(req.mem_mib)?,
            i64::from(req.vcpu.max(1)),
            to_i64(req.ttl_secs)?,
            to_i64(req.expires_at_ms)?,
            to_i64(now)?,
            to_i64(now)?,
        ],
    )
    .map_err(map_sqlite_err)?;

    let get_sql = format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1");
    let rec = tx
        .query_row(&get_sql, params![req.lease_id], parse_lease_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok((rec, true))
}

pub(super) fn get_lease(store: &SqliteFleetStore, lease_id: &str) -> StoreResult<LeaseRecord> {
    let conn = store.lock_conn()?;
    let sql = format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1");
    conn.query_row(&sql, params![lease_id], parse_lease_row)
        .optional()
        .map_err(map_sqlite_err)?
        .ok_or_else(|| StoreError::NotFound(format!("lease `{lease_id}`")))
}

pub(super) fn list_leases(
    store: &SqliteFleetStore,
    org_id: Option<&str>,
) -> StoreResult<Vec<LeaseRecord>> {
    let conn = store.lock_conn()?;
    let mut out = Vec::new();
    if let Some(org) = org_id {
        let sql = format!(
            "SELECT {LEASE_COLS} FROM leases WHERE org_id = ?1 ORDER BY created_at_ms DESC"
        );
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![org], parse_lease_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    } else {
        let sql = format!("SELECT {LEASE_COLS} FROM leases ORDER BY created_at_ms DESC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], parse_lease_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    }
    Ok(out)
}

pub(super) fn place_lease(
    store: &SqliteFleetStore,
    lease_id: &str,
    host_id: &str,
    mem_mib: u64,
) -> StoreResult<LeaseRecord> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let now = to_i64(now_unix_ms())?;
    let changed = tx
        .execute(
            "UPDATE leases SET state = 'PLACED', host_id = ?1, mem_mib = ?2, updated_at_ms = ?3
             WHERE lease_id = ?4 AND state = 'PENDING'",
            params![host_id, to_i64(mem_mib)?, now, lease_id],
        )
        .map_err(map_sqlite_err)?;
    if changed == 0 {
        return Err(StoreError::InvalidTransition(format!(
            "lease `{lease_id}` is not in PENDING state"
        )));
    }
    let sql = format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1");
    let rec = tx
        .query_row(&sql, params![lease_id], parse_lease_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn mark_lease_running(
    store: &SqliteFleetStore,
    lease_id: &str,
    sandbox_id: &str,
    host_token_id: &str,
) -> StoreResult<LeaseRecord> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let now = to_i64(now_unix_ms())?;
    let changed = tx
        .execute(
            "UPDATE leases SET state = 'RUNNING', sandbox_id = ?1, host_token_id = ?2, updated_at_ms = ?3
             WHERE lease_id = ?4 AND state = 'PLACED'",
            params![sandbox_id, host_token_id, now, lease_id],
        )
        .map_err(map_sqlite_err)?;
    if changed == 0 {
        return Err(StoreError::InvalidTransition(format!(
            "lease `{lease_id}` is not in PLACED state"
        )));
    }
    let sql = format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1");
    let rec = tx
        .query_row(&sql, params![lease_id], parse_lease_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn transition_lease_state(
    store: &SqliteFleetStore,
    lease_id: &str,
    expected: LeaseState,
    next: LeaseState,
) -> StoreResult<LeaseRecord> {
    if !expected.can_transition_to(next) {
        return Err(StoreError::InvalidTransition(format!(
            "lease state transition `{expected} -> {next}` is invalid"
        )));
    }
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let changed = tx
        .execute(
            "UPDATE leases SET state = ?1, updated_at_ms = ?2 WHERE lease_id = ?3 AND state = ?4",
            params![
                next.as_str(),
                to_i64(now_unix_ms())?,
                lease_id,
                expected.as_str()
            ],
        )
        .map_err(map_sqlite_err)?;
    if changed == 0 {
        let exists: Option<String> = tx
            .query_row(
                "SELECT state FROM leases WHERE lease_id = ?1",
                params![lease_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        return match exists {
            None => Err(StoreError::NotFound(format!("lease `{lease_id}`"))),
            Some(actual) => Err(StoreError::InvalidTransition(format!(
                "expected lease `{lease_id}` in state `{expected}`, found `{actual}`"
            ))),
        };
    }
    let sql = format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1");
    let rec = tx
        .query_row(&sql, params![lease_id], parse_lease_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn list_expired_active_leases(
    store: &SqliteFleetStore,
    now_ms: u64,
) -> StoreResult<Vec<LeaseRecord>> {
    let conn = store.lock_conn()?;
    let sql = format!(
        "SELECT {LEASE_COLS} FROM leases
         WHERE state IN ('PENDING', 'PLACED', 'RUNNING') AND expires_at_ms <= ?1
         ORDER BY expires_at_ms ASC"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![to_i64(now_ms)?], parse_lease_row)
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(map_sqlite_err)?);
    }
    Ok(out)
}

pub(super) fn list_placed_lease_loads(
    store: &SqliteFleetStore,
) -> StoreResult<BTreeMap<String, (u32, u64)>> {
    let conn = store.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT host_id, COUNT(*), COALESCE(SUM(mem_mib), 0) FROM leases
             WHERE host_id IS NOT NULL AND state = 'PLACED'
             GROUP BY host_id",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (host_id, count, mem) = row.map_err(map_sqlite_err)?;
        out.insert(host_id, (to_u32(count)?, to_u64(mem)?));
    }
    Ok(out)
}

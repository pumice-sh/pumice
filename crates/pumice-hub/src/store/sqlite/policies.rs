use rusqlite::{OptionalExtension, params};

use crate::state::{ApiRole, CacheMode};
use crate::store::{ApiTokenRecord, OidcPolicyRecord, StoreError, StoreResult};

use super::{SqliteFleetStore, map_sqlite_err, to_i64};

fn parse_api_token_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ApiTokenRecord> {
    let role_str: String = row.get(3)?;
    let role = ApiRole::parse(&role_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            format!("unknown ApiRole `{role_str}`").into(),
        )
    })?;
    let digest_blob: Vec<u8> = row.get(4)?;
    let token_sha256: [u8; 32] = digest_blob.try_into().map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Blob,
            "invalid sha256 digest length".into(),
        )
    })?;
    let tiers_json: String = row.get(5)?;
    let allowed_tiers: Vec<String> = serde_json::from_str(&tiers_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(ApiTokenRecord {
        token_id: row.get(0)?,
        org_id: row.get(1)?,
        name: row.get(2)?,
        role,
        token_sha256,
        allowed_tiers,
        expires_at_ms: row
            .get::<_, Option<i64>>(6)?
            .and_then(|v| u64::try_from(v).ok()),
        revoked_at_ms: row
            .get::<_, Option<i64>>(7)?
            .and_then(|v| u64::try_from(v).ok()),
        created_at_ms: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
    })
}

fn parse_oidc_policy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OidcPolicyRecord> {
    let events_json: String = row.get(6)?;
    let events: Vec<String> = serde_json::from_str(&events_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(6, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let cache_str: String = row.get(11)?;
    let cache_mode = CacheMode::parse(&cache_str).unwrap_or(CacheMode::Ro);

    Ok(OidcPolicyRecord {
        policy_id: row.get(0)?,
        org_id: row.get(1)?,
        name: row.get(2)?,
        issuer: row.get(3)?,
        audience: row.get(4)?,
        repo_pattern: row.get(5)?,
        events,
        ref_pattern: row.get(7)?,
        workflow_ref_pattern: row.get(8)?,
        target_tier: row.get(9)?,
        egress_profile: row.get(10)?,
        cache_mode,
        max_concurrent_per_repo: u32::try_from(row.get::<_, i64>(12)?).unwrap_or(1),
        max_concurrent_per_pr: u32::try_from(row.get::<_, i64>(13)?).unwrap_or(1),
        max_lease_ttl_secs: u64::try_from(row.get::<_, i64>(14)?).unwrap_or(60),
        max_vcpu: u32::try_from(row.get::<_, i64>(15)?).unwrap_or(1),
        max_mem_mib: u64::try_from(row.get::<_, i64>(16)?).unwrap_or(256),
        enabled: row.get::<_, i64>(17)? != 0,
        created_at_ms: u64::try_from(row.get::<_, i64>(18)?).unwrap_or(0),
    })
}

pub(super) fn insert_api_token(store: &SqliteFleetStore, token: ApiTokenRecord) -> StoreResult<()> {
    let conn = store.lock_conn()?;
    let tiers_json = serde_json::to_string(&token.allowed_tiers)
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    let expires = token.expires_at_ms.map(to_i64).transpose()?;
    let revoked = token.revoked_at_ms.map(to_i64).transpose()?;
    conn.execute(
        "INSERT INTO api_tokens (
            token_id, org_id, name, role, token_sha256, allowed_tiers_json,
            expires_at_ms, revoked_at_ms, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            token.token_id,
            token.org_id,
            token.name,
            token.role.as_str(),
            token.token_sha256.as_slice(),
            tiers_json,
            expires,
            revoked,
            to_i64(token.created_at_ms)?,
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

pub(super) fn find_api_token_by_sha256(
    store: &SqliteFleetStore,
    digest: &[u8; 32],
) -> StoreResult<Option<ApiTokenRecord>> {
    let conn = store.lock_conn()?;
    conn.query_row(
        "SELECT token_id, org_id, name, role, token_sha256, allowed_tiers_json,
                expires_at_ms, revoked_at_ms, created_at_ms
         FROM api_tokens WHERE token_sha256 = ?1",
        params![digest.as_slice()],
        parse_api_token_row,
    )
    .optional()
    .map_err(map_sqlite_err)
}

pub(super) fn list_api_tokens(
    store: &SqliteFleetStore,
    org_id: Option<&str>,
) -> StoreResult<Vec<ApiTokenRecord>> {
    let conn = store.lock_conn()?;
    let mut out = Vec::new();
    let base = "SELECT token_id, org_id, name, role, token_sha256, allowed_tiers_json, \
                expires_at_ms, revoked_at_ms, created_at_ms FROM api_tokens";
    if let Some(org) = org_id {
        let sql = format!("{base} WHERE org_id = ?1 ORDER BY created_at_ms DESC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![org], parse_api_token_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    } else {
        let sql = format!("{base} ORDER BY created_at_ms DESC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], parse_api_token_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    }
    Ok(out)
}

pub(super) fn revoke_api_token(
    store: &SqliteFleetStore,
    org_id: &str,
    token_id: &str,
    revoked_at_ms: u64,
) -> StoreResult<bool> {
    let conn = store.lock_conn()?;
    let changed = conn
        .execute(
            "UPDATE api_tokens SET revoked_at_ms = ?1
             WHERE token_id = ?2 AND org_id = ?3 AND revoked_at_ms IS NULL",
            params![to_i64(revoked_at_ms)?, token_id, org_id],
        )
        .map_err(map_sqlite_err)?;
    Ok(changed > 0)
}

pub(super) fn insert_oidc_policy(
    store: &SqliteFleetStore,
    policy: OidcPolicyRecord,
) -> StoreResult<OidcPolicyRecord> {
    let conn = store.lock_conn()?;
    let events_json = serde_json::to_string(&policy.events)
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;
    conn.execute(
        "INSERT INTO oidc_policies (
            policy_id, org_id, name, issuer, audience, repo_pattern, events_json,
            ref_pattern, workflow_ref_pattern, target_tier, egress_profile, cache_mode,
            max_concurrent_per_repo, max_concurrent_per_pr, max_lease_ttl_secs,
            max_vcpu, max_mem_mib, enabled, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
        params![
            policy.policy_id,
            policy.org_id,
            policy.name,
            policy.issuer,
            policy.audience,
            policy.repo_pattern,
            events_json,
            policy.ref_pattern,
            policy.workflow_ref_pattern,
            policy.target_tier,
            policy.egress_profile,
            policy.cache_mode.as_str(),
            i64::from(policy.max_concurrent_per_repo.max(1)),
            i64::from(policy.max_concurrent_per_pr.max(1)),
            to_i64(policy.max_lease_ttl_secs)?,
            i64::from(policy.max_vcpu.max(1)),
            to_i64(policy.max_mem_mib)?,
            i64::from(policy.enabled),
            to_i64(policy.created_at_ms)?,
        ],
    )
    .map_err(map_sqlite_err)?;
    Ok(policy)
}

pub(super) fn list_oidc_policies(
    store: &SqliteFleetStore,
    org_id: Option<&str>,
) -> StoreResult<Vec<OidcPolicyRecord>> {
    let conn = store.lock_conn()?;
    let mut out = Vec::new();
    let base = "SELECT policy_id, org_id, name, issuer, audience, repo_pattern, events_json, \
                ref_pattern, workflow_ref_pattern, target_tier, egress_profile, cache_mode, \
                max_concurrent_per_repo, max_concurrent_per_pr, max_lease_ttl_secs, \
                max_vcpu, max_mem_mib, enabled, created_at_ms FROM oidc_policies";
    if let Some(org) = org_id {
        let sql = format!("{base} WHERE org_id = ?1 ORDER BY created_at_ms ASC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![org], parse_oidc_policy_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    } else {
        let sql = format!("{base} ORDER BY created_at_ms ASC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], parse_oidc_policy_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    }
    Ok(out)
}

pub(super) fn delete_oidc_policy(
    store: &SqliteFleetStore,
    org_id: &str,
    policy_id: &str,
) -> StoreResult<bool> {
    let conn = store.lock_conn()?;
    let changed = conn
        .execute(
            "DELETE FROM oidc_policies WHERE policy_id = ?1 AND org_id = ?2",
            params![policy_id, org_id],
        )
        .map_err(map_sqlite_err)?;
    Ok(changed > 0)
}

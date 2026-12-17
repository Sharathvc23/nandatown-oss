//! Native store transaction joining evidence CAS to the observed parent task.
//!
//! Compiled as a child of agent_state::repo to reuse its private locks, version
//! rules and upsert SQL. No replacement store, schema or ciphertext format.

use sqlx::PgPool;
use uuid::Uuid;

use super::super::precondition::Precondition;
use super::{
    ENTRY_LOCK_CLASS, Entry, NewEntry, PutOutcome, Stamp, Store, UPSERT_KV, begin_locked,
    entry_versions,
};

pub(in crate::agent_state) enum BoundPut {
    Evidence(PutOutcome),
    ParentChanged { current_version: i64 },
}

pub(in crate::agent_state) async fn put(
    db: &PgPool,
    agent_id: Uuid,
    task_id: &str,
    task_version: i64,
    entry: &NewEntry<'_>,
    precondition: Precondition,
    ttl_days: i32,
) -> Result<BoundPut, sqlx::Error> {
    let task = Entry {
        agent_id,
        store: Store::Tasks,
        name: task_id,
    };
    let mut tx = begin_locked(db, task).await?;
    let parent = entry_versions(&mut tx, task).await?.current;
    if parent == 0 || parent != task_version {
        tx.rollback().await?;
        return Ok(BoundPut::ParentChanged {
            current_version: parent,
        });
    }
    let kv = Entry {
        agent_id,
        store: Store::Kv,
        name: entry.key,
    };
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(ENTRY_LOCK_CLASS)
        .bind(format!("{agent_id}/{}/{}", Store::Kv.label(), entry.key))
        .execute(&mut *tx)
        .await?;
    let versions = entry_versions(&mut tx, kv).await?;
    if !precondition.holds_for(versions.current) {
        tx.rollback().await?;
        return Ok(BoundPut::Evidence(PutOutcome::VersionConflict {
            current_version: versions.current,
        }));
    }
    let stamp: Stamp = sqlx::query_as(UPSERT_KV)
        .bind(agent_id)
        .bind(entry.key)
        .bind(entry.sealed_value)
        .bind(versions.next())
        .bind(ttl_days)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(BoundPut::Evidence(PutOutcome::Stored(stamp)))
}

/// Join native entry version locks and cipher checks to the outer consent tx.
pub(in crate::agent_state) struct ImportWrite<'a> {
    pub agent: Uuid,
    pub entry: &'a NewEntry<'a>,
    pub expected: i64,
    pub replay: Option<i64>,
    pub ttl: i32,
    pub cipher: &'a super::super::payload::PayloadCipher,
    pub value: &'a serde_json::Value,
}
pub(in crate::agent_state) async fn import_disclosure(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    write: ImportWrite<'_>,
) -> nanda_action_gate::Result<i64> {
    let ImportWrite {
        agent,
        entry,
        expected,
        replay,
        ttl,
        cipher,
        value,
    } = write;
    use nanda_action_gate::need;
    need(expected == 0, "disclosure_import_cas")?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(ENTRY_LOCK_CLASS)
        .bind(format!("{agent}/{}/{}", Store::Kv.label(), entry.key))
        .execute(&mut **tx)
        .await
        .map_err(|_| "disclosure_store_unavailable")?;
    let versions = entry_versions(
        tx,
        Entry {
            agent_id: agent,
            store: Store::Kv,
            name: entry.key,
        },
    )
    .await
    .map_err(|_| "disclosure_store_unavailable")?;
    if let Some(version) = replay {
        need(versions.current == version, "disclosure_import_cas")?;
        let sealed: String =
            sqlx::query_scalar("SELECT value FROM agent_kv WHERE agent_id=$1 AND key=$2")
                .bind(agent)
                .bind(entry.key)
                .fetch_one(&mut **tx)
                .await
                .map_err(|_| "disclosure_store_unavailable")?;
        let raw = cipher
            .open(Store::Kv, entry.key, &sealed)
            .map_err(|_| "disclosure_import_corrupt")?;
        let held: serde_json::Value =
            serde_json::from_str(raw.get()).map_err(|_| "disclosure_import_corrupt")?;
        need(&held == value, "disclosure_import_binding")?;
        return Ok(version);
    }
    need(versions.current == 0, "disclosure_import_cas")?;
    let stamp: Stamp = sqlx::query_as(UPSERT_KV)
        .bind(agent)
        .bind(entry.key)
        .bind(entry.sealed_value)
        .bind(versions.next())
        .bind(ttl)
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| "disclosure_store_unavailable")?;
    Ok(stamp.version)
}

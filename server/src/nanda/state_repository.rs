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

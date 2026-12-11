use nasiko_config::MigrationPolicy::{Compatible, Strict};
use nasiko_server::migration_policy::run;
use sqlx::{
    PgPool,
    migrate::{MigrateError, Migration, MigrationType, Migrator},
};

fn migrations(sql: &[&'static str]) -> Migrator {
    Migrator {
        migrations: sql
            .iter()
            .enumerate()
            .map(|(i, statement)| {
                Migration::new(
                    (i + 1) as i64,
                    "qualification".into(),
                    MigrationType::Simple,
                    (*statement).into(),
                    false,
                )
            })
            .collect::<Vec<_>>()
            .into(),
        ..Migrator::DEFAULT
    }
}

const BASE: &str = "CREATE TABLE probe (id BIGINT PRIMARY KEY, counter BIGINT NOT NULL); INSERT INTO probe VALUES (41, 7);";
const UPGRADE: &str = "ALTER TABLE probe ADD COLUMN label TEXT NOT NULL DEFAULT 'retained';";

#[sqlx::test(migrations = false)]
async fn populated_upgrade_preserves_state_and_strict_rollback_refuses(pool: PgPool) {
    run(&pool, migrations(&[BASE]), Strict).await.unwrap();
    run(&pool, migrations(&[BASE, UPGRADE]), Strict)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_as::<_, (i64, i64, String)>("SELECT id,counter,label FROM probe")
            .fetch_one(&pool)
            .await
            .unwrap(),
        (41, 7, "retained".into())
    );
    assert!(matches!(
        run(&pool, migrations(&[BASE]), Strict).await,
        Err(MigrateError::VersionMissing(2))
    ));
    // Existing deployments may still opt into edition compatibility.
    run(&pool, migrations(&[BASE]), Compatible).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT counter FROM probe WHERE id=41")
            .fetch_one(&pool)
            .await
            .unwrap(),
        7
    );
}

#[sqlx::test(migrations = false)]
async fn unknown_history_prevents_any_pending_migration(pool: PgPool) {
    run(&pool, migrations(&[BASE]), Strict).await.unwrap();
    sqlx::query("INSERT INTO _sqlx_migrations (version,description,success,checksum,execution_time) VALUES (999,'future',true,decode('00','hex'),0)")
        .execute(&pool).await.unwrap();
    assert!(matches!(
        run(&pool, migrations(&[BASE, "DELETE FROM probe;"]), Strict).await,
        Err(MigrateError::VersionMissing(999))
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM probe")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
}

#[sqlx::test(migrations = false)]
async fn altered_and_dirty_history_remain_refused(pool: PgPool) {
    run(&pool, migrations(&[BASE]), Strict).await.unwrap();
    for policy in [Strict, Compatible] {
        assert!(matches!(
            run(&pool, migrations(&["SELECT 1;"]), policy).await,
            Err(MigrateError::VersionMismatch(1))
        ));
    }
    sqlx::query("UPDATE _sqlx_migrations SET success=false WHERE version=1")
        .execute(&pool)
        .await
        .unwrap();
    assert!(matches!(
        run(&pool, migrations(&[BASE]), Strict).await,
        Err(MigrateError::Dirty(1))
    ));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT counter FROM probe WHERE id=41")
            .fetch_one(&pool)
            .await
            .unwrap(),
        7
    );
}

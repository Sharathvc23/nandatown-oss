# Database migration startup

`DATABASE_MIGRATION_POLICY=strict` refuses startup if `_sqlx_migrations` contains an applied version absent from the binary. This prevents starting an older or differently scoped binary against a newer database. The check runs under the existing migration lock before SQLx applies pending migrations.

Unset or `compatible` preserves edition compatibility with extra migrations. Any other value, including empty or invalid UTF-8, fails configuration. Both policies retain SQLx checksum and dirty-version checks. Strict mode does not establish semantic downgrade compatibility, reverse destructive migrations, detect an authentic stale backup or authorize restored executors.

Back up before upgrades. Keep the matching image and database snapshot together. Test the populated upgrade before rollout. Do not change migration history to make a refused binary start.

Validation: `cargo test --locked -p nasiko-config --lib` and `cargo test --locked -p nasiko-server --test migration_policy`. The latter requires a disposable Postgres `DATABASE_URL` whose user may create test databases. It exercises a populated two-version fixture, rollback refusal, unknown history before pending writes, checksum mismatch and dirty-history refusal. It does not qualify every application schema upgrade.

# Runtime qualification

- Use real Docker operations for lifecycle, restart, workspace and namespace tests. No environment-controlled early return may count as required acceptance.
- Give every live test unique resource scopes and remove only its own containers, networks and scratch. Preserve unrelated developer workloads.
- Exercise identical logical IDs in different namespaces, forged backend references, cold provider reconstruction and repeated reconciliation.
- Test both opt-in namespaced behavior and unchanged legacy behavior.
- Distinguish TCP availability from application readiness. Bound protocol probes and fail on wrong status or output; do not hide those failures with retries.
- Run `cargo test --locked -p nasiko-runtime --lib --tests` for the default suite. Explicitly run required daemon tests with `--ignored`; record the exact selection and result.

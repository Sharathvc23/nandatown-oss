# Owned-fork CI

- Target the owned acceptance branch for downstream changes. Preserve upstream sync and deployment controls.
- Exercise actual database and Docker behavior explicitly when required; skipped tests cannot satisfy a gate.
- Use disposable services and cleanup only job-owned resources. Never copy deployment credentials into fixtures.

# Configuration contracts

- New settings need an explicit default and documented invalid-value behavior. Unset optional settings must preserve current deployments.
- Avoid silently converting invalid security configuration into an unscoped or permissive mode.
- Keep credentials out of Debug, error messages, fixtures and generated documentation.
- Check every composition-root consumer when adding a field; test both parsing and the actual runtime wiring.

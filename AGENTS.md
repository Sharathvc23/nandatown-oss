# Owned runtime integration

- Preserve existing protocol, signing and deployment contracts. Optional configuration must leave legacy deployments unchanged when unset.
- Keep fixes in this owned fork. Do not push or open pull requests against upstream repositories without separate authorization.
- Inspect current source and CI before changing a contract. Use isolated branches; fetch and check the remote base before each push. Sign commits with DCO.
- Treat Docker control-plane credentials and its socket as privileged. Never expose them to workloads or include them in logs, images or test output.
- Test real lifecycle behavior when changing a provider. Unit tests alone do not prove provisioning, recovery or persistent workspace behavior.
- Keep technical documentation concise and include the exact configuration, migration boundary and verification commands.

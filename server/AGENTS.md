# Server composition

- Wire provider configuration consistently across resident execution, sandboxes, batch jobs and observability.
- Invalid security configuration must fail or disable the affected capability explicitly; never retry through a less restrictive provider.
- Preserve A2A structured parts and native signed bytes. Do not weaken owner-only harness authorization to support service agents.
- Check caller authority before side effects and before waking workloads. Model output is a proposal, not authorization.
- Provider changes require runtime tests plus server compilation and relevant integration tests. Keep upstream writes outside this scope.

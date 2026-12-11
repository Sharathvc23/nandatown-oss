# Docker provider invariants

- A configured resource namespace must scope resident containers, sandboxes, persistent memory, scratch volumes, batch cleanup and container diagnostics.
- Keep namespace prefixes disjoint, including prefix-shaped namespace names. Unset namespace preserves existing resource names; never silently adopt legacy resources into a new namespace.
- Validate sandbox provider, logical key and backend reference before any daemon operation. Foreign or forged handles must fail before inspect, attach, stop or delete.
- Reconciliation and cleanup may touch only owned resources. Validate names returned by Docker against the logical identity derived from labels.
- Parking preserves workspace data. Release removes only ephemeral scratch; deletion must not erase persistent memory unexpectedly.
- Test pure naming/validation rules and run the live namespace lifecycle tests. A shared daemon remains a host trust boundary even after resource scoping.

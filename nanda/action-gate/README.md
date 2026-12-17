# nanda-action-gate

Native selected ACT admission, original AAE decision signatures and pinned
provider ES256 fence verification. [Protocol and integration](../../docs/NANDA_ACTION_GATE.md).

Pure transitions have no I/O. Apply them to a private copy under a durable
owner lock, discard on any error, and commit before using the returned send
arguments. Reuse the native `NativeGate` server adapter for this boundary.

Reference artifacts and original source MIT notices are in `tests/reference/`.
No whole-engine, arbitrary-provider, monetary-limit or production assurance
claim is implied by the selected conformance cases.

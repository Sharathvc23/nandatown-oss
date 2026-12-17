# nanda-delegation

Bounded native parent-signed tasks, inactive broker proposals and holder-bound
request admission. [Protocol/API](../../docs/NANDA_DELEGATION.md).

Reuse the native action owner's SQL transaction. Discard partially mutated pure
state on any error. All lineage agents must also pass current native ownership
and flow-participation checks in that transaction. Offline signatures alone
never authorize a provider send.

Original Town proof and selected native framing reference artifacts, source
hashes and MIT notices are in `tests/reference`. The native formats are new
explicit versions; this is not a whole-engine compatibility claim.

# nanda-earned-scope

Optional evidence-driven autonomy guard and disagreement router on the existing
native ACT action gate. [Scope, APIs, assumptions and qualification](../../docs/NANDA_EARNED_SCOPE.md).

Pure transitions perform no I/O. Native callers use the existing owner SQL
transaction, encryption, revision check and rollback. The guard does not replace
connector permissions, HITL, policy guards, delegation or the native sender.

Calibration is a bounded Rust expression of Town #371. Observation and ticket
signatures use the existing ARP writer and sm-signing implementation. The
selected profile does not issue CalAt credentials or grant general reputation.

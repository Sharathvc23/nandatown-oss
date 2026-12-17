# nanda-disclosure

Private preparation, a separate accepted disclosure task, signed subject consent
and controlled same-control-plane native import.
[Protocol/API](../../docs/NANDA_DISCLOSURE.md).

Uses the new document criterion in `nanda-task-evidence`, the explicitly separate
COSE disclosure content type, bounded delegation signatures/holder pins, and
LOCP signed-policy verification/replay. Sum receipts keep their existing bytes.
No Python source or external execution runtime is required.

The pure import plan is not a committed import. Native callers must atomically
lock current authority, apply native encrypted KV CAS and record nonce/version;
otherwise discard all state on failure. Offline verification reports historical
evidence and never establishes current consent. Source references and original
MIT notices are in `tests/reference`.

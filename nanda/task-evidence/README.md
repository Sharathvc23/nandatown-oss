# Native task evidence

Selected ARP-compatible task receipt writers, signature/exchange verification,
independent bounded-sum assessment, operator/native task bindings and offline
COSE verification. Runs as library code in the existing Rust server; the optional
verifier command performs one offline check and exits.

See [the API, trust inputs, limits and verification commands](../../docs/NANDA_TASK_EVIDENCE.md).

The optional producer helpers reproduce recorded Python records/signatures.
Assessment compares actual output against the independently retained request;
a signed incorrect result remains unaccepted. A signature or native task's
terminal state never grants execution permission. Source/license/reference
provenance lives in `tests/reference/`. No Python runtime, private source access,
external hosted demo or paid model call is needed to consume these Rust crates.

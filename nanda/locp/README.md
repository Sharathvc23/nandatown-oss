# nanda-locp

Selected native LOCP policy/fact verification, deterministic MRR replay and a
required action guard. [Protocol/API](../../docs/NANDA_LOCP.md).

Verdicts are unsigned. Native enforcement verifies them against independently
held authority/attester scopes and exact action facts, then commits their
reference in signed AAE evidence. Use the native owner transaction; discard
partially mutated pure state on any error.

Original-library reference artifacts, hashes and MIT notice are under
`tests/reference`. No general evaluator, regulatory or production assurance is
inferred from those selected cases.

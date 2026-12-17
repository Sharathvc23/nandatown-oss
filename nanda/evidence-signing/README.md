# Exact-byte evidence signing interoperability

`nanda-evidence-signing` is an opt-in boundary for an operator-configured native
agent/key binding and a detached Ed25519 signature over original evidence bytes.
It reuses the existing Rust `sm-signing` implementation; it does not replace
`did:town`, native run grants, the native identity work in #39, or the
Python-exact serializer in `nanda-records`.

**Prototype, not independently audited.** The selected `sm-signing` Rust crate
is 0.5.0-alpha.1, with that same status upstream. This contribution provides
interoperability code and tests, not production cryptographic assurance.
It is additive and is not wired into every platform authentication path.

Optional signed COSE export/import is implemented in `cose`: `export_cose`
requires the held signer's key, and `verify_cose` preserves the original payload
and protected bytes. See [the wire contract and limits](../../docs/NANDA_EVIDENCE_EXPORT.md).
Native authenticated task binding and encrypted storage integration are
implemented in companion [PR #43](https://github.com/projnanda/nandatown-oss/pull/43).
That opt-in adapter consumes this verifier with existing native authentication
and independently held operator pins. Its tests qualify the selected task
profile; native identity/key-store work in #39 remains separate.

```rust
use nanda_evidence_signing::{Algorithm, PinnedKey, Proof};

// These values come from authenticated operator/native identity configuration,
// never from the receipt, signature, bundle or fetched DID document being offered.
let key = PinnedKey::new("native-agent-id".into(), kid.clone(), controller.clone(), public).unwrap();
let checked = key.verify_exact("native-agent-id", Proof {
    algorithm: Algorithm::Ed25519, key_id: &kid, controller: &controller,
    payload: original, signature,
}, None).unwrap();
assert_eq!(checked.payload(), original);
```

`VerifiedBytes` proves possession over those bytes only. It has no conversion to
task acceptance, a run grant or current execution permission. Apply the specific
receipt/agreement/COSE profile and its replay, revocation, freshness and task
binding checks afterward. Historical signing does not prove current authority.
The native-agent mapping itself remains the operator's trust decision.

Resolution uses `sm-signing`'s existing did:key/did:web code and selects
`assertionMethod`. It checks the exact method ID, controller, algorithm and raw
key against held pins. `None` fetch policy is offline: did:key works and did:web
refuses. Callers can supply an explicitly bounded/pinned fetch policy or an
offline DID-document snapshot. This crate opens no network connections, follows
no discovery pointer and enrolls no keys. A caller-supplied fetcher owns network
allowlists, redirects, timeouts and cache freshness. A changed did:web document
cannot replace the held key silently.

Only Ed25519 is enabled. ML-DSA algorithms refuse at this adapter boundary even
though the vendored library has optional support. Payloads are bounded at 1 MiB;
key IDs/controllers are bounded; signatures must be 64 bytes; the existing
library refuses small-order and noncanonical Ed25519 keys. Canonical JSON is
deliberately outside this API: `1.0` vs `1`, NFC vs decomposed Unicode, whitespace
and domain prefixes remain distinct signed bytes. No new normalization profile
is imposed on native evidence.

## Source and dependency selection

- Unmodified MIT-licensed Rust implementation, shared JSON vectors, LICENSE and
  SPEC from `Sharathvc23/sm-signing` commit
  `8faaf7abc25e83782055eeae40fc1bd12fccbb98` are in `vendor/sm-signing`.
  `PROVENANCE.json` records every copied file's SHA-256. Python code and generator
  scripts are excluded. This makes the owner-authorized source contribution
  usable without access to its original private repository.
- The package is excluded from workspace membership and consumed as a path
  dependency with default features disabled and only `ed25519` selected. Its
  crypto backend adds pinned dalek/curve/signature dependencies; the existing
  source manifest requires serde_json 1.0.154 and sha2 0.11.3 (patch changes from
  the base workspace's 1.0.151 and 0.11.0). The source manifest is unchanged.
- The 104 public native identity signature vectors come from #39 commit
  `97fab4b8187d6c6e77a11626f849fb78f5bf9a3a`. Only public keys, original canonical
  bytes and signatures are retained; test private seeds are omitted. The local
  provenance file records source and derived hashes. This does not land #39 or
  claim its key-store work is complete.

## Checks

```sh
cargo test --locked -p nanda-evidence-signing
cargo clippy --locked --all-targets -p nanda-evidence-signing -- --no-deps -D warnings
cargo fmt --check -p nanda-evidence-signing
cargo test --locked --manifest-path vendor/sm-signing/rust/Cargo.toml --no-default-features --features ed25519
```

The adapter tests cover all 104 native signatures and altered-byte negatives,
the shared Ed25519 verification corpus, wrong caller/key/controller/signature,
float/integer and Unicode differences, algorithm/size/weak-key refusal, and
explicit did:web trust/relationship/key pinning. Vendored library tests retain
their original corpus and feature-availability tests. No Python code or Python
CI is introduced. Runtime effects and production deployments are not tested by
this package's unit/interoperability checks.

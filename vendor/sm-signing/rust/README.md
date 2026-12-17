# sm-signing (Rust)

> **Prototype — not audited, not for production.** This crate has had no
> independent security review. Its ML-DSA backend is a third-party
> crate at 0.1.x, which is young and, as far as we know, has not been audited
> either. Use it to test interoperability,
> not to protect anything.

A Rust implementation of `sm-signing`: algorithm-agile signing (Ed25519 and
ML-DSA / FIPS 204), `did:key` / multikey encoding, and the hybrid profile
`sm-signing/hybrid/v1`, which carries an ML-DSA signature next to the Ed25519
signature of one JSON object, with verification policies, key bindings and a
binding store.

- The normative text is [`../SPEC.md`](../SPEC.md).
- The **Python package in this repository is the reference implementation**.
- The shared vectors in [`../vectors/`](../vectors/) are the **conformance
  authority**: this crate is conformant only while it produces the expected
  result for every case there (SPEC §6). `tests/vectors.rs` runs all of them.

## Build and test

```sh
cd rust
cargo test                          # unit tests + every vector case
cargo test --no-default-features    # the core with no signature backend
cargo run --example hybrid          # sign and verify a hybrid object
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

Cargo features mirror the Python extras: `ed25519` and `pq` (ML-DSA), both on
by default. The core (multicodec / `did:key`, base58, strict JSON, canonical
bytes, container parsing, policy logic) builds with `--no-default-features`.
With a backend off, `load_signer` / `verifier_for` / `generate_secret` return
`Error::BackendNotInstalled` for that suite and `verify_hybrid` reports
`backend-unavailable` for an ML-DSA entry it could otherwise check, exactly as
the Python package does when an extra is missing.

## Quick start

```rust
use serde_json::json;
use sm_signing::*;

let ed = load_signer(SigAlg::Ed25519, &generate_secret(SigAlg::Ed25519)?)?;
let pq = load_signer(SigAlg::MlDsa65, &generate_secret(SigAlg::MlDsa65)?)?;
let signers: [&dyn Signer; 1] = [pq.as_ref()];

// 1. Embed the container, entries without `sig`.
let prepared = prepare_container(&signers, true)?;
let mut object = json!({"issuer": did_key(SigAlg::Ed25519, &ed.public_key_bytes()),
                        "ext": {"pq": prepared.clone()}});
// 2-3. ML-DSA over "sm-signing/hybrid/v1\0" || canonical bytes.
object["ext"]["pq"] = complete_container(&prepared, &signers, &canonical_binding_bytes(&object)?)?;
// 4. The classical signature, over the object including the whole container.
let ed_sig = ed.sign(&canonical_binding_bytes(&object)?)?;

// Verify: the classical signature first (classical_ok), then the container.
let canonicalize = |stripped: &serde_json::Value| -> Result<Vec<u8>, CallbackError> {
    let mut o = object.clone();
    o["ext"]["pq"] = stripped.clone();
    Ok(canonical_binding_bytes(&o)?)
};
let result = verify_hybrid(
    Some(&object["ext"]["pq"]),
    Some(CanonicalSource::Function(&canonicalize)),
    &VerifyOptions { policy: Policy::Auto, ..VerifyOptions::new(true) },
)?;
assert!(result.accepted);
```

`examples/hybrid.rs` is the complete version (resolver, `pq-required`, key
binding, pinning). Under `pq-required` the ML-DSA key must come from your
resolver or a pinned binding; a key that only the object's own `pub` vouches for
is reported as `key-untrusted` (SPEC §4.3).

`canonical_binding_bytes` is the restricted serializer of SPEC §5.2 (objects,
arrays, printable-ASCII strings, safe integers). The examples use it for whole
objects for simplicity; your object type's own canonicalization is what belongs
there.

## API map (Python → Rust)

| Python | Rust |
|---|---|
| `SigAlg`, `Signer`, `Verifier` | `SigAlg` (`as_str`, `parse`), `Signer`, `Verifier` traits |
| `load_signer`, `verifier_for`, `generate_secret`, `suite_field` | same names; also `verifier_for_key` (raw key) |
| `is_small_order_ed25519_key`, `is_canonical_ed25519_key`, `ed25519_key_problem` | same names |
| base58 / multibase / multikey / `did_key` / `parse_did_key` | same names (`*_bounded` variants take `max_len`) |
| `key_id`, `hybrid_signing_input`, `prepare_entry`, `prepare_container`, `complete_container`, `strip_signatures` | same names |
| `verify_hybrid(..., keyword args)` | `verify_hybrid(container, canonical, &VerifyOptions)` |
| `build_key_binding`, `verify_key_binding`, `canonical_binding_bytes` | same names; `KeyBindingOptions` |
| `BindingStore`, `InMemoryBindingStore` | trait with atomic compare-and-set `pin`; `Mutex`-backed store |
| `parse_json_strict`, `StrictJSONError` | `parse_json_strict`, `StrictJsonError` |
| `canonicalize`, `canonical_number` | `canonicalize`, `canonical_number` (RFC 8785, SPEC §9) |
| `resolve_key`, `key_from_document`, `did_web_url`, `split_did_url` | same names (SPEC §10); the relationship is the `Relationship` enum, and the fetch function is `Option<Fetcher>` |
| `https_fetcher` | none: this crate has no HTTP client, so pass a fetcher built on yours |
| `DIDResolutionError` | `DidResolutionError` with `code: DidErrorCode`; a fetch error is its `source()` |
| `HybridResult`, `EntryResult`, `PinnedBinding`, `Policy`, `PQStatus`, `KeySource`, `Reason` | same (`PqStatus`); `as_str()` gives the wire strings |
| `ValueError` / `UnsupportedAlgorithm` / `BackendNotInstalled` / `HybridError` | `Error::{Invalid, UnsupportedAlgorithm, BackendNotInstalled, Hybrid, ...}` |

Differences forced by the type system: a `subject`, `classical_ok` or policy of
the wrong type cannot be passed at all, and a resolver cannot return something
other than bytes or nothing. A resolver or canonical-bytes function reports
failure by returning `Err` (`resolver-error` / `canonicalizer-error`); one that
**panics** is not caught, and the panic unwinds out of `verify_hybrid`. A
binding-store error propagates as `Error::Store`, as in Python.

## Ed25519

Libraries disagree on Ed25519 edge cases, so SPEC §8.1 fixes them and this
crate implements the rules itself on top of its curve library's public API
(no field or curve arithmetic of its own):

1. refuse to build a verifier for a key that is not 32 bytes, is one of the
   small-order encodings (sign bit ignored), or is non-canonical (`y >= p`);
2. a signature that is not 64 bytes is `false`;
3. `S < L` (`Scalar::from_canonical_bytes`);
4. `R` is a canonical point encoding (`CompressedEdwardsY::decompress_rfc8032`);
5. the cofactorless equation `[S]B = R + [k]A` with `k = SHA-512(R || A || M) mod L`
   (`EdwardsPoint::vartime_double_scalar_mul_basepoint`).

The Ed25519 library is used only for signing. Its own `verify` accepts signatures
under small-order keys (speccheck cases 0, 1, 11) and its `VerifyingKey::from_bytes`
accepts every speccheck key, small-order ones included; its `verify_strict` rejects speccheck case 2, which
SPEC §8.1 accepts. `tests/ed25519_library_behaviour.rs` records that table and
checks this crate against all twelve speccheck cases.

## ML-DSA

A 32-byte secret is the FIPS 204 seed `xi` (ML-DSA.KeyGen_internal); the public
keys match `vectors/keys.json` at all three levels. Signing is pure, hedged
ML-DSA.Sign with the empty context; verification is pure ML-DSA.Verify with the
empty context. Signatures are randomized, so tests only check that they verify.

## Interop CLI

```sh
cargo run --example interop -- sign out.json     # three hybrid objects + a key binding
cargo run --example interop -- verify in.json    # exit 0 all good, 1 a check failed, 2 bad input
```

It uses the public test keys of `vectors/keys.json` (directory from
`SM_SIGNING_VECTORS`, default `../vectors`). Never use those keys outside tests.

## Fuzzing

`fuzz/` holds three fuzz targets, in their own workspace so the commands above
never build them. They need a nightly toolchain and the fuzzing subcommand
(`cargo install cargo-fuzz --locked`):

```sh
cd rust/fuzz
cargo +nightly fuzz run strict_json corpus/strict_json seeds/strict_json
cargo +nightly fuzz run verify_hybrid corpus/verify_hybrid seeds/verify_hybrid
cargo +nightly fuzz run multicodec corpus/multicodec seeds/multicodec
```

- `strict_json`: arbitrary bytes into `parse_json_strict`; it never panics, and
  what it accepts survives serialising and reading again unchanged.
- `verify_hybrid`: whatever the strict reader accepts, as a container under
  every policy (with and without a resolver and a binding store) and as a key
  binding; no panic, no `Err`, nothing accepted without the classical
  signature, and no post-quantum signature ever verifies over bytes nobody
  signed.
- `multicodec`: arbitrary text into the base58btc, multibase, multikey and
  `did:key` decoders; no panic, and wherever decoding succeeds, encoding gives
  back the input.

`seeds/` is a small corpus taken from `../vectors/` by `fuzz/make_seeds.py`;
`corpus/` (what the fuzzer finds) and `artifacts/` (crashing inputs) are not
committed. CI runs each target for 60 seconds.

## `no_std`

The crate needs `std` today. [`docs/no_std.md`](docs/no_std.md) lists what
blocks a `no_std` + `alloc` build and what it would take.

## License

MIT; see `LICENSE`.

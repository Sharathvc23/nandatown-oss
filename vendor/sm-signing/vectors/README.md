# Shared test vectors

Language-neutral test cases for `sm-signing`. An implementation in any language is conformant
when it produces the expected result for every case here (SPEC §6). The Python package is the
reference implementation: `generate.py` writes these files from it, and
`tests/test_shared_vectors.py` checks it against them. That test is the reference harness; a
harness in another language follows the same steps.

| File | What it covers | SPEC |
|---|---|---|
| `keys.json` | test keys: seeds and the public keys derived from them | §3, §8.2 |
| `multicodec.json` | `did:key`, multikey and base58btc, valid and rejected | §3.1, §8.6 |
| `ed25519.json` | Ed25519 key derivation and verification, including the speccheck edge cases | §3, §8.1 |
| `ml_dsa.json` | ML-DSA key derivation from seeds and verification | §8.2 |
| `strict_json.json` | the strict JSON reader | §8.3 |
| `canonical_binding_bytes.json` | the key-binding serializer | §5.2, §8.3 |
| `jcs.json` | RFC 8785 canonical JSON | §9 |
| `hybrid.json` | `verify_hybrid`: policies, keys, pins, malformed and hostile containers | §4, §5.3, §8 |
| `key_binding.json` | `verify_key_binding` | §5.2, §5.3, §8.5 |
| `ed25519_speccheck_cases.json` | source data, not a vector file (see Attribution) | — |
| `schema/vectors.schema.json` | the JSON Schema every vector file above matches | — |

The seeds in `keys.json` are public. **Never use these keys outside tests.**

## Reading the files

Every vector file matches [`schema/vectors.schema.json`](schema/vectors.schema.json) (JSON Schema
2020-12); `tests/test_vector_schema.py` checks it, so a malformed case fails before any harness
runs. A harness MAY validate against it too.

Every file is ASCII JSON that the strict reader of SPEC §8.3 accepts. Each has `format`
(`"sm-signing-vectors/1"`), `kind`, a `description` and a `cases` array (`keys.json` has `keys`
instead). Every case has an `id`, unique within its file. Bytes are written as lower-case hex
(`*_hex`) or standard padded base64 (`*_b64`), as the member name says. A `key` member names an
entry of `keys.json`.

Numbers compare by value: `1` equals `1.0` (SPEC §8.3). JavaScript's `JSON.parse` already does
this; in Python, `1 == 1.0`; in Rust, compare parsed JSON numbers as `f64`.

## The cases, file by file

**`keys.json`.** For each key derive the public key from `seed_hex` and compare with
`public_hex`, `multikey`, `kid` and, for Ed25519, `did_key`.

**`multicodec.json`**, by `op`:

- `encode`: `multikey_encode(alg, public)` and `did_key(alg, public)` give `multikey` and
  `did_key`, and parsing those gives back `(alg, public)`.
- `base58`: encoding `hex` gives `base58`, and decoding gives `hex` back.
- `parse_did_key`, `parse_multikey`, `base58_decode`: `input` is rejected with `error`,
  `invalid` (malformed text) or `unsupported` (a well-formed prefix naming an unknown or
  retired code point). The kind is the first failing check in the order of SPEC §8.6.

**`ed25519.json`**, by `op`:

- `keygen`: the public key derived from `seed_hex` is `public_hex`.
- `verify`: build a verifier for `public_hex`. If `expected` is `"key-rejected"`, building it
  MUST fail. Otherwise verifying `signature_hex` over `message_hex` returns `expected`.

**`ml_dsa.json`**, by `op`:

- `keygen`: the public key derived from `seed_hex` under `alg` has SHA-256 `public_sha256`, and
  equals the `public_hex` of `keys[key]`.
- `verify`: with the public key of `keys[key]`, verifying `signature_b64` over `message_hex`
  under `alg` (pure ML-DSA, empty context) returns `expected`. Never compare signature bytes you
  produce: ML-DSA signing is randomized.

**`strict_json.json`.** The input is `text` (a string) or `bytes_hex` (raw bytes). If `ok`, the
reader accepts it and, when `value` is present, returns that value. If not `ok`, the reader
rejects it.

**`jcs.json`.** Parse `input_json` with the strict reader (§8.3), canonicalize the value (§9) and
compare the UTF-8 bytes with `canonical_hex`. Every input is text that all strict readers parse to
the same value; the refusals of §9.2 are tested in each language natively.

**`canonical_binding_bytes.json`.** `input` serializes to exactly `canonical` (ASCII), or, when
`canonical` is `null`, the serializer rejects it.

**`hybrid.json`.** Call `verify_hybrid` with:

| `input` member | How the harness uses it |
|---|---|
| `container` | the container, or `null` for none |
| `canonical` | the canonical bytes `C`, as ASCII text; `null` when the call needs none |
| `canonicalizer_raises` | if true, pass a canonical-bytes function that throws, instead of `canonical` |
| `classical_ok`, `policy`, `trust_inline_pub`, `pin_new` | passed as they are |
| `resolver` | `null` for no resolver; else a map from `kid` to multikey: the resolver ignores `alg`, looks up `kid`, and returns the decoded key, or nothing |
| `resolver_raises` | if true, the resolver throws |
| `store` | `null` for no binding store; else a list of pins (`subject`, `alg`, `kid`, `pub` or `null`) to load into an empty in-memory store before the call |
| `subject` | passed when `store` is not `null` |

The harness never canonicalizes anything for a hybrid case: `C` is given. Compare every member
of `expected`:

| `expected` member | Meaning |
|---|---|
| `accepted`, `policy`, `classical_ok`, `pq_present`, `pq_status`, `reason`, `key_source`, `pin_required` | the result's fields (SPEC §4.4); `key_source` may be `null` |
| `entries` | per container entry: `alg`, `kid`, `status`, `reason`, `key_source` |
| `binding` | the binding in the result, or `null`: `subject`, `alg`, `kid`, `pub` |
| `store_after` | present when `store` was not `null`: every pin in the store after the call, sorted by `subject` |

Human-readable `detail` text is not part of the contract and is not compared.

**`key_binding.json`.** Call `verify_key_binding` on `input.binding` with the default
canonicalizer (`canonical_binding_bytes`), a store built from `input.store` as above, and
`input.pin_new`. Compare `expected` as for `hybrid.json`.

## Regenerating

    uv run python vectors/generate.py

Regenerate only when a case is added or changed. ML-DSA signing is randomized, so every run
changes the `sig` members and the ML-DSA signatures of `ml_dsa.json`; Ed25519 signatures and
every expected result stay the same. A new case belongs in `generate.py` with a description
that says what it checks. Its expected value is what the reference implementation returns:
read it, and check it against SPEC, before committing it.

## Attribution

`ed25519_speccheck_cases.json` is `cases.json` from
[novifinancial/ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck)
(Apache License 2.0), the test cases of K. Chalkias, F. Garillot and V. Nikolaenko, "Taming the
many EdDSAs" (SSR 2020). `ed25519.json` includes them as `speccheck-0` to `speccheck-11` with
the result SPEC §8.1 gives for each.

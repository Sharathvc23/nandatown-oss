# sm-signing — Working Draft

**Version (wire):** `0.2` — the Ed25519 `did:key` form is unchanged from `0.1`; the ML-DSA `did:key` form now uses the code points listed in the multicodec table (§3.1); adds the hybrid profile `sm-signing/hybrid/v1` (§4) and key binding (§5).
**Package:** `0.5.0`
**Status:** Working Draft. Reviewable, not yet frozen.
**Last updated:** 2026-12-11 — §10 (DID resolution: `did:key` and `did:web`) and `vectors/did.json`.

> **Conformance language.** Normative requirements use RFC 2119 keywords
> (**MUST**, **SHOULD**, **MAY**). All other text is non-normative.

---

## 1. Scope and non-goals

### 1.1 Scope
Defines the algorithm-agile signing contract: the `Signer`/`Verifier` protocols, the `SigAlg`
suite registry, `did:key` + multibase(base58btc) encoding of public keys, and the algorithm-agility
envelope field. The intent is that a consumer selects a signature suite by identifier and never
rewrites call sites to migrate (e.g. Ed25519 → ML-DSA).

It also defines the hybrid profile `sm-signing/hybrid/v1` (§4): how a signed object keeps its
Ed25519 signature and carries an ML-DSA (FIPS 204) signature next to it, the verification policy,
and how the ML-DSA key is bound to the Ed25519 identity (§5).

### 1.2 Non-goals
- **Canonicalization inside the signing contract.** A `Signer` MUST sign exactly the bytes
  given; it never canonicalizes. Since `0.4.0` the package also provides `canonicalize`, an
  RFC 8785 serializer for callers that sign JSON (§9), so that every caller in every language
  derives the same bytes. Using it is the caller's choice; COSE `Sig_structure` framing stays
  the caller's.
- **Key custody / rotation / transport.** Out of scope; keys are supplied as raw bytes / multibase.
- **Hashing.** The profile uses SHA-256 for key identifiers only; it does not change how any
  object is hashed.

## 2. Relationship to other specifications
- **did:key** — public keys encode as `did:key` with the multicodec listed in the multicodec table
  (varint `ed 01` for Ed25519).
- **COSE/JWS** — `sm-signing` produces raw detached signatures; COSE and JWS framing is the
  caller's. §4.6 lists the algorithm identifiers a caller uses there.
- **FIPS 204 (ML-DSA)** — the post-quantum suites (`ml-dsa-44/65/87`).
- **RFC 8785 (JCS)** — `canonicalize` (§9) implements it for any JSON value. The key-binding
  serializer (§5.2) is a restricted form whose output is the same bytes within its domain.

## 3. The signing contract
- A `Signer` MUST expose `alg: SigAlg`, `sign(payload: bytes) -> bytes`, `public_key_bytes() -> bytes`,
  and `public_key_multibase() -> str`.
- A `Verifier` MUST expose `alg` and `verify(payload, signature) -> bool`, and MUST return `False`
  (never raise) on an invalid signature, including a signature that is not a byte string.
- An Ed25519 verifier MUST refuse a public key that is a point of small order (order 1, 2, 4 or
  8; fourteen 32-byte encodings, `is_small_order_ed25519_key`). No private key exists for such a
  point and one constant signature verifies every message under it. `verifier_for` raises
  `ValueError` for it.
- `load_signer(alg, secret)` / `verifier_for(alg, pub_multibase)` dispatch to a backend imported
  lazily. A missing backend extra MUST surface as `BackendNotInstalled`; an unknown suite as
  `UnsupportedAlgorithm`.
- `suite_field(alg)` returns `{"signature_suite": <alg>, "alg_agility": "v1"}` for embedding in a
  signed envelope.

### 3.1 did:key encoding
`did:key:z` + base58btc( unsigned-varint(multicodec) || raw_public_key ).

The code points are the values listed in the multicodec table:

| Suite | Table entry | Code | Varint prefix |
|---|---|---|---|
| `ed25519` | `ed25519-pub` | `0xed` | `ed 01` |
| `ml-dsa-44` | `mldsa-44-pub` | `0x1210` | `90 24` |
| `ml-dsa-65` | `mldsa-65-pub` | `0x1211` | `91 24` |
| `ml-dsa-87` | `mldsa-87-pub` | `0x1212` | `92 24` |

All four entries carry the same status in the table (`draft`, in the table as read on 2026-12-04).

Every suite MUST round-trip through `did_key` / `parse_did_key`. The Ed25519 form is unchanged
since wire `0.1` and MUST NOT change. The values are pinned by `tests/test_multicodec.py`.

**One key, one string.** Parsing is strict, so that a key has exactly one `did:key` string and a
string can be used as a map key, an allow-list entry or a pin subject. `parse_did_key` and
`multikey_decode` MUST reject (`ValueError`):

- input that is not a string;
- a multicodec prefix that is not a minimal unsigned varint (`ed 81 00` is not `ed 01`), or is
  longer than 9 bytes;
- a key whose length is not the suite's: 32 bytes for `ed25519`, 1,312 / 1,952 / 2,592 bytes for
  `ml-dsa-44` / `-65` / `-87`;
- anything else that is not exactly the text `did_key` produces: a fragment, another letter case,
  surrounding whitespace.

**Bounded.** Base58 decoding costs time proportional to the square of the input length, so the
length is checked BEFORE decoding. `base58btc_decode`, `multibase_decode` and `multikey_decode`
reject text longer than 4,096 characters (`MAX_MULTIBASE_CHARS`), and `parse_did_key` rejects a
string longer than 4,104 (`MAX_DID_KEY_CHARS`). The largest legitimate value, an ML-DSA-87 key
with its multicodec prefix, is 3,544 characters (3,552 as a `did:key`). Each function takes a
`max_len` argument for a caller that controls the size of its input.

**Retired placeholders.** Package versions up to `0.2.0` encoded ML-DSA keys with the placeholder
values `0x1207`/`0x1208`/`0x1209`. The multicodec table assigns those values to other entries. An
implementation MUST NOT produce them and MUST reject a key that carries one (`parse_did_key`
raises `UnsupportedAlgorithm`). An ML-DSA `did:key` string produced by `0.2.0` or earlier is not
valid under this version.

**Size.** An ML-DSA `did:key` is about 2,700 characters (ML-DSA-65). It SHOULD NOT be used as an
identity in HTTP headers; identities stay Ed25519 `did:key` values (§5).

`multikey_encode(alg, pub)` / `multikey_decode(text)` expose the part after `did:key:` —
multibase(base58btc) of `varint(multicodec) || raw_public_key` — which is also the form of the
`pub` member in §4.1. It differs from `Signer.public_key_multibase()`, which encodes the raw key
with no multicodec prefix.

## 4. Hybrid profile `sm-signing/hybrid/v1`

A long-lived signed object carries a post-quantum signature next to its existing Ed25519
signature. Ed25519 is not removed, identities stay Ed25519 `did:key` values, and an object that
verifies without this profile still verifies with it. Implemented in `sm_signing.hybrid`.

### 4.1 Container
The container is placed INSIDE the object's signed body, at that object's extension point (which
member that is belongs to the object's own specification):

```json
{"v": 1, "signatures": [
  {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
]}
```

- `v` — MUST be the integer `1`.
- `signatures` — MUST be a non-empty array of entries. Two entries MUST NOT name the same key.
- `alg` — REQUIRED. One of `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`. `ml-dsa-65` is the default and
  RECOMMENDED. Any other value, including `ed25519`, is an unknown `alg`.
- `kid` — REQUIRED. `"sha256:"` followed by the lowercase hex SHA-256 of the raw public key bytes.
- `sig` — REQUIRED once signed. Standard base64 with padding (RFC 4648 §4) of the raw signature.
- `pub` — OPTIONAL. multibase(base58btc) of `varint(multicodec) || raw public key` (§3.1). It
  SHOULD be omitted when the object travels in an HTTP header (an ML-DSA-65 public key is 1,952
  bytes); the verifier then needs a key resolver, or a pin that recorded the key (§5.3).
- A verifier MUST ignore members it does not know. They are still covered by both signatures.
- A JSON `null` at the extension point means "no container". Any other value that is not a
  well-formed container is a malformed container.
- A container is bounded; see §4.7. A container outside those limits is malformed.

### 4.2 Signing order (nested)
1. Build the object with the container embedded, each entry holding `alg`, `kid` (and `pub`) but
   no `sig` (`prepare_container`).
2. Let `C` be the object's normal canonical bytes — the same canonicalization its classical
   signature uses — computed WITHOUT the classical signature field and with every entry's `sig`
   absent. The post-quantum signing input is the 20 ASCII bytes `sm-signing/hybrid/v1`, then
   one `0x00` byte, then `C`.
3. Each entry's key signs that input with ML-DSA (FIPS 204, empty context string); the result
   fills the entry's `sig` (`complete_container`). The order of the entries is part of `C`.
4. Compute the classical signature exactly as the object does without this profile. Its input
   now includes the whole container, `sig` values included.

A verifier that does not know the profile sees a valid object with one more extension member.
Removing or altering a post-quantum signature breaks the classical signature.

The domain prefix is part of the signed message, not an ML-DSA context string. An ML-DSA key
used in this profile MUST NOT also be used to sign raw bytes chosen by another party: such a
service would sign `prefix || C` for any `C` on request.

### 4.3 Verification
The classical signature is verified first, as the object always has, and MUST verify under every
policy. To check an entry, a verifier rebuilds `C` from the received object by dropping the
classical signature field and removing `sig` from every entry (`strip_signatures`), and verifies
the entry's `sig` over the signing input of §4.2 with the entry's key.

**Where the key comes from.** For each entry, in this order:

1. **The verifier's key resolver**, a lookup by `(alg, kid)` into keys the verifier trusts. When
   a resolver is supplied it MUST be consulted for every entry, whether or not the entry carries
   `pub`. A key it returns is the key that is used. If the entry also carries `pub` and `pub`
   decodes to a different key, the entry fails (`key-conflict`). An in-object `pub` MUST NOT
   override the resolver.
2. Otherwise **the entry's own `pub`**; or, if the entry has none and names the key pinned for
   the subject (§5.3), the key recorded in that pin.

In every case the SHA-256 of the key MUST equal `kid`. The verifier reports the source of each
key (§4.4): `resolver`; `pinned`, when the key is the one pinned for the subject; or `inline`,
when only the object's own `pub` vouches for it.

`policy` is one of:

- `classical` — the container is ignored. Behaviour without this profile. The resolver and the
  binding store are not consulted.
- `auto` (default) — if a container is present and an entry can be checked (ML-DSA backend
  installed AND key available), it MUST verify. A wrong signature, a `kid` that does not match
  the key, a malformed container or an unknown `alg` rejects the object. If an entry cannot be
  checked (backend not installed, or no key), the object is accepted on its classical signature
  and the result MUST say the post-quantum signature was not verified. A key that comes from
  `pub` alone counts here, and is reported as `inline`. For a subject that has a pinned binding,
  `auto` is as strict as `pq-required` (§5.3).
- `pq-required` — a container MUST be present, no entry may fail, and at least one entry MUST
  verify **under a key the verifier trusts**: one its resolver returned, or the one pinned for
  the subject. Everything else rejects: a missing container, a missing backend and a missing
  key all reject. Fail closed.

**The trust rule of `pq-required`.** A signature that verifies only under the object's own `pub`
does NOT satisfy `pq-required`. Its entry is reported as `not-checked` with reason
`key-untrusted`, and if no other entry verifies under a trusted key the object is rejected. The
reason: `pq-required` exists to resist an attacker who can forge the classical signature, and
that attacker can replace the container and put a key of their own in `pub`. A wrong signature
under an in-object key still fails the object, so `pq-required` is never more lenient than
`auto`. A verifier MAY opt in to counting in-object keys (`trust_inline_pub`). That is trust on
first use: it establishes that the holder of *some* ML-DSA key signed the object, not that the
key belongs to the identity, and the result still reports the key as `inline`.

An entry that names an algorithm outside the v1 set rejects the object under `auto` and
`pq-required`, even next to an entry that verifies.

Checks that need no cryptography (container shape and limits, `alg`, `kid` against the key,
signature length) are made even when the backend is not installed; failing one rejects under
`auto` and `pq-required`. With no backend, a signature that is wrong but well formed cannot be
told from a right one: `auto` accepts such an object as not checked and `pq-required` rejects it.

A policy is chosen by the verifier, never by the object. An unknown policy name is an error, not
a default.

### 4.4 Result
`verify_hybrid` returns a result that states separately:

| Field | Meaning |
|---|---|
| `accepted` | the decision under the policy |
| `classical_ok` | the classical signature verified |
| `pq_present` | the object carries a container |
| `pq_status` | `verified`, `failed` or `not-checked` |
| `reason` | why `pq_status` is what it is (below) |
| `key_source` | where the key behind `pq_status` came from: `resolver`, `pinned`, `inline`, or none |
| `pin_required` | the binding store held a pin for the subject, so a verified signature from the pinned key was required (§5.3) |
| `binding` | the pinned binding the verified key matched, or the one just created (§5.3) |
| `entries` | `alg`, `kid`, status, reason and `key_source`, per container entry |

`not-checked` MUST NOT be reported or treated as `verified`. `pq_status` is reported
independently of `classical_ok`. A caller that needs to know whether anyone but the object
itself vouched for the key reads `key_source`: `inline` means nobody did.

| Reason | Status | Meaning |
|---|---|---|
| `verified` | verified | a post-quantum signature verified |
| `policy-classical` | not-checked | policy `classical` ignored the container |
| `no-container` | not-checked | the object carries no container |
| `key-unavailable` | not-checked | no key: none resolved, no `pub`, none recorded in a pin |
| `key-untrusted` | not-checked | the signature verifies, but only under the object's own `pub`, and the policy needs a trusted key |
| `backend-unavailable` | not-checked | the ML-DSA backend is not installed or not usable |
| `malformed-container` | failed | not a well-formed v1 container, or outside the limits of §4.7 |
| `unknown-alg` | failed | an entry names an algorithm outside the v1 set |
| `kid-mismatch` | failed | `kid` is not the SHA-256 of the key supplied for it |
| `key-conflict` | failed | the entry's `pub` is not the key the resolver returned for its `kid` |
| `bad-signature` | failed | the signature does not verify over the signing input |
| `binding-mismatch` | failed | the verified key is not the one pinned for the subject |
| `malformed-binding` | failed | the key-binding object is not well formed (§5.2) |
| `invalid-subject` | failed | a binding store was supplied and `subject` is not a canonical Ed25519 `did:key` |
| `resolver-error` | failed | the key resolver raised, or returned something other than key bytes or nothing |
| `canonicalizer-error` | failed | the caller's canonicalizer raised, or returned something other than bytes |

### 4.5 What each policy does and does not give
Under `auto`, an attacker who can forge the classical signature can remove the container and
re-sign, producing an object that is accepted with `pq_present = false`; or replace the
container with one for a key of their own, producing an object that is accepted with
`pq_status = verified` and `key_source = inline`. `auto` is the migration policy: for a subject
without a pin it never rejects an object that is valid without this profile, and it rejects
every object whose post-quantum signature is present, checkable and wrong.

Only `pq-required` resists a forged classical signature, and it does so because it accepts only
a key the verifier already trusts: from its resolver, or pinned for the subject (§5). Without a
resolver and without a pin, `pq-required` rejects every object. A verifier that turns on
`trust_inline_pub` gets a policy that requires *a* post-quantum signature and adds nothing
against an attacker who can forge the classical one.

A pin (§5.3) closes the downgrade for one subject under `auto` as well.

### 4.6 Other encodings
The nesting above applies to objects with an extension point inside their signed body.

- **JWS.** No nesting in v1. `alg` is an allow-list: `EdDSA` stays mandatory to implement;
  `ML-DSA-65` (RFC 9964, key type `AKP`) is an optional second algorithm. A verifier MUST NOT
  accept an `alg` outside its allow-list and MUST NOT let the token choose the key type it trusts.
- **COSE.** Algorithm identifiers per RFC 9964: `-8` (EdDSA), `-48` (ML-DSA-44), `-49`
  (ML-DSA-65), `-50` (ML-DSA-87).

### 4.7 Limits
Everything in a container is controlled by whoever sends the object, so a verifier MUST bound it
before decoding anything. Each limit below is checked on the text as received; a value over its
limit is rejected without being decoded, as a malformed container (in a key binding: a
malformed binding). The limits are sized from the largest legitimate value, ML-DSA-87 (public
key 2,592 bytes, signature 4,627 bytes), with modest headroom.

| What | Limit | Constant | Largest legitimate value |
|---|---|---|---|
| entries in `signatures` | 8 | `MAX_CONTAINER_ENTRIES` | — |
| `pub`, characters | 4,096 | `MAX_PUB_CHARS` | 3,544 (ML-DSA-87) |
| `sig`, characters | 8,192 | `MAX_SIG_CHARS` | 6,172 (ML-DSA-87) |
| `kid`, characters | exactly 71 | `MAX_KID_CHARS` | 71 |
| `subject`, characters | 64 | `MAX_SUBJECT_CHARS` | 56 (Ed25519 `did:key`) |
| key-binding `signature`, characters | exactly 88 | — | 88 (Ed25519) |
| nesting of objects and arrays, the container being level 1 | 32 | `MAX_NESTING_DEPTH` | 3 |
| objects and arrays in a container, in total | 1,024 | `MAX_CONTAINER_NODES` | 3 to 10 |
| multibase text / `did:key` (§3.1) | 4,096 / 4,104 | `MAX_MULTIBASE_CHARS` / `MAX_DID_KEY_CHARS` | 3,544 / 3,552 |

The nesting limits apply to members a verifier does not know, which it must still carry into
`C`. `canonical_binding_bytes` (§5.2) applies the same depth limit. A signer MUST NOT produce
a container outside these limits; `prepare_container` refuses more than 8 signers.

### 4.8 Verification does not raise on hostile data
`verify_hybrid` and `verify_key_binding` MUST return a rejecting result, and MUST NOT raise, for
anything the sender of an object controls: any shape, type, size or depth of container, entry
or key binding. Deep nesting is refused by the explicit limit of §4.7, not by exhausting the
interpreter.

The same holds for the callables the verifier's own caller supplies, because they run on the
sender's data. If the key resolver raises, or returns something other than key bytes or
nothing, the entry fails with reason `resolver-error`. If the function that produces the
canonical bytes (or, for a key binding, the canonicalizer) raises, or returns something other
than bytes, the result is `failed` with reason `canonicalizer-error`; for a key binding, a
`TypeError` or `ValueError` from the canonicalizer keeps its meaning "this content cannot be
canonicalized" and gives `malformed-binding`. These results reject under `auto` and
`pq-required` alike: a lookup that failed is not a lookup that found nothing.

What may still raise is a mistake in the call itself: an unknown policy name, a `classical_ok`
that is not a boolean, canonical bytes of the wrong type, a binding store with no subject at
all, or no canonical bytes for a container that needs them. (A subject that is present but is
not a canonical Ed25519 `did:key`, of any type, is a rejection: `invalid-subject`.) An exception
raised by a binding store propagates; it reports that the store is unavailable, which is not a
property of the object.

## 5. Key binding

The classical identity — an Ed25519 `did:key` — stays the name. An ML-DSA key is bound to it in
three ways.

### 5.1 By the object
In every hybrid object the classical signature covers `kid` (and `pub`), because the container
is inside the signed body. The post-quantum signature covers the issuer's identity wherever that
identity is a member of the signed body, because it is then part of `C`. An object type adopting
the profile SHOULD keep its issuer identity inside the signed body.

### 5.2 By a key-binding object
A standalone object, signed by both keys with the nested rule of §4.2:

```json
{"type": "sm-signing/key-binding/v1",
 "subject": "did:key:z6Mk…",
 "alg": "ml-dsa-65",
 "kid": "sha256:<64 hex>",
 "pub": "<multibase>",
 "issued_at": "2026-12-04T10:00:00Z",
 "hybrid": {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>"}]},
 "signature": "<base64>"}
```

- `subject` — the Ed25519 `did:key` the key is bound to, in exactly the form §3.1 produces. Any
  other spelling of the same key is rejected, and so is a small-order key (§3).
- `alg`, `kid`, `pub` — the bound ML-DSA key, as in §4.1. `pub` is REQUIRED here.
- `issued_at` — UTC, exactly `YYYY-MM-DDTHH:MM:SSZ`. It is the signers' claim, not evidence of
  when the binding was made.
- `hybrid` — the container. It MUST hold exactly one entry, for the bound key.
- `signature` — standard padded base64 of the Ed25519 signature by the `subject` key over the
  canonical bytes of the object without `signature`.
- The post-quantum signing input is §4.2 applied to the object without `signature` and with the
  entry's `sig` removed.
- The object has exactly these eight members. A verifier MUST reject a v1 key binding that has
  any other top-level member, so that no other signed object can also be read as a key binding.
  (Members a verifier does not know inside `hybrid` are ignored as in §4.1.)

Verification (`verify_key_binding`) always applies `pq-required`: both signatures MUST verify,
`kid` MUST be the SHA-256 of the key in `pub`, and anything missing or malformed rejects. The
bound key is the binding's own `pub`; that is what a key binding is, so it is accepted on that
key and reported with `key_source = inline` (or `pinned`, when the verifier's store already
holds that key for the subject). An accepted binding establishes that the holders of both keys
made this statement. It does not establish when (§5.4).

`verify_key_binding` does not record anything by default. See §5.3 for enrolment.

**Parsing.** This package verifies parsed objects. A JSON text with a duplicate member name is
read by most parsers with the last value winning, and by some with the first. A caller SHOULD
parse key bindings, and objects that carry a container, with a parser that rejects duplicate
member names.

**Canonical bytes.** This package does not canonicalize objects in general. For this one object
it provides `canonical_binding_bytes`, which does exactly this: it accepts only JSON objects,
arrays, strings and integers; every string (member names included) must consist of printable
ASCII, U+0020–U+007E, and every integer must lie within ±(2^53 − 1); anything else is an error.
It emits JSON with no whitespace, members ordered by name, array order kept, `"` and `\` escaped
as `\"` and `\\`, integers in decimal. For that input domain the bytes equal RFC 8785 (JCS)
output, so a peer MAY use any RFC 8785 implementation. A caller MAY pass its own canonicalizer
to `build_key_binding` / `verify_key_binding`; both sides MUST then use the same one.

### 5.3 By a binding store
A `BindingStore` records, per subject, one ML-DSA key (`alg`, `kid`, and the key itself as
`pub` when it was known) and when the store first saw it. Recording the same key again returns
the original record; recording a different key for a pinned subject is refused. One binding per
subject; replacing one is an administrative act outside this specification. `InMemoryBindingStore`
is a non-persistent reference implementation.

The subject is the classical identity that signed the object: an Ed25519 `did:key` in exactly
the form §3.1 produces. When a store is supplied, `verify_hybrid` MUST reject any other
`subject` text (`invalid-subject`) instead of treating it as a second, unpinned name. The
caller MUST have verified the classical signature against the key that `subject` names;
`verify_hybrid` receives only the outcome and cannot check this itself.

**A pin is a commitment.** When a store is supplied and holds a pin for the subject, then under
`auto` as well as under `pq-required`:

- a signature from the pinned key MUST verify, otherwise the object is rejected. An object with
  no container, an object whose container was stripped, and an object whose entry cannot be
  checked (no key, no backend) are all rejected, with the reason that applies (`no-container`,
  `key-unavailable`, `backend-unavailable`) and `pin_required = true`;
- an object whose only verified signatures are from other keys is rejected with reason
  `binding-mismatch`, whatever vouches for those keys;
- the pinned key is a trusted key (§4.3), and when the pin recorded the key itself it serves as
  the key source for an entry that carries no `pub`.

Policy `classical` is unchanged: it does not consult the store. A store that holds no pin for
the subject changes nothing.

**Verification does not pin.** `verify_hybrid` and `verify_key_binding` read the store; by
default they never write to it. A pin is created only on explicit request (`pin_new`):

- `verify_key_binding(..., binding_store, pin_new=True)` — the way to enrol a binding. If the
  subject has no pin, the binding's key is pinned after both signatures have verified, never
  before, and the pin records `alg`, `kid` and `pub`. If the subject is already pinned to the
  same key, nothing changes; to a different key, the binding is rejected (`binding-mismatch`).
- `verify_hybrid(..., binding_store, subject, pin_new=True)` — trust on first use from an
  ordinary object. If the subject has no pin, the object is accepted and EVERY entry verified,
  the key of the strongest suite present is pinned (the first such entry on a tie). The choice
  is the verifier's; the order of the entries, which is the signer's, does not decide it. Under
  `pq-required` this pins only keys the resolver vouches for, unless `trust_inline_pub` is also
  set.

A key that was not verified is never pinned, and nothing is pinned for an object that is not
accepted.

**The store's contract.** `pin` MUST be an atomic compare-and-set: of several concurrent calls
for one unpinned subject with different keys, exactly one succeeds and the others are refused.
In a database that is a unique constraint on the subject, not a read followed by a write. The
verification functions rely on it: when two verifications race to pin different keys for one
subject, the loser is rejected with `binding-mismatch`.

### 5.4 Limitation
Once Ed25519 is breakable, a binding is only as good as the record of it made BEFORE that
point. An attacker who can forge Ed25519 signatures can produce a well-formed binding of any
ML-DSA key to any Ed25519 identity, and nothing in the object distinguishes it from a genuine
one. What distinguishes them is a record that predates the break: a pin in a verifier's store,
or an entry in a log the verifier trusts. Bindings SHOULD therefore be pinned or logged early,
and `issued_at`, being a claim inside the object, MUST NOT be used as that record.

The same holds for the first pin. Enrolling a binding (`pin_new`) for a subject the verifier has
no record of is trust on first use: the verifier takes the first key it is shown. That is sound
while Ed25519 signatures cannot be forged, and it is why enrolment is an explicit act and not a
side effect of verification. The result of verifying an unpinned binding says `key_source =
inline`; a verifier that needs more than that needs a source of its own for the key.

## 6. Conformance
A conformant implementation, in any language, produces the expected result for every case in
`vectors/` (format: `vectors/README.md`). Those files are the mechanical authority for other
languages. They are generated from this package by `vectors/generate.py` and checked against it
by `tests/test_shared_vectors.py`; the rest of `tests/` covers this package's own API.

`tests/vectors/hybrid_v1.json` holds a signed object and a key binding with their keys and the
SHA-256 of each signing input. It is unchanged since `0.3.0`; its keys are `ed_a` and `pq65_a`
in `vectors/keys.json`.

Where a value fails several checks, the result names the first failing check in the order of
§8.6. The vectors pin that order.

## 7. Versioning
SemVer. A breaking wire change bumps major; additive optional fields bump minor; clarifications patch.
The hybrid profile and the key-binding object carry their own version in their identifier
(`sm-signing/hybrid/v1`, `sm-signing/key-binding/v1`) and in the container's `v`.

## 8. Interoperability rules
This section fixes what an implementation in another language would otherwise decide for
itself. Each rule closes a case where common libraries disagree, so that two conformant
implementations accept and reject exactly the same objects, for the same reasons. Nothing here
changes a byte that a conformant signer produces.

### 8.1 Ed25519 verification
An Ed25519 verifier MUST implement RFC 8032 §5.1.7 with these choices:

- **Cofactorless equation.** Accept only if `[S]B = R + [k]A`, with `k = SHA-512(R || A || M)`
  reduced mod `L`. The cofactored check `[8][S]B = [8]R + [8][k]A`, which ZIP 215 and some
  libraries' default use, accepts signatures this rule rejects.
- **`S < L`.** A signature whose `S` is not reduced is rejected.
- **Canonical `R`.** `R` MUST decode as a canonical point encoding (`y < p`).
- **Public key.** The verifier MUST refuse to build a verifier for a key that is not canonically
  encoded (`y >= p`, with bit 255 cleared; `is_canonical_ed25519_key`) or that is a point of
  small order (§3). Refusing the key is distinct from returning `false`: the vectors expect
  `key-rejected`.
- **Signature length.** A signature that is not exactly 64 bytes verifies as `false`.

`vectors/ed25519.json` includes the twelve cases of the ed25519-speccheck suite (Chalkias,
Garillot and Nikolaenko, "Taming the many EdDSAs", 2020), with the result this rule gives for
each. A library whose default disagrees (for example, one that applies the cofactored equation)
MUST be wrapped with the checks it lacks.

### 8.2 ML-DSA
- **Pure ML-DSA, empty context.** Signing and verification use ML-DSA.Sign / ML-DSA.Verify of
  FIPS 204 (§5.2, §5.3) with the empty context string `ctx`. Not HashML-DSA, and not the
  `_internal` functions with a caller-built message: the domain prefix of §4.2 is part of the
  message `M`, not a context string.
- **Keys from seeds.** A 32-byte secret is the seed `xi` of ML-DSA.KeyGen_internal (FIPS 204
  Algorithm 6). The same seed MUST give the same public key in every implementation;
  `vectors/keys.json` pins it.
- **Randomized signing.** Implementations MAY use the hedged (default) or the deterministic
  variant. Signatures therefore differ between implementations and between runs, and a test
  MUST compare only whether a signature verifies, never its bytes.
- A public key of the wrong length for its suite, and a signature of the wrong length, fail
  (`bad-signature` in a container); they are never passed to a library that might accept them.

### 8.3 JSON
Objects reach a verifier as JSON text. Readers differ, so:

- **One number type.** JSON has one number type and two spellings of the same value are the
  same value: `1`, `1.0` and `1e0` are the integer 1, as in RFC 8785. Where this specification
  requires an integer (the container's `v`; every number in a key-binding object), a number
  with an integer value MUST be accepted whatever its spelling, and a non-integer, a boolean or
  a string MUST NOT. Integers outside ±(2^53 − 1) are outside every domain here.
  `canonical_binding_bytes` writes such a number in its integer form.
- **Strict reading.** A receiver SHOULD read objects with a reader that rejects what readers
  disagree on. `parse_json_strict` is that reader; it rejects:
  - text that is not RFC 8259 JSON, including a leading byte-order mark and invalid UTF-8;
  - an object with two members of the same name, after escapes are decoded;
  - `NaN`, `Infinity` and `-Infinity`;
  - a number whose magnitude is too large to be a finite IEEE 754 double;
  - since `0.4.0`, an **integer token** (no fraction, no exponent) of 16 or more digits whose
    value no double holds exactly and that is not how RFC 8785 writes its nearest double
    (`9007199254740993`, `18446744073709551615`, `100000000000000000000000`). A reader that keeps
    integers exactly and one that reads every number as a double would otherwise read two
    different numbers. `9007199254740992`, `1180591620717411303424` (exactly `2^70`) and
    `1134689553888712700` (how RFC 8785 writes a double) are read alike everywhere and accepted;
  - a string or member name holding an unpaired UTF-16 surrogate escape;
  - objects and arrays nested deeper than 128 levels (`MAX_JSON_DEPTH`), the top level being
    level 1, measured before the text is parsed.

  The vector files themselves are valid under this reader, and `vectors/strict_json.json` pins
  it.

### 8.4 Text limits
Every member limited in §4.7 holds only ASCII text when well formed (base58, base64, hex, and
the ASCII of a `did:key`). A non-ASCII character in such a member makes it malformed, so a
length counted in code points, in UTF-16 units or in UTF-8 bytes gives the same decision. An
implementation MAY count in any of these units.

Base64 is standard base64 with padding (RFC 4648 §4), canonical: no line breaks or other
characters outside the alphabet, the right number of `=`, and zero in the unused low bits of
the last character before padding. Decoding and encoding again MUST give the same text.

### 8.5 `issued_at`
`issued_at` is exactly `YYYY-MM-DDTHH:MM:SSZ`: four-digit year 0001–9999, a month and day that
exist in the proleptic Gregorian calendar (29 February only in leap years), hour 00–23, minute
00–59, second 00–59 (no leap second), upper-case `T` and `Z`, no fraction and no offset.

### 8.6 Order of checks
When a value fails several checks, the reason reported is that of the first, in this order.

**`did:key` and multikey** (`invalid` unless stated): the value is a string within its length
limit; `did:key:z` (or, for multikey, `z`) prefix; base58btc characters; a minimal unsigned
varint of at most 9 bytes; a known code point (`unsupported` for an unknown or retired one); the
key length of that suite.

**A container** (`malformed-container` unless stated): an object; `v` is the integer 1;
`signatures` is a non-empty array of at most 8 entries; every entry is an object; nesting and
node limits. Then each entry in order: `alg` is a string, then a known suite allowed in v1
(`unknown-alg`); `kid`; `sig` is present, then within its limit, then canonical base64; `pub`,
if present: within its limit, a canonical multikey, of the same suite as `alg`; no earlier entry
has the same `(alg, kid)`.

**An entry's key and signature**: the resolver (`resolver-error`, then `kid-mismatch` against
the resolved key, then `key-conflict` with `pub`); otherwise `pub` (`kid-mismatch`) or the pin;
no key (`key-unavailable`); key length, then signature length (`bad-signature`); the backend
(`backend-unavailable`); the signature (`bad-signature`); then the trust rule (`key-untrusted`).
The overall reason is that of the first failed entry, in container order.

**A key binding** (`malformed-binding` unless stated): an object; `type`; no unknown member;
`subject` (§3.1, §5.2); `alg` (`unknown-alg`); `kid`; `pub`; `kid` is the SHA-256 of `pub`
(`kid-mismatch`); `issued_at` (§8.5); the container shape, with exactly one entry for the bound
key; `signature` is canonical base64 of 64 bytes; the object can be canonicalized. Then the two
signatures, as for a container under `pq-required` with the binding's own `pub` as the key.

## 9. Canonical JSON (RFC 8785)
Since `0.4.0`. A caller that signs a JSON object needs every verifier, in any language, to
derive the same bytes from it. `canonicalize(value) -> bytes` produces the JSON
Canonicalization Scheme (RFC 8785) for a plain JSON value. It is outside the signing contract:
a `Signer` still signs the bytes it is given (§1.2).

### 9.1 Output
- Object members sorted by name, comparing the names' UTF-16 code units as unsigned integers.
- No whitespace between tokens.
- Strings: `"` and `\` written as `\"` and `\\`; U+0008, U+0009, U+000A, U+000C and U+000D as
  `\b`, `\t`, `\n`, `\f` and `\r`; every other character below U+0020 as `\u` and four
  lower-case hex digits; every other character, U+007F and all non-ASCII included, as is.
  `/` is not escaped.
- Numbers: the IEEE 754 double, written as ECMAScript's `Number.prototype.toString` writes it.
  `1.0` is `1`, `-0.0` is `0`, `1e16` is `10000000000000000`, `1e21` is `1e+21`, `1e-7` is
  `1e-7`.
- The result encoded as UTF-8. The top level may be any JSON value.

### 9.2 Refusals
An implementation MUST refuse, rather than write:
- NaN and the infinities;
- a string or member name holding a lone surrogate (or, where the language's strings are
  UTF-8, one that is not valid UTF-8);
- objects and arrays nested deeper than `MAX_JSON_DEPTH` (128) levels, the top level being
  level 1; and a cycle, where the language can make one;
- a value that is not plain JSON: anything but objects with string member names, arrays,
  strings, numbers, booleans and null (in Python, also a subclass of one);
- **an integer whose value and digits would both change.** JCS writes the double nearest to a
  number. Where an implementation's number type holds integers that no double holds (Python's
  `int`, Rust's `i64`/`u64`, Go's `int64`), it writes such an integer as its nearest double
  only when the double *is* the integer (`2^70`) or is written with the same digits
  (`1134689553888712700`, since JCS writes doubles below 1e21 in integer form). Otherwise it
  refuses: `2^53 + 1` would be written `9007199254740992`, so a signer would sign a number other
  than the one it was given. This is the same test the strict reader applies to an integer
  token (§8.3), so a value read from text never reaches it; in JavaScript, where every number
  is a double, it cannot arise at all.

### 9.3 Conformance
`vectors/jcs.json` gives JSON text with the expected canonical bytes in hex: the examples of
RFC 8785 §3.2.2 and §3.2.3, names whose UTF-16 order differs from their code-point order, every
control character, U+007F, U+2028, astral characters, the number layouts, and doubles whose
shortest digits end in a tie (`1000000000000000.25` is written `1000000000000000.2`: ECMAScript
breaks the tie to the even digit). Every strict reader parses every input to the same value,
because §8.3 rejects the integer tokens on which readers would differ; `vectors/strict_json.json`
pins those rejections. The refusals of §9.2 concern in-memory values, which differ by language,
so each implementation tests them natively.

## 10. DID resolution
Since `0.5.0`. A verifier is often given a name, not a key: an issuer writes
`did:web:issuer.example#key-1`, and the verifier must find the key that name stands for.
`resolve_key(did_url, *, fetch, relationship)` does that for two DID methods, `did:key` and
`did:web`, and returns `ResolvedKey(id, controller, alg, public_key)`.

A resolved key says which key the DID's controller lists. **It does not say whether to trust
that controller.** That decision is the caller's trust policy.

### 10.1 DID URLs
Two forms are accepted: `did` and `did#fragment`. A DID URL with a path (`/`) or a query (`?`)
names something other than a key and is refused. A DID URL is at most 8,192 characters
(`MAX_DID_URL_CHARS`) and consists of visible ASCII (U+0021 to U+007E), as DID syntax requires;
so no implementation's length count can differ from another's. A fragment is 1 to 4,096 of
`A–Z a–z 0–9 . _ ~ : -`.

### 10.2 `did:key`
The key is decoded from the identifier with `parse_did_key` (§3.1). A `did:key` has exactly one
verification method, whose fragment is the multibase key itself, so `did:key:z6Mk…#z6Mk…`
resolves and any other fragment is `key-not-found`. That method is listed under every
verification relationship. Nothing is fetched.

### 10.3 `did:web`
`did_web_url(did)` maps the identifier to the HTTPS URL of its document:

| Identifier | Document URL |
|---|---|
| `did:web:example.com` | `https://example.com/.well-known/did.json` |
| `did:web:example.com%3A8443` | `https://example.com:8443/.well-known/did.json` |
| `did:web:example.com:user:alice` | `https://example.com/user/alice/did.json` |

**One spelling per document.** The same document must not be reachable under two identifiers,
or an allow-list entry could be bypassed by respelling it. So the mapping refuses (`invalid-did`):

- a host that is not a lower-case DNS name of at least two labels, each 1–63 of `a–z 0–9 -`,
  not starting or ending with `-`, at most 253 characters in all. An IP address is refused:
  its last label is all digits;
- a port that is not 1–65535 written without leading zeros after `%3A`, and port 443, which is
  the default and so has a shorter spelling;
- a path segment that is empty, `.` or `..`, or holds anything but unreserved characters
  (`A–Z a–z 0–9 . _ ~ -`) and upper-case percent-escapes (`%20`, not `%2f`). An escape may not
  stand for an unreserved character or for `/` (`%2D %2E %2F %30–%39 %41–%5A %5F %61–%7A %7E`):
  `%75ser` would reach the same file as `user`, and `a:%2E%2E:b` is `/a/../b/`, which some URL
  parsers collapse to `/b/`;
- more than 16 path segments (`MAX_DID_WEB_SEGMENTS`).

**The fetcher is the caller's.** `resolve_key` takes `fetch`, a function from a URL to the
response body as bytes. Without one, `did:web` is refused with `no-fetcher`. Any exception the
fetcher raises, and any return value that is not bytes, is `fetch-failed`. Caching, proxies and
offline copies are therefore the caller's choice. `https_fetcher(timeout, max_bytes)` is a
bounded default: it fetches only `https://` URLs, follows no redirect, accepts only status 200,
refuses a body larger than `max_bytes` instead of truncating it, and bounds the whole request
with `timeout`: connecting, the TLS handshake, the headers and the body. It uses no proxy.

A body larger than 65,536 bytes (`MAX_DID_DOCUMENT_BYTES`) is `invalid-document`. The body is
read with the strict JSON reader (§8.3), so a duplicate member name, invalid UTF-8 or an
integer readers disagree on is `invalid-document`.

### 10.4 Selecting the key
`key_from_document(document, did, fragment, *, relationship)` applies these rules to a parsed
document. `resolve_key` calls it for `did:web`; a caller that already holds a document (from a
cache or an offline bundle) can call it directly.

1. The document is an object whose `id` is exactly `did`.
2. `verificationMethod` and the requested relationship (default `assertionMethod`; also
   `authentication`, `capabilityInvocation`, `capabilityDelegation`) are lists of at most 16
   entries (`MAX_VERIFICATION_METHODS`).
3. Every method's `id` is `did#fragment` or `#fragment`, which means `did#fragment`. A method
   that names another DID, or an `id` listed twice, makes the document invalid.
4. A relationship entry is a reference to a method (absolute or `#fragment`) or an embedded
   method.
5. **With a fragment**, `did#fragment` must be a method (`key-not-found`) and must be listed
   under the relationship (`not-authorized`). **Without one**, the relationship must list
   exactly one method: none is `key-not-found`, more than one is `ambiguous-key`. A verifier
   never picks one of several keys by itself.
6. The selected method's `controller` must be `did` (`not-authorized`).
7. The method's `type` must be `Multikey` or `Ed25519VerificationKey2020`
   (`unsupported-key-type`). Its `publicKeyMultibase` is decoded with `multikey_decode` (§3.1),
   so the key is a suite this package knows, with its exact length. An
   `Ed25519VerificationKey2020` method must hold an Ed25519 key.
8. An Ed25519 key of small order, or not canonically encoded (§3), is refused (`weak-key`).
   This applies to `did:key` too.

### 10.5 Errors
Every failure raises `DIDResolutionError`, a `ValueError` with a `code`: `invalid-did`,
`unsupported-method`, `no-fetcher`, `fetch-failed`, `invalid-document`, `key-not-found`,
`ambiguous-key`, `not-authorized`, `unsupported-key-type`, `weak-key`. An unknown
`relationship` is a programming error and raises a plain `ValueError`.

### 10.6 Conformance
`vectors/did.json` has two kinds of case. `web-url` cases give an identifier and its document
URL, or `null` where the identifier must be refused. `resolve` cases give a DID URL, a
relationship and, for `did:web`, the URL that must be fetched and the document served there;
the expected result is the key (`id`, `controller`, `alg`, `public_key_hex`) or an error code.
The fetcher contract and the default fetcher are tested natively.

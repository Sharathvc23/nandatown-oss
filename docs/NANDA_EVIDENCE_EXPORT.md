# Optional COSE export of task evidence

`nanda-evidence-signing` can export original evidence bytes as a signed
COSE_Sign1 artifact and verify them against an independently held native-agent
key binding. This is a library in the existing Rust workspace; it starts no
service, agent runtime or network client.

```rust,ignore
// `binding` comes from trusted operator/native identity configuration.
// `signer` is the existing sm-signing signer for that held public key.
let artifact = binding.export_cose(expected_native_agent, original, signer)?;
let checked = binding.verify_cose(expected_native_agent, &artifact, None)?;
assert_eq!(checked.payload(), original);
```

The caller must still check the inner receipt profile and task/context/party
binding and independently assess the result. A signed artifact does not establish
correctness, acceptance, history completeness or current execution permission.
This increment does not install the native task workflow or its authenticated
agent-to-key binding; those remain draft integration work.

## Wire contract

This version emits CBOR tag 18 and a four-member COSE_Sign1 array:
`[protected-bytes, {}, original-payload-bytes, signature-bytes]`.

The protected map has exactly three labels:

| Label | Required value |
| --- | --- |
| 1 (`alg`) | -19, Ed25519; no implicit or message-selected algorithm policy |
| 3 (`content type`) | `application/vnd.nanda.task-evidence+json;version=1` |
| 4 (`kid`) | UTF-8 bytes of the independently held verification-method ID |

The content type is an application-specific, unregistered identifier. It binds
this export version; the caller is responsible for validating the inner JSON
evidence. External AAD is empty. Signing uses the existing real Ed25519 backend
over the COSE `Signature1` structure containing the original protected bytes,
empty AAD and original payload. See [RFC 9052 §4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4).

The decoder retains protected bytes exactly, including alternate map order and
longer integer encodings. Re-encoding an otherwise equivalent header cannot
preserve its signature. This narrow profile refuses duplicate, missing or
unknown labels, critical-header extensions, nonempty unprotected maps,
indefinite lengths, detached payloads, trailing data and other algorithms
(including the older -8 EdDSA identifier). It is not a general CBOR/COSE parser.

Payloads are at most 1 MiB. Protected bytes are at most 16 KiB. The envelope has
a separate bound including framing/signature overhead. The parser allocates no
advertised-size buffers and accepts no recursive header values. Export checks
the signer algorithm, public key and returned signature against the held binding.
Verification uses the same explicit DID-resolution policy and pins as
`verify_exact`; `None` stays offline and refuses did:web resolution.

## Reuse and qualification

Framing behavior is a narrow Rust expression of MIT-licensed `sm-cose` at
`00db700d895278b4017c7a54abff8fad752ecea7`, with the NANDA header policy above.
Its license, source hashes and reference provenance are under
`nanda/evidence-signing/tests/reference/`. The existing `sm-signing` contribution
supplies cryptography. No dependencies or lockfile changes are introduced.

The recorded Python reference contains three valid and 24 invalid cases,
including signed alternate header encodings and a deliberately reserialized
header with its old signature. Rust verifies those reference verdicts and
reproduces the canonical exported artifact byte for byte. Tests also cover
boundary payload sizes, wrong agents/signers, backend failures, every truncation
of the canonical reference, malformed lengths and overflow. The deterministic
reference key is intentionally public and test-only; its private bytes are not
stored in the artifact data.

```sh
cargo test --locked -p nanda-evidence-signing
cargo clippy --locked --all-targets -p nanda-evidence-signing -- --no-deps -D warnings
cargo fmt --check -p nanda-evidence-signing
```

SCITT publication/inclusion proofs, multi-signer artifacts, PQ suites, permanent
archival and live revocation discovery are outside this export profile.

//! `sm-signing`: algorithm-agile signing (Ed25519 + ML-DSA / FIPS 204) and the
//! hybrid profile `sm-signing/hybrid/v1`, which carries both signatures on one
//! JSON object.
//!
//! **Prototype — not audited, not for production.** The Python package is the
//! reference implementation and the shared vectors in `vectors/` are the
//! conformance authority (SPEC §6).
//!
//! The core (multicodec / `did:key`, base58, strict JSON, canonical bytes,
//! container parsing, policy logic) has no cryptographic dependency. The
//! signature suites sit behind Cargo features, `ed25519` and `pq`, both on by
//! default. With a feature off, [`load_signer`] and [`verifier_for`] report
//! [`Error::BackendNotInstalled`] for that suite, and [`verify_hybrid`] reports
//! `backend-unavailable` for an ML-DSA entry it cannot check.
//!
//! ```
//! # #[cfg(feature = "ed25519")] {
//! use sm_signing::{generate_secret, load_signer, verifier_for, SigAlg};
//!
//! let secret = generate_secret(SigAlg::Ed25519).unwrap();
//! let signer = load_signer(SigAlg::Ed25519, &secret).unwrap();
//! let sig = signer.sign(b"canonical-payload-bytes").unwrap();
//! let verifier = verifier_for(SigAlg::Ed25519, &signer.public_key_multibase()).unwrap();
//! assert!(verifier.verify(b"canonical-payload-bytes", &sig));
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod backends;
mod base;
pub mod did;
pub mod hybrid;
pub mod jcs;
pub mod multicodec;
mod strict_json;
mod text;

use std::collections::BTreeMap;

pub use base::{
    ed25519_key_problem, is_canonical_ed25519_key, is_small_order_ed25519_key, Error, SigAlg,
    Signer, Verifier,
};
pub use did::{
    did_web_url, key_from_document, resolve_key, split_did_url, DidErrorCode, DidResolutionError,
    FetchError, Fetcher, Relationship, ResolvedKey, MAX_DID_DOCUMENT_BYTES, MAX_DID_URL_CHARS,
};
pub use hybrid::{
    build_key_binding, complete_container, hybrid_signing_input, prepare_container, prepare_entry,
    signature_size, strip_signatures, verify_hybrid, verify_key_binding, BindingStore,
    CallbackError, CanonicalSource, CanonicalizeError, Canonicalizer, Clock, EntryResult,
    HybridResult, InMemoryBindingStore, KeyBindingOptions, KeyResolver, KeySource, PinError,
    PinnedBinding, Policy, PqStatus, Reason, StoreError, VerifyOptions, BINDING_CONTAINER_MEMBER,
    BINDING_SIGNATURE_MEMBER, CONTAINER_VERSION, DEFAULT_HYBRID_ALG, HYBRID_ALGS,
    HYBRID_DOMAIN_PREFIX, HYBRID_PROFILE, KEY_BINDING_TYPE, MAX_CONTAINER_ENTRIES,
    MAX_CONTAINER_NODES, MAX_KID_CHARS, MAX_NESTING_DEPTH, MAX_PUB_CHARS, MAX_SIG_CHARS,
    MAX_SUBJECT_CHARS,
};
pub use jcs::{canonical_number, canonicalize};
pub use multicodec::{
    base58btc_decode, base58btc_encode, did_key, multibase_b58btc, multibase_decode,
    multicodec_for, multikey_decode, multikey_encode, parse_did_key, public_key_multibase,
    public_key_size, MAX_DID_KEY_CHARS, MAX_MULTIBASE_CHARS,
};
pub use strict_json::{
    integer_token_is_portable, parse_json_strict, StrictJsonError, MAX_JSON_DEPTH,
};
pub use text::{canonical_binding_bytes, json_integer, key_id, valid_issued_at, MAX_SAFE_INTEGER};

/// The crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn backend_missing(alg: SigAlg) -> Error {
    let feature = if alg.is_post_quantum() {
        "pq"
    } else {
        "ed25519"
    };
    Error::BackendNotInstalled(format!(
        "{alg} requires the '{feature}' feature of sm-signing"
    ))
}

/// 32 random bytes from the operating system.
pub(crate) fn random_seed() -> Result<Vec<u8>, Error> {
    let mut seed = vec![0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| Error::Hybrid(format!("the system random number generator failed: {e}")))?;
    Ok(seed)
}

/// Build a [`Signer`] for `alg` from raw secret-key bytes: the 32-byte Ed25519
/// secret key, or the 32-byte ML-DSA seed `xi`.
pub fn load_signer(alg: SigAlg, secret: &[u8]) -> Result<Box<dyn Signer>, Error> {
    match alg {
        #[cfg(feature = "ed25519")]
        SigAlg::Ed25519 => Ok(Box::new(backends::ed25519::Ed25519Signer::new(secret)?)),
        #[cfg(feature = "pq")]
        SigAlg::MlDsa44 | SigAlg::MlDsa65 | SigAlg::MlDsa87 => {
            backends::mldsa::make_signer(alg, secret)
        }
        #[allow(unreachable_patterns)] // reachable only with a backend feature off
        _ => {
            let _ = secret;
            Err(backend_missing(alg))
        }
    }
}

/// Build a [`Verifier`] for `alg` from a raw public key. Fails with
/// [`Error::Invalid`] for a key the suite refuses (for Ed25519: wrong length,
/// small order, non-canonical encoding) and [`Error::BackendNotInstalled`] if
/// the suite's feature is off.
pub fn verifier_for_key(alg: SigAlg, public_key: &[u8]) -> Result<Box<dyn Verifier>, Error> {
    match alg {
        #[cfg(feature = "ed25519")]
        SigAlg::Ed25519 => Ok(Box::new(backends::ed25519::Ed25519Verifier::new(
            public_key,
        )?)),
        #[cfg(feature = "pq")]
        SigAlg::MlDsa44 | SigAlg::MlDsa65 | SigAlg::MlDsa87 => {
            backends::mldsa::make_verifier(alg, public_key)
        }
        #[allow(unreachable_patterns)] // reachable only with a backend feature off
        _ => {
            let _ = public_key;
            Err(backend_missing(alg))
        }
    }
}

/// Build a [`Verifier`] for `alg` from a multibase base58btc public key (the
/// raw key, no multicodec prefix: [`Signer::public_key_multibase`]).
pub fn verifier_for(alg: SigAlg, pub_multibase: &str) -> Result<Box<dyn Verifier>, Error> {
    if !backend_available(alg) {
        return Err(backend_missing(alg));
    }
    verifier_for_key(alg, &multibase_decode(pub_multibase)?)
}

/// Whether the backend for `alg` is compiled in.
pub fn backend_available(alg: SigAlg) -> bool {
    match alg {
        SigAlg::Ed25519 => cfg!(feature = "ed25519"),
        SigAlg::MlDsa44 | SigAlg::MlDsa65 | SigAlg::MlDsa87 => cfg!(feature = "pq"),
    }
}

/// Fresh secret-key bytes for `alg` (32 random bytes: an Ed25519 secret key or
/// an ML-DSA seed). Fails with [`Error::BackendNotInstalled`] if the suite's
/// feature is off.
pub fn generate_secret(alg: SigAlg) -> Result<Vec<u8>, Error> {
    if !backend_available(alg) {
        return Err(backend_missing(alg));
    }
    random_seed()
}

/// The algorithm-agility fields to embed in a signed envelope:
/// `{"signature_suite": <alg>, "alg_agility": "v1"}`.
pub fn suite_field(alg: SigAlg) -> BTreeMap<&'static str, &'static str> {
    BTreeMap::from([("signature_suite", alg.as_str()), ("alg_agility", "v1")])
}

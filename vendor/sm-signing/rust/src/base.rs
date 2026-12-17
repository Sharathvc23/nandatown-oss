//! Core signing contracts: the suite enum, the `Signer`/`Verifier` traits, the
//! error type and the Ed25519 public-key checks. No cryptography here.

use std::fmt;

/// Supported signature suites.
///
/// `Ed25519` is the classical default; the `MlDsa*` suites are the post-quantum
/// (FIPS 204) target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204). The default post-quantum suite.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl SigAlg {
    /// Every suite, in a fixed order.
    pub const ALL: [SigAlg; 4] = [
        SigAlg::Ed25519,
        SigAlg::MlDsa44,
        SigAlg::MlDsa65,
        SigAlg::MlDsa87,
    ];

    /// The wire identifier: `"ed25519"`, `"ml-dsa-44"`, `"ml-dsa-65"` or `"ml-dsa-87"`.
    pub fn as_str(self) -> &'static str {
        match self {
            SigAlg::Ed25519 => "ed25519",
            SigAlg::MlDsa44 => "ml-dsa-44",
            SigAlg::MlDsa65 => "ml-dsa-65",
            SigAlg::MlDsa87 => "ml-dsa-87",
        }
    }

    /// The suite named by `name` (exact, case-sensitive), or `None`.
    pub fn parse(name: &str) -> Option<SigAlg> {
        SigAlg::ALL.into_iter().find(|alg| alg.as_str() == name)
    }

    /// True for the ML-DSA suites.
    pub fn is_post_quantum(self) -> bool {
        !matches!(self, SigAlg::Ed25519)
    }
}

impl fmt::Display for SigAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SigAlg {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SigAlg::parse(s).ok_or_else(|| {
            Error::UnsupportedAlgorithm(format!("{} is not a signature suite", short(s)))
        })
    }
}

/// Errors raised by this crate.
///
/// The variants mirror the reference implementation's exception classes:
/// `Invalid` is its `ValueError` (malformed input), `UnsupportedAlgorithm`,
/// `BackendNotInstalled`, `Hybrid` (`HybridError`), `BindingConflict`, and
/// `Usage` for a mistake in a call to a verification function (its
/// `ValueError`/`TypeError` for caller mistakes). `Store` carries an error from
/// a [`crate::BindingStore`], which verification propagates.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Malformed input: text that is not a valid `did:key`, multibase or key, a
    /// value outside the canonical serializer's domain, a refused public key.
    Invalid(String),
    /// An unknown suite, or a multicodec code point that is unknown or retired.
    UnsupportedAlgorithm(String),
    /// The backend for a suite was compiled out (Cargo feature off).
    BackendNotInstalled(String),
    /// A signing-side error of the hybrid profile (building a container or binding).
    Hybrid(String),
    /// A subject is already pinned to a different key.
    BindingConflict(String),
    /// A mistake in the call itself (for example a binding store without a subject).
    Usage(String),
    /// A binding store failed; it reports that the store is unavailable.
    Store(crate::hybrid::StoreError),
}

impl Error {
    /// The error kind used by the shared vectors: `"unsupported"` for
    /// [`Error::UnsupportedAlgorithm`], `"invalid"` for everything else.
    pub fn vector_kind(&self) -> &'static str {
        match self {
            Error::UnsupportedAlgorithm(_) => "unsupported",
            _ => "invalid",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(m) => write!(f, "invalid: {m}"),
            Error::UnsupportedAlgorithm(m) => write!(f, "unsupported algorithm: {m}"),
            Error::BackendNotInstalled(m) => write!(f, "backend not installed: {m}"),
            Error::Hybrid(m) => write!(f, "hybrid: {m}"),
            Error::BindingConflict(m) => write!(f, "binding conflict: {m}"),
            Error::Usage(m) => write!(f, "usage: {m}"),
            Error::Store(e) => write!(f, "binding store: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Store(e) => Some(e),
            _ => None,
        }
    }
}

/// Produces detached signatures over raw bytes.
///
/// Canonicalization of a structured payload is the caller's responsibility: a
/// `Signer` signs exactly the bytes given.
pub trait Signer: Send + Sync {
    /// The suite.
    fn alg(&self) -> SigAlg;
    /// Sign `payload`. Fails only if the randomness source fails.
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, Error>;
    /// The raw public key.
    fn public_key_bytes(&self) -> Vec<u8>;
    /// The raw public key as multibase base58btc (no multicodec prefix; not a did:key).
    fn public_key_multibase(&self) -> String {
        crate::multicodec::multibase_b58btc(&self.public_key_bytes())
    }
}

/// Verifies a detached signature over raw bytes. Never fails on a bad
/// signature: returns `false`.
pub trait Verifier: Send + Sync {
    /// The suite.
    fn alg(&self) -> SigAlg;
    /// True if `signature` is a valid signature of `payload`.
    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool;
}

/// The seven y-coordinate encodings (bit 255, the sign of x, cleared) of the
/// eight edwards25519 points of order 1, 2, 4 or 8, including the non-canonical
/// forms `p` and `p + 1`.
const ED25519_SMALL_ORDER_Y: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// The 32 bytes with bit 255 (the sign of x) cleared, or `None` for another length.
fn masked_y(key: &[u8]) -> Option<[u8; 32]> {
    let mut y: [u8; 32] = key.try_into().ok()?;
    y[31] &= 0x7f;
    Some(y)
}

/// True if `public_key` (32 raw bytes) encodes an edwards25519 point of small order.
///
/// Such a key identifies nobody: no private key exists for it, and one constant
/// signature verifies every message under it. A comparison against the fixed
/// list of encodings, with the sign bit ignored.
pub fn is_small_order_ed25519_key(public_key: &[u8]) -> bool {
    masked_y(public_key).is_some_and(|y| ED25519_SMALL_ORDER_Y.contains(&y))
}

/// True if `encoding` is 32 bytes whose y-coordinate (bit 255 cleared) is below
/// the field prime `p = 2^255 - 19`.
pub(crate) fn y_is_canonical(encoding: &[u8]) -> bool {
    let Some(y) = masked_y(encoding) else {
        return false;
    };
    // p in little-endian: ed ff .. ff 7f. Compare as a little-endian integer,
    // most significant byte first.
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    for i in (0..32).rev() {
        if y[i] != p[i] {
            return y[i] < p[i];
        }
    }
    false // y == p
}

/// True if `public_key` is 32 bytes whose y-coordinate (bit 255, the sign of x,
/// cleared) is below the field prime `p`.
pub fn is_canonical_ed25519_key(public_key: &[u8]) -> bool {
    y_is_canonical(public_key)
}

/// Why a verifier refuses `public_key` as an Ed25519 key, or `None` if it does not.
///
/// Checks, in order: the length (32 bytes), small order and the encoding.
pub fn ed25519_key_problem(public_key: &[u8]) -> Option<String> {
    if public_key.len() != 32 {
        return Some(format!(
            "an Ed25519 public key is 32 bytes, got {}",
            public_key.len()
        ));
    }
    if is_small_order_ed25519_key(public_key) {
        return Some("Ed25519 public key is a small-order point; it identifies nobody".into());
    }
    if !is_canonical_ed25519_key(public_key) {
        return Some("Ed25519 public key is not canonically encoded (y >= p)".into());
    }
    None
}

/// A short form of hostile text for messages: never echoed at full length.
pub(crate) fn short(text: &str) -> String {
    let mut out: String = text.chars().take(40).collect();
    if text.chars().nth(40).is_some() {
        out.push_str("...");
    }
    format!("{out:?}")
}

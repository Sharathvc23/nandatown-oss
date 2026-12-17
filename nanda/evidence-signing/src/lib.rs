//! Opt-in portable-evidence boundary; it does not replace native identity (#39).
//!
//! Reuses the unchanged Rust `sm-signing` prototype. No production assurance is
//! inferred from interoperability tests. Only Ed25519 is enabled here. Callers
//! retain the exact profile-specific signed bytes; this crate never parses or
//! reserializes the payload and never enrolls a key from offered evidence.

use sm_signing::{Fetcher, Relationship, SigAlg, resolve_key, verifier_for_key};

pub mod cose;

/// Maximum opaque payload size accepted by this profile.
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;

/// A refused proof. Stable categories deliberately contain no payload/key data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Empty/overlong identifiers, invalid key encoding, or an oversized payload.
    Malformed,
    /// Only this adapter's explicitly selected Ed25519 profile is supported.
    Algorithm,
    /// Caller context or resolved method/controller/key differs from held pins.
    Binding,
    /// Resolution failed under the supplied fetch/trust policy.
    Resolution,
    /// The exact bytes do not verify under the held key.
    Signature,
}

/// A binding supplied by an authenticated operator/native identity integration.
///
/// This is not a DID issuer or a registry: construction does not establish that
/// the operator's binding is true. Do not deserialize this from offered evidence.
#[derive(Debug, Clone)]
pub struct PinnedKey {
    native_agent_id: String,
    key_id: String,
    controller: String,
    public_key: Vec<u8>,
}

fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 8192 && !value.chars().any(char::is_control)
}

impl PinnedKey {
    /// Retain independently configured binding and refuse malformed/weak keys.
    pub fn new(
        native_agent_id: String,
        key_id: String,
        controller: String,
        public_key: Vec<u8>,
    ) -> Result<Self, Refusal> {
        if ![&native_agent_id, &key_id, &controller]
            .iter()
            .all(|s| identifier(s))
        {
            return Err(Refusal::Malformed);
        }
        verifier_for_key(SigAlg::Ed25519, &public_key).map_err(|_| Refusal::Malformed)?;
        Ok(Self {
            native_agent_id,
            key_id,
            controller,
            public_key,
        })
    }

    /// Verify an offered proof against the expected native agent and held key.
    ///
    /// `fetch=None` is the offline default: did:key resolves locally; did:web
    /// refuses. A supplied fetcher owns network allowlists, redirects, pinning,
    /// freshness and caching; resolution still checks assertionMethod and every
    /// held pin. A successful result proves possession over these bytes only.
    pub fn verify_exact<'a>(
        &self,
        expected_native_agent: &str,
        proof: Proof<'a>,
        fetch: Option<Fetcher<'_>>,
    ) -> Result<VerifiedBytes<'a>, Refusal> {
        self.verify_bounded(expected_native_agent, proof, fetch, MAX_PAYLOAD_BYTES)
    }

    fn verify_bounded<'a>(
        &self,
        expected_native_agent: &str,
        proof: Proof<'a>,
        fetch: Option<Fetcher<'_>>,
        max_bytes: usize,
    ) -> Result<VerifiedBytes<'a>, Refusal> {
        if proof.algorithm != SigAlg::Ed25519 {
            return Err(Refusal::Algorithm);
        }
        if proof.payload.len() > max_bytes || proof.signature.len() != 64 {
            return Err(Refusal::Malformed);
        }
        if expected_native_agent != self.native_agent_id
            || proof.key_id != self.key_id
            || proof.controller != self.controller
        {
            return Err(Refusal::Binding);
        }
        let resolved = resolve_key(&self.key_id, Relationship::AssertionMethod, fetch)
            .map_err(|_| Refusal::Resolution)?;
        if resolved.alg != SigAlg::Ed25519
            || resolved.id != self.key_id
            || resolved.controller != self.controller
            || resolved.public_key != self.public_key
        {
            return Err(Refusal::Binding);
        }
        let verifier =
            verifier_for_key(SigAlg::Ed25519, &self.public_key).map_err(|_| Refusal::Malformed)?;
        if !verifier.verify(proof.payload, proof.signature) {
            return Err(Refusal::Signature);
        }
        Ok(VerifiedBytes {
            payload: proof.payload,
        })
    }
}

/// Offered signature metadata and opaque bytes; every field is untrusted.
#[derive(Clone, Copy)]
pub struct Proof<'a> {
    /// The exact, explicitly selected algorithm, not inferred from key length.
    pub algorithm: SigAlg,
    /// Absolute DID verification-method URL matching the held pin.
    pub key_id: &'a str,
    /// Controller matching the independently configured controller pin.
    pub controller: &'a str,
    /// Original profile-specific signed bytes, including any domain prefix.
    pub payload: &'a [u8],
    /// Detached Ed25519 signature bytes.
    pub signature: &'a [u8],
}

/// A possession proof over exact bytes. Has no acceptance/authority conversion.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedBytes<'a> {
    payload: &'a [u8],
}

impl<'a> VerifiedBytes<'a> {
    /// Original bytes; callers apply the specific receipt/grant profile next.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// The signature suite re-exported for this optional adapter's callers.
pub use sm_signing::SigAlg as Algorithm;

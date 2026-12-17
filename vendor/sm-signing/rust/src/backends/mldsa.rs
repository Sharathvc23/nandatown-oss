//! ML-DSA (FIPS 204) backend on a third-party ML-DSA crate (SPEC §8.2).
//!
//! - A 32-byte secret is the seed `xi` of ML-DSA.KeyGen_internal.
//! - Signing is pure, hedged ML-DSA.Sign with the empty context string, using
//!   the operating system's random number generator.
//! - Verification is pure ML-DSA.Verify with the empty context string.
//! - A key or signature of the wrong length is refused before it reaches the
//!   library (the hybrid profile checks lengths first as well).

use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature};

use crate::base::{Error, SigAlg, Signer, Verifier};
use crate::multicodec::public_key_size;

trait Params: MlDsaParams + Send + Sync + 'static {}
impl Params for MlDsa44 {}
impl Params for MlDsa65 {}
impl Params for MlDsa87 {}

struct MlDsaSigner<P: Params> {
    alg: SigAlg,
    key: ml_dsa::SigningKey<P>,
    public: Vec<u8>,
}

impl<P: Params> Signer for MlDsaSigner<P> {
    fn alg(&self) -> SigAlg {
        self.alg
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = getrandom::SysRng;
        let signature = self
            .key
            .expanded_key()
            .sign_randomized(payload, &[], &mut rng)
            .map_err(|_| Error::Hybrid(format!("{} signing failed", self.alg)))?;
        Ok(signature.encode().to_vec())
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.public.clone()
    }
}

struct MlDsaVerifier<P: Params> {
    alg: SigAlg,
    key: ml_dsa::VerifyingKey<P>,
}

impl<P: Params> Verifier for MlDsaVerifier<P> {
    fn alg(&self) -> SigAlg {
        self.alg
    }

    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        match Signature::<P>::try_from(signature) {
            Ok(sig) => self.key.verify_with_context(payload, &[], &sig),
            Err(_) => false,
        }
    }
}

fn signer<P: Params>(alg: SigAlg, secret: &[u8]) -> Result<Box<dyn Signer>, Error> {
    let seed = ml_dsa::Seed::try_from(secret).map_err(|_| {
        Error::Invalid(format!(
            "an {alg} secret (seed) is 32 bytes, got {}",
            secret.len()
        ))
    })?;
    let key = ml_dsa::SigningKey::<P>::from_seed(&seed);
    let public = key.expanded_key().verifying_key().encode().to_vec();
    Ok(Box::new(MlDsaSigner { alg, key, public }))
}

fn verifier<P: Params>(alg: SigAlg, public_key: &[u8]) -> Result<Box<dyn Verifier>, Error> {
    if public_key.len() != public_key_size(alg) {
        return Err(Error::Invalid(format!(
            "{alg} public key must be {} bytes, got {}",
            public_key_size(alg),
            public_key.len()
        )));
    }
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| Error::Invalid(format!("{alg} public key has the wrong length")))?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    Ok(Box::new(MlDsaVerifier { alg, key }))
}

pub(crate) fn make_signer(alg: SigAlg, secret: &[u8]) -> Result<Box<dyn Signer>, Error> {
    match alg {
        SigAlg::MlDsa44 => signer::<MlDsa44>(alg, secret),
        SigAlg::MlDsa65 => signer::<MlDsa65>(alg, secret),
        SigAlg::MlDsa87 => signer::<MlDsa87>(alg, secret),
        SigAlg::Ed25519 => Err(Error::UnsupportedAlgorithm(format!(
            "{alg} is not an ML-DSA suite"
        ))),
    }
}

pub(crate) fn make_verifier(alg: SigAlg, public_key: &[u8]) -> Result<Box<dyn Verifier>, Error> {
    match alg {
        SigAlg::MlDsa44 => verifier::<MlDsa44>(alg, public_key),
        SigAlg::MlDsa65 => verifier::<MlDsa65>(alg, public_key),
        SigAlg::MlDsa87 => verifier::<MlDsa87>(alg, public_key),
        SigAlg::Ed25519 => Err(Error::UnsupportedAlgorithm(format!(
            "{alg} is not an ML-DSA suite"
        ))),
    }
}

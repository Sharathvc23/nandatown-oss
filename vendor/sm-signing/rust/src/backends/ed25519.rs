//! Ed25519 backend (SPEC §3, §8.1).
//!
//! Signing uses an Ed25519 library. Verification is written out on top of
//! a curve library's public API so that every rule of SPEC §8.1 is an
//! explicit step rather than a property of a library default:
//!
//! - the public key is refused when it is not 32 bytes, is a small-order point
//!   or is not canonically encoded (`y >= p`) — that is an error when building
//!   the verifier, not `false`;
//! - a signature that is not 64 bytes is `false`;
//! - `S` must be canonical (`S < L`);
//! - `R` must be a canonical encoding of a curve point (RFC 8032 §5.1.3);
//! - the cofactorless equation `[S]B = R + [k]A`, `k = SHA-512(R || A || M) mod L`.
//!
//! A public key that passes those checks but does not decode to a curve point
//! still gives a verifier (as with the Python reference's backend); every
//! signature then verifies as `false`.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::Signer as _;
use sha2::{Digest, Sha512};

use crate::base::{ed25519_key_problem, Error, SigAlg, Signer, Verifier};

pub(crate) struct Ed25519Signer {
    key: ed25519_dalek::SigningKey,
    public: [u8; 32],
}

impl Ed25519Signer {
    pub(crate) fn new(secret: &[u8]) -> Result<Self, Error> {
        let seed: [u8; 32] = secret.try_into().map_err(|_| {
            Error::Invalid(format!(
                "an Ed25519 secret is 32 bytes, got {}",
                secret.len()
            ))
        })?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        Ok(Self { key, public })
    }
}

impl Signer for Ed25519Signer {
    fn alg(&self) -> SigAlg {
        SigAlg::Ed25519
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(payload).to_bytes().to_vec())
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.public.to_vec()
    }
}

pub(crate) struct Ed25519Verifier {
    encoded: [u8; 32],
    point: Option<EdwardsPoint>,
}

impl Ed25519Verifier {
    pub(crate) fn new(public_key: &[u8]) -> Result<Self, Error> {
        if let Some(problem) = ed25519_key_problem(public_key) {
            return Err(Error::Invalid(problem));
        }
        let encoded: [u8; 32] = public_key
            .try_into()
            .map_err(|_| Error::Invalid("an Ed25519 public key is 32 bytes".into()))?;
        let point = CompressedEdwardsY(encoded).decompress_rfc8032();
        Ok(Self { encoded, point })
    }
}

impl Verifier for Ed25519Verifier {
    fn alg(&self) -> SigAlg {
        SigAlg::Ed25519
    }

    #[allow(non_snake_case)] // R, S, A, B as in RFC 8032
    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        let Some(A) = self.point else {
            return false;
        };
        let Ok(signature) = <&[u8; 64]>::try_from(signature) else {
            return false;
        };
        let (r_bytes, s_bytes) = signature.split_at(32);
        let (Ok(r_bytes), Ok(s_bytes)) =
            (<[u8; 32]>::try_from(r_bytes), <[u8; 32]>::try_from(s_bytes))
        else {
            return false;
        };
        // S < L.
        let Some(S) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return false;
        };
        // Canonical R that decodes to a curve point.
        if !crate::base::y_is_canonical(&r_bytes) {
            return false;
        }
        let Some(R) = CompressedEdwardsY(r_bytes).decompress_rfc8032() else {
            return false;
        };
        // k = SHA-512(R || A || M) mod L, with A as encoded (canonical, checked at construction).
        let digest = Sha512::new()
            .chain_update(r_bytes)
            .chain_update(self.encoded)
            .chain_update(payload)
            .finalize();
        let mut wide = [0u8; 64];
        wide.copy_from_slice(&digest);
        let k = Scalar::from_bytes_mod_order_wide(&wide);
        // Cofactorless: [S]B - [k]A == R.
        EdwardsPoint::vartime_double_scalar_mul_basepoint(&k, &(-A), &S) == R
    }
}

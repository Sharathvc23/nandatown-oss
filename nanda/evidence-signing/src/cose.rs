//! Optional, bounded COSE_Sign1 export for original task-evidence bytes.
//!
//! Narrow Rust expression of the MIT-licensed `sm-cose` framing contract at
//! 00db700d895278b4017c7a54abff8fad752ecea7. See `tests/reference/COSE_PROVENANCE.json`
//! and the retained license in the crate's tests. This is not a general CBOR,
//! SCITT or receipt verifier. Cryptography uses the existing `sm-signing` backend.
//! Verification preserves transmitted protected bytes and grants no authority.

use sm_signing::{Fetcher, SigAlg, Signer, verifier_for_key};

use crate::{MAX_PAYLOAD_BYTES, PinnedKey, Proof, Refusal, VerifiedBytes};

/// Application-specific, unregistered content type binding this export version.
pub const CONTENT_TYPE: &str = "application/vnd.nanda.task-evidence+json;version=1";
/// Separate opt-in document handoff profile. Existing task methods stay fixed.
pub const DISCLOSURE_CONTENT_TYPE: &str = "application/vnd.nanda.disclosure+json;version=1";
/// Maximum protected-header size, including the held verification method ID.
pub const MAX_PROTECTED_BYTES: usize = 16 * 1024;
/// Envelope bound, separate from the one-MiB original-payload bound.
pub const MAX_ENVELOPE_BYTES: usize = MAX_PAYLOAD_BYTES + MAX_PROTECTED_BYTES + 128;

impl PinnedKey {
    /// Sign original bytes as this profile's tagged COSE_Sign1.
    ///
    /// The signer must match the held agent/key binding. The protected header
    /// carries Ed25519 (-19), the versioned content type and the held key ID.
    /// External AAD and the unprotected header are empty. This does not validate
    /// an inner receipt or assert correct/accepted completion. No key is created.
    pub fn export_cose(
        &self,
        expected_native_agent: &str,
        payload: &[u8],
        signer: &dyn Signer,
    ) -> Result<Vec<u8>, Refusal> {
        self.export_profile(expected_native_agent, payload, signer, CONTENT_TYPE)
    }
    /// Export only the explicit document disclosure content type.
    pub fn export_disclosure_cose(
        &self,
        expected_native_agent: &str,
        payload: &[u8],
        signer: &dyn Signer,
    ) -> Result<Vec<u8>, Refusal> {
        self.export_profile(
            expected_native_agent,
            payload,
            signer,
            DISCLOSURE_CONTENT_TYPE,
        )
    }
    fn export_profile(
        &self,
        expected_native_agent: &str,
        payload: &[u8],
        signer: &dyn Signer,
        content_type: &str,
    ) -> Result<Vec<u8>, Refusal> {
        if signer.alg() != SigAlg::Ed25519 {
            return Err(Refusal::Algorithm);
        }
        if expected_native_agent != self.native_agent_id
            || signer.public_key_bytes() != self.public_key
        {
            return Err(Refusal::Binding);
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(Refusal::Malformed);
        }
        let mut protected = vec![0xa3, 0x01, 0x32, 0x03];
        text(&mut protected, content_type);
        protected.push(0x04);
        bytes(&mut protected, self.key_id.as_bytes());
        let input = signature_input(&protected, payload);
        let signature = signer.sign(&input).map_err(|_| Refusal::Signature)?;
        let verifier =
            verifier_for_key(SigAlg::Ed25519, &self.public_key).map_err(|_| Refusal::Malformed)?;
        if signature.len() != 64 || !verifier.verify(&input, &signature) {
            return Err(Refusal::Signature);
        }
        let mut encoded = vec![0xd2, 0x84];
        bytes(&mut encoded, &protected);
        encoded.push(0xa0);
        bytes(&mut encoded, payload);
        bytes(&mut encoded, &signature);
        Ok(encoded)
    }

    /// Verify this export against an independently held native-agent/key pin.
    ///
    /// Returns the original payload slice. It does not parse the payload or
    /// convert a signature into acceptance, a run grant or current permission.
    /// Only definite-length, flat headers with exactly alg/content-type/kid are
    /// supported. Unknown/critical/unprotected headers, detached payloads,
    /// trailing bytes, and algorithms other than -19 refuse. Non-minimal integer
    /// encodings and alternate protected-map order retain their original bytes.
    /// `fetch` has the same explicit trust policy as `verify_exact`.
    pub fn verify_cose<'a>(
        &self,
        expected_native_agent: &str,
        encoded: &'a [u8],
        fetch: Option<Fetcher<'_>>,
    ) -> Result<VerifiedBytes<'a>, Refusal> {
        self.verify_profile(expected_native_agent, encoded, fetch, CONTENT_TYPE)
    }
    /// Verify only the explicit document disclosure content type.
    pub fn verify_disclosure_cose<'a>(
        &self,
        expected_native_agent: &str,
        encoded: &'a [u8],
        fetch: Option<Fetcher<'_>>,
    ) -> Result<VerifiedBytes<'a>, Refusal> {
        self.verify_profile(
            expected_native_agent,
            encoded,
            fetch,
            DISCLOSURE_CONTENT_TYPE,
        )
    }
    fn verify_profile<'a>(
        &self,
        expected_native_agent: &str,
        encoded: &'a [u8],
        fetch: Option<Fetcher<'_>>,
        content_type: &str,
    ) -> Result<VerifiedBytes<'a>, Refusal> {
        if encoded.len() > MAX_ENVELOPE_BYTES {
            return Err(Refusal::Malformed);
        }
        let mut reader = Reader::new(encoded);
        reader.exact(6, 18)?;
        reader.exact(4, 4)?;
        let protected = reader.bytes(2, MAX_PROTECTED_BYTES)?;
        let kid = protected_key(protected, content_type)?;
        reader.exact(5, 0)?;
        let payload = reader.bytes(2, MAX_PAYLOAD_BYTES)?;
        let signature = reader.bytes(2, 64)?;
        if !reader.done() {
            return Err(Refusal::Malformed);
        }
        let input = signature_input(protected, payload);
        self.verify_bounded(
            expected_native_agent,
            Proof {
                algorithm: SigAlg::Ed25519,
                key_id: kid,
                controller: &self.controller,
                payload: &input,
                signature,
            },
            fetch,
            MAX_ENVELOPE_BYTES,
        )?;
        Ok(VerifiedBytes { payload })
    }
}

fn protected_key<'a>(raw: &'a [u8], content_type: &str) -> Result<&'a str, Refusal> {
    let mut reader = Reader::new(raw);
    reader.exact(5, 3)?;
    let mut seen = 0;
    let mut kid = None;
    for _ in 0..3 {
        let label = reader.arg(0)?;
        let flag = match label {
            1 => 1,
            3 => 2,
            4 => 4,
            _ => return Err(Refusal::Malformed),
        };
        if seen & flag != 0 {
            return Err(Refusal::Malformed);
        }
        seen |= flag;
        match label {
            1 => {
                if reader.arg(1).map_err(|_| Refusal::Algorithm)? != 18 {
                    return Err(Refusal::Algorithm);
                }
            }
            3 => {
                if reader.bytes(3, content_type.len())? != content_type.as_bytes() {
                    return Err(Refusal::Binding);
                }
            }
            4 => {
                kid = Some(
                    std::str::from_utf8(reader.bytes(2, 8192)?).map_err(|_| Refusal::Malformed)?,
                );
            }
            _ => unreachable!("label checked above"),
        }
    }
    if seen != 7 || !reader.done() {
        return Err(Refusal::Malformed);
    }
    kid.ok_or(Refusal::Malformed)
}

fn signature_input(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut input = vec![0x84];
    text(&mut input, "Signature1");
    bytes(&mut input, protected);
    bytes(&mut input, &[]);
    bytes(&mut input, payload);
    input
}

fn head(output: &mut Vec<u8>, major: u8, value: usize) {
    let value = value as u64;
    let prefix = major << 5;
    if value < 24 {
        output.push(prefix | value as u8);
    } else if value <= u8::MAX.into() {
        output.extend_from_slice(&[prefix | 24, value as u8]);
    } else if value <= u16::MAX.into() {
        output.push(prefix | 25);
        output.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX.into() {
        output.push(prefix | 26);
        output.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        output.push(prefix | 27);
        output.extend_from_slice(&value.to_be_bytes());
    }
}

fn bytes(output: &mut Vec<u8>, value: &[u8]) {
    head(output, 2, value.len());
    output.extend_from_slice(value);
}

fn text(output: &mut Vec<u8>, value: &str) {
    head(output, 3, value.len());
    output.extend_from_slice(value.as_bytes());
}

// Schema-specific cursor: no recursive values, dynamic maps or advertised-length
// allocation. Bounds are checked before slicing. This intentionally refuses
// arbitrary CBOR instead of silently applying a generic decoder's defaults.
struct Reader<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], Refusal> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(Refusal::Malformed)?;
        let part = self
            .input
            .get(self.position..end)
            .ok_or(Refusal::Malformed)?;
        self.position = end;
        Ok(part)
    }

    fn arg(&mut self, major: u8) -> Result<u64, Refusal> {
        let first = self.take(1)?[0];
        if first >> 5 != major {
            return Err(Refusal::Malformed);
        }
        let additional = first & 31;
        let count = match additional {
            0..=23 => return Ok(additional.into()),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(Refusal::Malformed),
        };
        let mut value = 0;
        for byte in self.take(count)? {
            value = (value << 8) | u64::from(*byte);
        }
        Ok(value)
    }

    fn exact(&mut self, major: u8, value: u64) -> Result<(), Refusal> {
        if self.arg(major)? != value {
            return Err(Refusal::Malformed);
        }
        Ok(())
    }

    fn bytes(&mut self, major: u8, maximum: usize) -> Result<&'a [u8], Refusal> {
        let length = usize::try_from(self.arg(major)?).map_err(|_| Refusal::Malformed)?;
        if length > maximum {
            return Err(Refusal::Malformed);
        }
        self.take(length)
    }

    fn done(&self) -> bool {
        self.position == self.input.len()
    }
}

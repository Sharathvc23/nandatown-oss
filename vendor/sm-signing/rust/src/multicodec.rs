//! `did:key` + multibase(base58btc) encoding (SPEC §3.1).
//!
//! Parsing is strict and bounded: text longer than [`MAX_MULTIBASE_CHARS`]
//! ([`MAX_DID_KEY_CHARS`] for a `did:key`) is rejected before any decoding,
//! because base58 decoding costs time proportional to the square of the length.
//! A multicodec prefix must be a minimal varint and the key must have the length
//! its suite defines, so one key has exactly one `did:key` string.

use crate::base::{Error, SigAlg};

/// `ed25519-pub` (varint `ed 01`). The Ed25519 did:key wire form MUST NOT change.
pub const ED25519_MULTICODEC: u64 = 0xed;
/// `mldsa-44-pub` (varint `90 24`).
pub const ML_DSA_44_MULTICODEC: u64 = 0x1210;
/// `mldsa-65-pub` (varint `91 24`).
pub const ML_DSA_65_MULTICODEC: u64 = 0x1211;
/// `mldsa-87-pub` (varint `92 24`).
pub const ML_DSA_87_MULTICODEC: u64 = 0x1212;

/// Placeholder values used for ML-DSA up to package 0.2.0. Never produced; always rejected.
pub const RETIRED_PLACEHOLDER_MULTICODECS: [u64; 3] = [0x1207, 0x1208, 0x1209];

/// Longest multibase / base58 text the parsers decode by default.
pub const MAX_MULTIBASE_CHARS: usize = 4096;

/// Longest `did:key` string [`parse_did_key`] decodes by default.
pub const MAX_DID_KEY_CHARS: usize = "did:key:".len() + MAX_MULTIBASE_CHARS;

/// An unsigned varint is at most 9 bytes (63 bits).
const MAX_VARINT_BYTES: usize = 9;

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Raw public key size in bytes for `alg` (RFC 8032; FIPS 204).
pub fn public_key_size(alg: SigAlg) -> usize {
    match alg {
        SigAlg::Ed25519 => 32,
        SigAlg::MlDsa44 => 1312,
        SigAlg::MlDsa65 => 1952,
        SigAlg::MlDsa87 => 2592,
    }
}

/// The multicodec code point for `alg`.
pub fn multicodec_for(alg: SigAlg) -> u64 {
    match alg {
        SigAlg::Ed25519 => ED25519_MULTICODEC,
        SigAlg::MlDsa44 => ML_DSA_44_MULTICODEC,
        SigAlg::MlDsa65 => ML_DSA_65_MULTICODEC,
        SigAlg::MlDsa87 => ML_DSA_87_MULTICODEC,
    }
}

fn alg_for_code(code: u64) -> Result<SigAlg, Error> {
    if RETIRED_PLACEHOLDER_MULTICODECS.contains(&code) {
        return Err(Error::UnsupportedAlgorithm(format!(
            "multicodec 0x{code:x} is a retired ML-DSA placeholder (sm-signing <= 0.2.0); \
             ML-DSA public keys use 0x1210/0x1211/0x1212"
        )));
    }
    SigAlg::ALL
        .into_iter()
        .find(|alg| multicodec_for(*alg) == code)
        .ok_or_else(|| Error::UnsupportedAlgorithm(format!("unknown multicodec 0x{code:x}")))
}

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            out.push(byte | 0x80);
        } else {
            out.push(byte);
            return out;
        }
    }
}

/// Read one unsigned varint from the start of `data`: `(value, length)`.
///
/// Rejects a varint that is truncated, longer than 9 bytes, or not minimal.
fn read_varint(data: &[u8]) -> Result<(u64, usize), Error> {
    let mut n: u64 = 0;
    for (i, &byte) in data.iter().take(MAX_VARINT_BYTES).enumerate() {
        n |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            if byte == 0 && i > 0 {
                return Err(Error::Invalid("varint is not minimally encoded".into()));
            }
            return Ok((n, i + 1));
        }
    }
    if data.len() >= MAX_VARINT_BYTES {
        return Err(Error::Invalid("varint is longer than 9 bytes".into()));
    }
    Err(Error::Invalid("truncated varint".into()))
}

fn require_len(text: &str, what: &str, max_len: Option<usize>) -> Result<(), Error> {
    if let Some(max) = max_len {
        // Counted in characters, as the reference does, without walking all
        // of a huge text.
        if crate::text::chars_exceed(text, max) {
            return Err(Error::Invalid(format!(
                "{what} is longer than {max} characters"
            )));
        }
    }
    Ok(())
}

/// base58btc encoding.
pub fn base58btc_encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // Little-endian base-58 digits of the big-endian number.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(B58[usize::from(d)])),
    );
    out
}

/// Decode base58btc text, rejecting text longer than [`MAX_MULTIBASE_CHARS`].
pub fn base58btc_decode(text: &str) -> Result<Vec<u8>, Error> {
    base58btc_decode_bounded(text, Some(MAX_MULTIBASE_CHARS))
}

/// Decode base58btc text. Text longer than `max_len` characters is rejected
/// before any decoding; pass `None` only for input whose size you control.
pub fn base58btc_decode_bounded(text: &str, max_len: Option<usize>) -> Result<Vec<u8>, Error> {
    require_len(text, "base58btc text", max_len)?;
    let mut values = Vec::with_capacity(text.len());
    for ch in text.chars() {
        let index = u8::try_from(ch)
            .ok()
            .and_then(|b| B58.iter().position(|&c| c == b))
            .ok_or_else(|| Error::Invalid(format!("invalid base58btc character: {ch:?}")))?;
        values.push(index as u32);
    }
    let zeros = values.iter().take_while(|&&v| v == 0).count();
    // Little-endian base-256 digits of the number.
    let mut bytes: Vec<u8> = Vec::with_capacity(values.len());
    for &value in &values[zeros..] {
        let mut carry = value;
        for byte in bytes.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// Multibase base58btc: the `z` prefix + base58btc(data).
pub fn multibase_b58btc(data: &[u8]) -> String {
    let mut out = String::from("z");
    out.push_str(&base58btc_encode(data));
    out
}

/// Decode multibase base58btc (`z...`), bounded by [`MAX_MULTIBASE_CHARS`].
pub fn multibase_decode(text: &str) -> Result<Vec<u8>, Error> {
    multibase_decode_bounded(text, Some(MAX_MULTIBASE_CHARS))
}

/// Decode multibase base58btc (`z...`); `max_len` bounds the whole text.
pub fn multibase_decode_bounded(text: &str, max_len: Option<usize>) -> Result<Vec<u8>, Error> {
    require_len(text, "multibase text", max_len)?;
    let Some(rest) = text.strip_prefix('z') else {
        return Err(Error::Invalid(
            "only multibase base58btc ('z...') is supported".into(),
        ));
    };
    base58btc_decode_bounded(rest, None)
}

/// The raw public key as multibase base58btc (no multicodec prefix; not a did:key).
pub fn public_key_multibase(_alg: SigAlg, public_key: &[u8]) -> String {
    multibase_b58btc(public_key)
}

/// Multibase base58btc of `varint(multicodec) || raw public key`: the part of a
/// `did:key` after `did:key:`, and the form of a container entry's `pub`.
pub fn multikey_encode(alg: SigAlg, public_key: &[u8]) -> String {
    let mut raw = varint(multicodec_for(alg));
    raw.extend_from_slice(public_key);
    multibase_b58btc(&raw)
}

/// Inverse of [`multikey_encode`], bounded by [`MAX_MULTIBASE_CHARS`].
pub fn multikey_decode(text: &str) -> Result<(SigAlg, Vec<u8>), Error> {
    multikey_decode_bounded(text, Some(MAX_MULTIBASE_CHARS))
}

/// Inverse of [`multikey_encode`]. Strict: minimal multicodec varint, known
/// code point ([`Error::UnsupportedAlgorithm`] otherwise), exact key length.
pub fn multikey_decode_bounded(
    text: &str,
    max_len: Option<usize>,
) -> Result<(SigAlg, Vec<u8>), Error> {
    let raw = multibase_decode_bounded(text, max_len)?;
    let (code, offset) = read_varint(&raw)?;
    let alg = alg_for_code(code)?;
    let key = raw.get(offset..).unwrap_or_default();
    if key.len() != public_key_size(alg) {
        return Err(Error::Invalid(format!(
            "{alg} public key must be {} bytes, got {}",
            public_key_size(alg),
            key.len()
        )));
    }
    Ok((alg, key.to_vec()))
}

/// A `did:key` string: `did:key:z` + base58btc(varint(multicodec) || pub).
pub fn did_key(alg: SigAlg, public_key: &[u8]) -> String {
    let mut out = String::from("did:key:");
    out.push_str(&multikey_encode(alg, public_key));
    out
}

/// Inverse of [`did_key`], bounded by [`MAX_DID_KEY_CHARS`].
pub fn parse_did_key(did: &str) -> Result<(SigAlg, Vec<u8>), Error> {
    parse_did_key_bounded(did, Some(MAX_DID_KEY_CHARS))
}

/// Inverse of [`did_key`]. Accepts exactly the strings [`did_key`] produces.
pub fn parse_did_key_bounded(
    did: &str,
    max_len: Option<usize>,
) -> Result<(SigAlg, Vec<u8>), Error> {
    require_len(did, "did:key", max_len)?;
    match did.strip_prefix("did:key:") {
        Some(rest) if rest.starts_with('z') => multikey_decode_bounded(rest, None),
        _ => Err(Error::Invalid("not a base58btc did:key".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_and_strictness() {
        for code in [0u64, 1, 0x7f, 0x80, 0xed, 0x1211, u64::MAX >> 1] {
            let enc = varint(code);
            assert_eq!(read_varint(&enc).ok(), Some((code, enc.len())));
        }
        assert!(read_varint(&[0xed, 0x81, 0x00]).is_err());
        assert!(read_varint(&[]).is_err());
        assert!(read_varint(&[0x80]).is_err());
        assert!(read_varint(&[0xff; 10]).is_err());
    }

    #[test]
    fn base58_round_trip() {
        for data in [&b""[..], b"\0", b"\0\0\x01", b"hello world", &[0xff; 32]] {
            let text = base58btc_encode(data);
            assert_eq!(base58btc_decode(&text).ok().as_deref(), Some(data));
        }
    }
}

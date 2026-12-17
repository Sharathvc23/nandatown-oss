//! Small, fully specified text rules shared by the hybrid profile: JSON
//! integers (SPEC §8.3), canonical base64 (§8.4), `issued_at` (§8.5), `kid`,
//! and the key-binding serializer `canonical_binding_bytes` (§5.2).

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::base::Error;
use crate::hybrid::MAX_NESTING_DEPTH;

/// Largest integer magnitude any domain of this crate accepts: 2^53 − 1.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// `value` as an integer if it is a JSON number with an integer value within
/// ±(2^53 − 1), whatever its spelling (`1`, `1.0`, `1e0`); `None` otherwise.
/// Booleans and strings are never numbers; `-0.0` is `0`.
pub fn json_integer(value: &Value) -> Option<i64> {
    let Value::Number(n) = value else {
        return None;
    };
    if let Some(i) = n.as_i64() {
        return (i.unsigned_abs() <= MAX_SAFE_INTEGER as u64).then_some(i);
    }
    if n.as_u64().is_some() {
        return None; // above i64::MAX, so above 2^53 − 1
    }
    let f = n.as_f64()?;
    if f.is_finite() && f.fract() == 0.0 && f.abs() <= MAX_SAFE_INTEGER as f64 {
        // Exact: |f| <= 2^53 − 1 is an integer representable in i64.
        return Some(f as i64);
    }
    None
}

/// Number of characters (Unicode scalar values) in `text`, at most `limit + 1`:
/// enough to tell whether `text` is within `limit`, without walking all of a huge text.
pub(crate) fn chars_exceed(text: &str, limit: usize) -> bool {
    text.len() > limit && text.chars().nth(limit).is_some()
}

/// Strict canonical standard padded base64 (RFC 4648 §4); an error for
/// anything else. `max_chars` is checked before decoding.
pub(crate) fn b64decode_strict(text: &str, max_chars: usize) -> Result<Vec<u8>, String> {
    if chars_exceed(text, max_chars) {
        return Err(format!("is longer than {max_chars} characters"));
    }
    let raw = STANDARD
        .decode(text)
        .map_err(|_| "is not standard padded base64".to_string())?;
    if STANDARD.encode(&raw) != text {
        return Err("is not canonical standard padded base64".into());
    }
    Ok(raw)
}

/// Standard padded base64.
pub(crate) fn b64encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

/// Lower-case hex.
pub(crate) fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xf)]));
    }
    out
}

/// `"sha256:" + hex(SHA-256(raw public key bytes))` (lower-case hex).
pub fn key_id(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    let mut out = String::from("sha256:");
    out.push_str(&hex(&digest));
    out
}

/// True for exactly `sha256:` followed by 64 lower-case hex digits.
pub(crate) fn is_kid(text: &str) -> bool {
    text.len() == 71
        && text.starts_with("sha256:")
        && text
            .bytes()
            .skip(7)
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_leap(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// SPEC §8.5: exactly `YYYY-MM-DDTHH:MM:SSZ`, year 0001–9999, a real proleptic
/// Gregorian date, hour 00–23, minute 00–59, second 00–59.
pub fn valid_issued_at(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 20 {
        return false;
    }
    let shape = b"dddd-dd-ddTdd:dd:ddZ";
    for (&c, &s) in b.iter().zip(shape.iter()) {
        let ok = if s == b'd' {
            c.is_ascii_digit()
        } else {
            c == s
        };
        if !ok {
            return false;
        }
    }
    let num = |range: std::ops::Range<usize>| -> u32 {
        b[range]
            .iter()
            .fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'))
    };
    let (year, month, day) = (num(0..4), num(5..7), num(8..10));
    let (hour, minute, second) = (num(11..13), num(14..16), num(17..19));
    (1..=9999).contains(&year)
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

/// The current UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn now_issued_at() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant's algorithm), proleptic Gregorian.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

fn printable_ascii(text: &str) -> bool {
    text.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn write_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for b in text.bytes() {
        if b == b'"' || b == b'\\' {
            out.push(b'\\');
        }
        out.push(b);
    }
    out.push(b'"');
}

fn plain(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), Error> {
    match value {
        Value::String(s) => {
            if !printable_ascii(s) {
                return Err(Error::Invalid(
                    "only printable ASCII (U+0020..U+007E) is allowed in strings".into(),
                ));
            }
            write_string(out, s);
        }
        Value::Number(_) => {
            let Some(i) = json_integer(value) else {
                return Err(Error::Invalid(
                    "only integers within ±(2**53 - 1) are allowed".into(),
                ));
            };
            out.extend_from_slice(i.to_string().as_bytes());
        }
        Value::Object(map) => {
            if depth > MAX_NESTING_DEPTH {
                return Err(Error::Invalid(format!(
                    "objects and arrays nested deeper than {MAX_NESTING_DEPTH} levels"
                )));
            }
            // Sorted here, not by relying on the map's own order (the JSON
            // library's `preserve_order` feature could be switched on by another crate).
            let mut members: Vec<(&String, &Value)> = map.iter().collect();
            members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (name, item)) in members.into_iter().enumerate() {
                if !printable_ascii(name) {
                    return Err(Error::Invalid(
                        "only printable ASCII (U+0020..U+007E) is allowed in member names".into(),
                    ));
                }
                if i > 0 {
                    out.push(b',');
                }
                write_string(out, name);
                out.push(b':');
                plain(item, out, depth + 1)?;
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            if depth > MAX_NESTING_DEPTH {
                return Err(Error::Invalid(format!(
                    "objects and arrays nested deeper than {MAX_NESTING_DEPTH} levels"
                )));
            }
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                plain(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Null | Value::Bool(_) => {
            return Err(Error::Invalid(
                "only object, array, string and integer are allowed".into(),
            ))
        }
    }
    Ok(())
}

/// Deterministic JSON bytes for a key-binding object (SPEC §5.2). Not a general
/// canonicalizer.
///
/// Accepts only objects, arrays, strings and integers (a number with an integer
/// value within ±(2^53 − 1), whatever its spelling); every string, member names
/// included, must be printable ASCII (U+0020..U+007E); nesting is limited to
/// [`MAX_NESTING_DEPTH`]; the top level must be an object. Anything else is
/// [`Error::Invalid`]. Output: no whitespace, members ordered by name, array
/// order kept, only `"` and `\` escaped, integers in decimal. For this input
/// domain the bytes equal RFC 8785 (JCS) output.
pub fn canonical_binding_bytes(obj: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    plain(obj, &mut out, 1)?;
    if !obj.is_object() {
        return Err(Error::Invalid(
            "a key-binding object must be a JSON object".into(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_strict() {
        assert_eq!(b64decode_strict("", 8).ok(), Some(vec![]));
        assert_eq!(b64decode_strict("AA==", 8).ok(), Some(vec![0]));
        for bad in [
            "AB==", "AA=", "AA===", "AA", "A A=", "AA==\n", "_w==", "-w==", "AA==AA==", "é=",
            "====",
        ] {
            assert!(b64decode_strict(bad, 100).is_err(), "{bad:?}");
        }
        assert!(b64decode_strict("AAAA", 3).is_err());
    }

    #[test]
    fn issued_at_grammar() {
        for ok in [
            "2026-12-04T10:00:00Z",
            "0001-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z",
            "2000-02-29T00:00:00Z",
            "2024-02-29T00:00:00Z",
        ] {
            assert!(valid_issued_at(ok), "{ok}");
        }
        for bad in [
            "0000-01-01T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2023-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01t00:00:00Z",
            "2026-01-01T00:00:00z",
            "2026-01-01 00:00:00Z",
            "2026-01-01T00:00:00.5Z",
            "2026-01-01T00:00:00+00:00",
            "２026-01-01T00:00:00Z",
        ] {
            assert!(!valid_issued_at(bad), "{bad}");
        }
        assert!(valid_issued_at(&now_issued_at()));
    }

    #[test]
    fn json_integers() {
        use serde_json::json;
        assert_eq!(json_integer(&json!(1)), Some(1));
        assert_eq!(json_integer(&json!(1.0)), Some(1));
        assert_eq!(json_integer(&json!(-0.0)), Some(0));
        assert_eq!(json_integer(&json!(1.5)), None);
        assert_eq!(json_integer(&json!(true)), None);
        assert_eq!(json_integer(&json!("1")), None);
        assert_eq!(
            json_integer(&json!(9_007_199_254_740_991_i64)),
            Some(9_007_199_254_740_991)
        );
        assert_eq!(json_integer(&json!(9_007_199_254_740_992_i64)), None);
        assert_eq!(json_integer(&json!(-9_007_199_254_740_992_i64)), None);
        assert_eq!(json_integer(&json!(u64::MAX)), None);
        assert_eq!(json_integer(&json!(9_007_199_254_740_992.0)), None);
        assert_eq!(json_integer(&json!(i64::MIN)), None);
    }
}

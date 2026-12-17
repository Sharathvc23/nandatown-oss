//! A strict JSON reader for received objects (SPEC §8.3).
//!
//! Signatures cover bytes that the caller derives from a parsed object. If two
//! implementations parse the same text into different values, they disagree
//! about the same signature. [`parse_json_strict`] therefore rejects, with
//! [`StrictJsonError`]:
//!
//! - text that is not RFC 8259 JSON, including a leading byte-order mark and
//!   invalid UTF-8;
//! - an object with two members of the same name, after escapes are decoded;
//! - `NaN`, `Infinity` and `-Infinity`;
//! - a number too large to be a finite IEEE 754 double;
//! - a string or member name holding an unpaired UTF-16 surrogate escape;
//! - objects and arrays nested deeper than [`MAX_JSON_DEPTH`] levels, the top
//!   level being level 1, measured on the text before it is parsed.
//!
//! The reader is a small hand-written recursive-descent parser whose recursion
//! is bounded by [`MAX_JSON_DEPTH`]. Numbers: an integer literal that fits `i64`
//! (or `u64`) is kept exactly; any other number is read as the nearest `f64`
//! (correctly rounded), and rejected if that is not finite. An integer literal of
//! 16 or more digits is rejected unless every reader reads it alike: its value is
//! exactly a double, or it is how RFC 8785 writes its nearest double
//! ([`integer_token_is_portable`], SPEC §8.3). So `123456789012345678901234567890`
//! is rejected, and `1180591620717411303424` (exactly 2^70) is read as a double.

use serde_json::{Map, Number, Value};
use std::fmt;

/// Deepest nesting of objects and arrays [`parse_json_strict`] reads, the top
/// level being level 1.
pub const MAX_JSON_DEPTH: usize = 128;

/// The text is not JSON that every implementation reads the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictJsonError(pub String);

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "strict JSON: {}", self.0)
    }
}

impl std::error::Error for StrictJsonError {}

fn err<T>(message: impl Into<String>) -> Result<T, StrictJsonError> {
    Err(StrictJsonError(message.into()))
}

/// Deepest nesting of `[` and `{` outside strings. Linear; never recurses.
/// Works on bytes: in UTF-8 no byte of a multi-byte character is ASCII.
fn depth(text: &[u8]) -> usize {
    let mut depth: usize = 0;
    let mut deepest: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &ch in text {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_string = false;
            }
        } else if ch == b'"' {
            in_string = true;
        } else if ch == b'[' || ch == b'{' {
            depth += 1;
            if depth > deepest {
                deepest = depth;
                if deepest > MAX_JSON_DEPTH {
                    return deepest;
                }
            }
        } else if ch == b']' || ch == b'}' {
            // The reference lets the counter go negative on unbalanced text;
            // saturating at zero only makes the bound stricter there, and such
            // text is rejected by the parser in any case.
            depth = depth.saturating_sub(1);
        }
    }
    deepest
}

/// Parse `text` (UTF-8 bytes or a `&str`) as JSON, rejecting what
/// implementations read differently. Never panics; time is linear in the input
/// (plus `O(n log n)` for duplicate detection).
pub fn parse_json_strict<T: AsRef<[u8]> + ?Sized>(text: &T) -> Result<Value, StrictJsonError> {
    let bytes = text.as_ref();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return err("not UTF-8");
    };
    if text.starts_with('\u{feff}') {
        return err("a byte-order mark is not JSON");
    }
    if depth(bytes) > MAX_JSON_DEPTH {
        return err(format!(
            "objects and arrays nested deeper than {MAX_JSON_DEPTH} levels"
        ));
    }
    let mut parser = Parser { bytes, pos: 0 };
    parser.skip_ws();
    let value = parser.value(1)?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return err(format!("not JSON: extra data at byte {}", parser.pos));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), StrictJsonError> {
        let end = self.pos.saturating_add(literal.len());
        if self.bytes.get(self.pos..end) == Some(literal) {
            self.pos = end;
            Ok(())
        } else {
            err(format!("not JSON: unexpected text at byte {}", self.pos))
        }
    }

    /// One value. `level` is the nesting level an object or array here would have.
    fn value(&mut self, level: usize) -> Result<Value, StrictJsonError> {
        match self.peek() {
            Some(b'{') => self.object(level),
            Some(b'[') => self.array(level),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.expect_literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|()| Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => err(format!(
                "not JSON: unexpected character at byte {}",
                self.pos
            )),
            None => err("not JSON: unexpected end of text"),
        }
    }

    fn object(&mut self, level: usize) -> Result<Value, StrictJsonError> {
        if level > MAX_JSON_DEPTH {
            return err(format!(
                "objects and arrays nested deeper than {MAX_JSON_DEPTH} levels"
            ));
        }
        self.pos += 1; // '{'
        let mut map = Map::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return err(format!(
                    "not JSON: expected a member name at byte {}",
                    self.pos
                ));
            }
            let name = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return err(format!("not JSON: expected ':' at byte {}", self.pos));
            }
            self.pos += 1;
            self.skip_ws();
            let item = self.value(level + 1)?;
            if map.contains_key(&name) {
                let shown: String = name.chars().take(40).collect();
                return err(format!("duplicate member name {shown:?}"));
            }
            map.insert(name, item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => {
                    return err(format!(
                        "not JSON: expected ',' or '}}' at byte {}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn array(&mut self, level: usize) -> Result<Value, StrictJsonError> {
        if level > MAX_JSON_DEPTH {
            return err(format!(
                "objects and arrays nested deeper than {MAX_JSON_DEPTH} levels"
            ));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(level + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => {
                    return err(format!(
                        "not JSON: expected ',' or ']' at byte {}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, StrictJsonError> {
        let end = self.pos.saturating_add(4);
        let Some(digits) = self.bytes.get(self.pos..end) else {
            return err("not JSON: truncated \\u escape");
        };
        let mut n: u32 = 0;
        for &d in digits {
            let v = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return err("not JSON: invalid \\u escape"),
            };
            n = n * 16 + u32::from(v);
        }
        self.pos = end;
        Ok(n)
    }

    fn string(&mut self) -> Result<String, StrictJsonError> {
        self.pos += 1; // opening quote
        let mut out: Vec<u8> = Vec::new();
        loop {
            let Some(b) = self.peek() else {
                return err("not JSON: unterminated string");
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    // The input was valid UTF-8 and escapes push whole characters.
                    return String::from_utf8(out).or_else(|_| err("not UTF-8"));
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(e) = self.peek() else {
                        return err("not JSON: unterminated string");
                    };
                    self.pos += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode_escape()?,
                        _ => return err("not JSON: invalid escape"),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0x00..=0x1f => return err("not JSON: raw control character in a string"),
                _ => {
                    out.push(b);
                    self.pos += 1;
                }
            }
        }
    }

    /// The character of a `\uXXXX` escape (the `\u` already consumed), joining
    /// a surrogate pair. An unpaired surrogate is rejected.
    fn unicode_escape(&mut self) -> Result<char, StrictJsonError> {
        let first = self.hex4()?;
        let code = match first {
            0xd800..=0xdbff => {
                let end = self.pos.saturating_add(2);
                if self.bytes.get(self.pos..end) != Some(b"\\u") {
                    return err("a string holds an unpaired surrogate");
                }
                let save = self.pos;
                self.pos = end;
                let second = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&second) {
                    self.pos = save;
                    return err("a string holds an unpaired surrogate");
                }
                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
            }
            0xdc00..=0xdfff => return err("a string holds an unpaired surrogate"),
            _ => first,
        };
        char::from_u32(code).map_or_else(|| err("a string holds an invalid code point"), Ok)
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, StrictJsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return err(format!("not JSON: invalid number at byte {start}")),
        }
        let mut integer = true;
        if self.peek() == Some(b'.') {
            integer = false;
            self.pos += 1;
            if self.digits() == 0 {
                return err(format!("not JSON: invalid number at byte {start}"));
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            integer = false;
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return err(format!("not JSON: invalid number at byte {start}"));
            }
        }
        let Some(Ok(literal)) = self.bytes.get(start..self.pos).map(std::str::from_utf8) else {
            return err("not JSON: invalid number");
        };
        let parsed: f64 = literal
            .parse()
            .or_else(|_| err(format!("not JSON: invalid number at byte {start}")))?;
        if integer {
            if parsed.is_finite() && !integer_token_is_portable(literal, parsed) {
                let shown: String = literal.chars().take(40).collect();
                return err(format!(
                    "integer {shown:?} has no exact double and is not how RFC 8785 writes its nearest double"
                ));
            }
            if let Ok(n) = literal.parse::<i64>() {
                return Ok(Value::Number(n.into()));
            }
            if let Ok(n) = literal.parse::<u64>() {
                return Ok(Value::Number(n.into()));
            }
        }
        match Number::from_f64(parsed) {
            Some(n) if parsed.is_finite() => Ok(Value::Number(n)),
            _ => {
                let shown: String = literal.chars().take(40).collect();
                err(format!(
                    "number {shown:?} is too large to be a finite double"
                ))
            }
        }
    }
}

/// Whether every reader gets the same number from an integer token (SPEC §8.3).
///
/// A reader that keeps integers exactly and one that reads every number as a
/// double agree when the token's value is exactly `nearest`, the double nearest
/// to it, or when the token is how RFC 8785 writes `nearest`. A token of 15
/// digits or fewer is always exact.
pub fn integer_token_is_portable(token: &str, nearest: f64) -> bool {
    let digits = token.strip_prefix('-').unwrap_or(token);
    if digits.len() <= 15 {
        return true;
    }
    // `{:.0}` writes the exact integer value of an integral double.
    if format!("{:.0}", nearest.abs()) == digits {
        return true;
    }
    crate::jcs::canonical_number(nearest).is_ok_and(|text| text == token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_scan_ignores_brackets_in_strings() {
        assert_eq!(depth(br#"["[[[", {"a": "]"}]"#), 2);
        assert_eq!(depth(br#""\"[""#), 0);
    }

    #[test]
    fn hostile_inputs_never_panic() {
        let inputs: [&[u8]; 16] = [
            b"",
            b"\"",
            b"\"\\",
            b"\"\\u",
            b"\"\\ud800\\u",
            b"\"\\ud800\\udc0",
            b"-",
            b"1.",
            b"1e",
            b"1e+",
            b"[1,",
            b"{\"a\"",
            b"{\"a\":",
            b"tru",
            b"\xff",
            b"]]]]]]][[[[",
        ];
        for input in inputs {
            assert!(parse_json_strict(input).is_err(), "{input:?}");
        }
        let deep = "[".repeat(100_000);
        assert!(parse_json_strict(&deep).is_err());
        let deep_obj = "{\"a\":".repeat(10_000);
        assert!(parse_json_strict(&deep_obj).is_err());
    }

    #[test]
    fn numbers() {
        assert_eq!(parse_json_strict("-0").ok(), Some(Value::from(0)));
        // u64::MAX has no exact double and is not how RFC 8785 writes its nearest
        // one, so readers would disagree on it (SPEC §8.3); 2^64 is exact.
        assert!(parse_json_strict("18446744073709551615").is_err());
        assert!(parse_json_strict("9007199254740993").is_err());
        assert_eq!(
            parse_json_strict("18446744073709551616").ok(),
            Some(Value::from(18446744073709551616.0))
        );
        assert_eq!(
            parse_json_strict("9223372036854775807").ok(),
            None,
            "i64::MAX is not portable either"
        );
        assert!(parse_json_strict("1e400").is_err());
        assert!(parse_json_strict("-1e400").is_err());
        assert_eq!(parse_json_strict("1e-400").ok(), Some(Value::from(0.0)));
        assert!(parse_json_strict("+1").is_err());
        assert!(parse_json_strict(".5").is_err());
        assert!(parse_json_strict("-01").is_err());
        assert!(parse_json_strict("0x10").is_err());
    }
}

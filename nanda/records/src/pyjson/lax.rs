//! pydantic's lax conversion of JSON values into `str`, `int` and `float` fields, as
//! `model_validate_json` applies it when the harness loads a record. Checked case by case against
//! `tests/reference/coercions.jsonl`.

use super::number::read_float;
use super::{Int, MAX_INT_DIGITS, Value};

/// Why a JSON value cannot fill a field of the expected type: pydantic's error type, such as
/// `int_parsing` or `string_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mismatch(pub &'static str);

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// A `str` field: JSON strings only; numbers, booleans and null are refused.
pub fn string(value: &Value) -> Result<String, Mismatch> {
    match value {
        Value::Str(s) => Ok(s.clone()),
        _ => Err(Mismatch("string_type")),
    }
}

/// An `int` field: integers of any size, booleans, whole floats strictly inside ±2**63, and
/// number strings (see [`int_from_str`]).
pub fn int(value: &Value) -> Result<Int, Mismatch> {
    match value {
        Value::Int(n) => Ok(n.clone()),
        Value::Bool(b) => Ok(Int::from(i64::from(*b))),
        Value::Float(x) => int_from_float(*x),
        Value::Str(s) => int_from_str(s),
        _ => Err(Mismatch("int_type")),
    }
}

/// A `float` field: floats (NaN and the infinities included), integers rounded to the nearest
/// float (an integer past the float range becomes infinite), booleans, and number strings (see
/// [`float_from_str`]).
pub fn float(value: &Value) -> Result<f64, Mismatch> {
    match value {
        Value::Float(x) => Ok(*x),
        Value::Int(n) => {
            let (negative, digits) = split_sign(n.as_str());
            Ok(read_float(negative, digits, "", ""))
        }
        Value::Bool(b) => Ok(if *b { 1.0 } else { 0.0 }),
        Value::Str(s) => float_from_str(s),
        _ => Err(Mismatch("float_type")),
    }
}

const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;

/// pydantic takes a whole float into an int field only strictly between -2**63 and 2**63: both
/// ends are refused, even -2**63, which an i64 holds.
fn int_from_float(x: f64) -> Result<Int, Mismatch> {
    if !x.is_finite() {
        return Err(Mismatch("finite_number"));
    }
    if x.fract() != 0.0 {
        return Err(Mismatch("int_from_float"));
    }
    if x <= -TWO_POW_63 || x >= TWO_POW_63 {
        return Err(Mismatch("int_parsing_size"));
    }
    // Strictly inside ±2**63 and whole, so the conversion is exact.
    Ok(Int::from(x as i64))
}

/// pydantic-core's int strings, a model verified against pydantic on 240,000 strings. The size
/// check reads the raw string: only one that starts `-?[1-9]` with a run of more than
/// [`MAX_INT_DIGITS`] digits is `int_parsing_size`. Otherwise, after trimming Unicode whitespace
/// and one sign, a leading `0` swallows every `0` and `_` after it, which is why `"0__2"` reads as
/// 2 and `"0-5"` as -5. A fraction must be all zeros; single underscores between digits are
/// dropped; what is left must be `-?(0|[1-9][0-9]*)` with at most [`MAX_INT_DIGITS`] digits.
fn int_from_str(s: &str) -> Result<Int, Mismatch> {
    let parsing = Mismatch("int_parsing");
    let raw = s.strip_prefix('-').unwrap_or(s);
    let run = raw.bytes().take_while(u8::is_ascii_digit).count();
    if raw.starts_with(|c: char| ('1'..='9').contains(&c)) && run > MAX_INT_DIGITS {
        return Err(Mismatch("int_parsing_size"));
    }
    let trimmed = s.trim();
    let negative = trimmed.starts_with('-');
    let unsigned = trimmed.strip_prefix(['-', '+']).unwrap_or(trimmed);
    if !unsigned.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(parsing);
    }
    let body = if unsigned.starts_with('0') {
        swallow_leading_zeros(unsigned)
    } else {
        unsigned
    };
    let signed = if negative {
        format!("-{body}")
    } else {
        body.to_owned()
    };
    let whole = match signed.split_once('.') {
        None => signed.as_str(),
        Some((whole, zeros)) if !zeros.is_empty() && zeros.bytes().all(|b| b == b'0') => whole,
        Some(_) => return Err(parsing),
    };
    let digits = if whole.contains('_') {
        if whole.starts_with('_') || whole.ends_with('_') || whole.contains("__") {
            return Err(parsing);
        }
        whole.replace('_', "")
    } else {
        whole.to_owned()
    };
    let magnitude = digits.strip_prefix('-').unwrap_or(&digits);
    let canonical = magnitude == "0" || !magnitude.starts_with('0');
    if magnitude.is_empty()
        || !magnitude.bytes().all(|b| b.is_ascii_digit())
        || !canonical
        || magnitude.len() > MAX_INT_DIGITS
    {
        return Err(parsing);
    }
    Ok(Int::from_token(&digits))
}

/// After a leading `0`, pydantic-core skips every `0` and `_`: to the end, what is left is the
/// last character; at a `.`, the character before it; elsewhere, from that character on (which
/// may be a `-`).
fn swallow_leading_zeros(text: &str) -> &str {
    match text.find(|c: char| c != '0' && c != '_') {
        None => &text[text.len() - 1..],
        Some(at) if text[at..].starts_with('.') => &text[at - 1..],
        Some(at) => &text[at..],
    }
}

/// pydantic-core's float strings: Rust's own float parser on the string with Unicode whitespace
/// trimmed (signs, `1.`, `.5`, exponents, and `inf`, `infinity` or `nan` in any case); failing
/// that, the parser again on the untrimmed string with its underscores removed, unless one leads,
/// trails or is doubled. So `"-_1"` and `"1._0"` read while `" +1_2 "` does not, and an exponent
/// reads exactly as `f64::from_str` reads it.
fn float_from_str(s: &str) -> Result<f64, Mismatch> {
    if let Ok(x) = s.trim().parse::<f64>() {
        return Ok(x);
    }
    let stripped = !(s.starts_with('_') || s.ends_with('_') || s.contains("__"));
    stripped
        .then(|| s.replace('_', ""))
        .and_then(|digits| digits.parse::<f64>().ok())
        .ok_or(Mismatch("float_parsing"))
}

fn split_sign(text: &str) -> (bool, &str) {
    match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    }
}

#[cfg(test)]
mod tests {
    use super::{Mismatch, float, int, string};
    use crate::pyjson::{Int, Value};

    fn text(s: &str) -> Value {
        Value::Str(s.to_owned())
    }

    #[test]
    fn int_fields_take_whole_numbers_and_number_strings() {
        let int_text = |v: &Value| int(v).map(|n| n.as_str().to_owned());
        assert_eq!(int_text(&Value::Bool(true)).as_deref(), Ok("1"));
        assert_eq!(int_text(&Value::Float(-0.0)).as_deref(), Ok("0"));
        assert_eq!(int_text(&text(" +1_000.00 ")).as_deref(), Ok("1000"));
        assert_eq!(int_text(&text("-007")).as_deref(), Ok("-7"));
        assert_eq!(int(&Value::Float(2.5)), Err(Mismatch("int_from_float")));
        assert_eq!(int(&Value::Float(f64::NAN)), Err(Mismatch("finite_number")));
        assert_eq!(
            int(&Value::Float(-super::TWO_POW_63)),
            Err(Mismatch("int_parsing_size"))
        );
        assert_eq!(int(&text("1e3")), Err(Mismatch("int_parsing")));
        assert_eq!(int(&text("1__0")), Err(Mismatch("int_parsing")));
        assert_eq!(int(&Value::Null), Err(Mismatch("int_type")));
        assert_eq!(int(&Value::Int(Int::from(7_i64))), Ok(Int::from(7_i64)));
    }

    #[test]
    fn float_fields_take_numbers_and_python_float_spellings() {
        assert_eq!(float(&text("1e1_0")), Ok(1e10));
        assert_eq!(float(&text(".5")), Ok(0.5));
        assert_eq!(float(&text("-INFINITY")), Ok(f64::NEG_INFINITY));
        assert!(float(&text("-NaN")).is_ok_and(f64::is_nan));
        assert_eq!(float(&Value::Bool(false)), Ok(0.0));
        assert_eq!(float(&text(".")), Err(Mismatch("float_parsing")));
        assert_eq!(float(&text("0x10")), Err(Mismatch("float_parsing")));
        assert_eq!(float(&Value::Array(vec![])), Err(Mismatch("float_type")));
    }

    #[test]
    fn str_fields_take_strings_only() {
        assert_eq!(string(&text("12")), Ok("12".to_owned()));
        assert_eq!(
            string(&Value::Int(Int::from(12_i64))),
            Err(Mismatch("string_type"))
        );
    }
}

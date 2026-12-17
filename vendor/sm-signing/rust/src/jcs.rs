//! RFC 8785 (JCS) canonical JSON. SPEC §9.
//!
//! Object members sorted by the UTF-16 code units of their names, no
//! insignificant whitespace, strings and numbers written as ECMAScript writes
//! them, encoded as UTF-8. [`canonicalize`] takes a `serde_json::Value`, as
//! [`crate::parse_json_strict`] returns. It refuses NaN and the infinities (a
//! `Value` cannot hold them, but a caller's float can reach [`canonical_number`]),
//! an integer whose value and digits would both change when written as a
//! double (`2^53 + 1`), and nesting deeper than [`crate::MAX_JSON_DEPTH`]. A
//! Rust `String` is valid UTF-8, so it cannot hold a lone surrogate.

use serde_json::{Number, Value};

use crate::base::Error;
use crate::strict_json::MAX_JSON_DEPTH;

fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

/// A finite double as ECMAScript's `Number.prototype.toString` writes it
/// (RFC 8785 §3.2.2.3): `1.0` is `"1"`, `-0.0` is `"0"`, `1e21` is `"1e+21"`.
pub fn canonical_number(value: f64) -> Result<String, Error> {
    if !value.is_finite() {
        return Err(invalid("NaN and the infinities are not JSON"));
    }
    if value == 0.0 {
        return Ok("0".into());
    }
    let sign = if value < 0.0 { "-" } else { "" };
    // The shortest digits that read back as this double, with ties broken to
    // the even digit as ECMAScript requires. `{:e}` does not break ties that
    // way (1000000000000000.25 would end in 3); serde_json writes doubles with
    // ryu, which does. Only the layout below is ECMAScript's own.
    let written =
        serde_json::to_string(&value.abs()).map_err(|_| invalid("cannot format a number"))?;
    let (digits, n) = decimal_digits(&written).ok_or_else(|| invalid("cannot format a number"))?;
    let k = digits.len() as i32; // the value is 0.<digits> * 10^n
    let text = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let m = if k == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let x = n - 1;
        format!("{m}e{}{}", if x >= 0 { "+" } else { "-" }, x.abs())
    };
    Ok(format!("{sign}{text}"))
}

/// The significant digits of a positive decimal numeral, and `n` such that its
/// value is `0.<digits> * 10^n`. Accepts `123.45`, `1.5e-7`, `1e16`, `0.001`.
fn decimal_digits(numeral: &str) -> Option<(String, i32)> {
    let (mantissa, exp) = match numeral.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (numeral, 0),
    };
    let (int_part, frac_part) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{int_part}{frac_part}");
    let leading = all.len() - all.trim_start_matches('0').len();
    let digits = all
        .trim_start_matches('0')
        .trim_end_matches('0')
        .to_string();
    if digits.is_empty() {
        return None;
    }
    let n = int_part.len() as i32 - leading as i32 + exp;
    Some((digits, n))
}

/// An integer, written as the double nearest to it; refused when both its value
/// and its digits would change (SPEC §9.2).
fn canonical_integer(value: i128) -> Result<String, Error> {
    let nearest = value as f64;
    let text = canonical_number(nearest)?;
    if nearest as i128 == value || text == value.to_string() {
        Ok(text)
    } else {
        Err(invalid(format!(
            "integer {value} has no exact IEEE 754 double and would be written as another number"
        )))
    }
}

fn number_text(number: &Number) -> Result<String, Error> {
    if let Some(i) = number.as_i64() {
        canonical_integer(i128::from(i))
    } else if let Some(u) = number.as_u64() {
        canonical_integer(i128::from(u))
    } else {
        canonical_number(number.as_f64().ok_or_else(|| invalid("not a number"))?)
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(out: &mut String, value: &Value, depth: usize) -> Result<(), Error> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number_text(n)?),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            if depth > MAX_JSON_DEPTH {
                return Err(invalid(format!(
                    "objects and arrays nested deeper than {MAX_JSON_DEPTH} levels"
                )));
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(out, item, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            if depth > MAX_JSON_DEPTH {
                return Err(invalid(format!(
                    "objects and arrays nested deeper than {MAX_JSON_DEPTH} levels"
                )));
            }
            // RFC 8785 §3.2.3: compare the names' UTF-16 code units.
            let mut names: Vec<&String> = members.keys().collect();
            names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, name);
                out.push(':');
                write(out, &members[name], depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The RFC 8785 canonical UTF-8 bytes of a JSON value. SPEC §9.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = String::new();
    write(&mut out, value, 1)?;
    Ok(out.into_bytes())
}

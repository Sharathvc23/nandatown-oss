//! Floats written the way the harness's two JSON writers write them: Python's `repr` (behind
//! `json.dumps`) and pydantic's serializer (behind `model_dump_json`).

/// Where a float writer switches between positional and exponent notation, and how it writes the
/// exponent. Both writers take the same shortest digits; only this layout differs.
struct Notation {
    /// The lowest decimal exponent still written positionally (positional up to 15 in both).
    lowest_positional: i32,
    /// Exponent digits are zero-padded to this width.
    exponent_width: usize,
}

/// `repr`: `0.0001` but `1e-05`, `1e+16`.
const REPR: Notation = Notation {
    lowest_positional: -4,
    exponent_width: 2,
};

/// pydantic-core: `0.00001` but `1e-6`, `1e+16`.
const PYDANTIC: Notation = Notation {
    lowest_positional: -5,
    exponent_width: 1,
};

/// `json.dumps(x)` for a float: Python's `repr`, plus `NaN`, `Infinity` and `-Infinity`.
///
/// `repr` writes the shortest digits that read back as `x`, and when two such digit strings are
/// equally close to `x` it takes the one ending in an even digit. It switches to an exponent when
/// the decimal exponent is below -4 or at least 16, signs the exponent and pads it to two digits
/// (`1e-05`, `1e+16`), and otherwise writes positional notation that always has a fraction
/// (`100.0`, `0.0001`).
pub fn float_repr(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_owned();
    }
    if x.is_infinite() {
        let text = if x > 0.0 { "Infinity" } else { "-Infinity" };
        return text.to_owned();
    }
    lay_out(x, &REPR)
}

/// A float as pydantic's `model_dump_json` writes it: the same shortest digits as `repr`, written
/// positionally down to a decimal exponent of -5 (`0.00001`), otherwise with an unpadded signed
/// exponent (`1e-6`, `1e+16`). NaN and the infinities become `null`.
pub fn pydantic_float(x: f64) -> String {
    if !x.is_finite() {
        return "null".to_owned();
    }
    lay_out(x, &PYDANTIC)
}

fn lay_out(x: f64, notation: &Notation) -> String {
    let (digits, exponent) = shortest_digits(x.abs());
    let sign = if x.is_sign_negative() { "-" } else { "" };
    let body = if (notation.lowest_positional..16).contains(&exponent) {
        positional(&digits, exponent)
    } else {
        exponential(&digits, exponent, notation.exponent_width)
    };
    format!("{sign}{body}")
}

/// The shortest significant digits of a finite, non-negative `x` and the decimal exponent of the
/// first one (`0.00125` gives `("125", -3)`, zero gives `("0", 0)`).
///
/// The digits come from Ryu, which breaks ties toward the even digit as CPython's `repr` does;
/// Rust's own `{:e}` rounds them up and so differs on values like 2**-25. Ryu's layout varies
/// with magnitude, so its text is normalized here and laid out by the caller.
fn shortest_digits(x: f64) -> (String, i32) {
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(x);
    let (mantissa, exponent) = match text.split_once('e') {
        Some((mantissa, exponent)) => (
            mantissa,
            exponent
                .parse::<i32>()
                .expect("Ryu writes a decimal exponent"),
        ),
        None => (text, 0),
    };
    let (integer, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all: String = [integer, fraction].concat();
    let unpadded = all.trim_start_matches('0');
    let leading_zeros = all.len() - unpadded.len();
    let significant = unpadded.trim_end_matches('0');
    if significant.is_empty() {
        return ("0".to_owned(), 0);
    }
    let width = |n: usize| i32::try_from(n).expect("Ryu writes at most a few dozen digits");
    let first = exponent + width(integer.len()) - width(leading_zeros) - 1;
    (significant.to_owned(), first)
}

/// `d[.ddd]e±X`, with the exponent zero-padded to `width` digits (`1e-05` for repr's 2).
fn exponential(digits: &str, exponent: i32, width: usize) -> String {
    let (lead, rest) = digits.split_at(1);
    let fraction = if rest.is_empty() {
        String::new()
    } else {
        format!(".{rest}")
    };
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{lead}{fraction}e{sign}{:0width$}", exponent.unsigned_abs())
}

/// Positional notation with at least one fractional digit, for exponents below 16.
fn positional(digits: &str, exponent: i32) -> String {
    match usize::try_from(exponent) {
        Ok(exponent) => {
            let integer_len = exponent + 1;
            if digits.len() <= integer_len {
                format!("{digits:0<integer_len$}.0")
            } else {
                let (integer, fraction) = digits.split_at(integer_len);
                format!("{integer}.{fraction}")
            }
        }
        Err(_) => {
            let zeros = "0".repeat(exponent.unsigned_abs() as usize - 1);
            format!("0.{zeros}{digits}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{float_repr, pydantic_float};

    #[test]
    fn matches_python_repr_at_the_notation_boundaries() {
        let cases = [
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (100.0, "100.0"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (1.5e-7, "1.5e-07"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (1e100, "1e+100"),
            (123.456, "123.456"),
            (0.1 + 0.2, "0.30000000000000004"),
            (5e-324, "5e-324"),
        ];
        for (x, expected) in cases {
            assert_eq!(float_repr(x), expected, "{x:e}");
        }
    }

    /// Two shortest digit strings are equally close to each of these; Python picks the one
    /// ending in an even digit, where rounding up would pick the odd one.
    #[test]
    fn breaks_shortest_digit_ties_toward_the_even_digit() {
        let cases = [
            (0x3e60_0000_0000_0000, "2.9802322387695312e-08"),
            (0x4310_0000_0000_0001, "1125899906842624.2"),
            (1_787_961_997.269_531_2_f64.to_bits(), "1787961997.2695312"),
            (948_166_504_780_745.2_f64.to_bits(), "948166504780745.2"),
        ];
        for (bits, expected) in cases {
            assert_eq!(float_repr(f64::from_bits(bits)), expected, "{bits:016x}");
        }
    }

    #[test]
    fn matches_pydantic_at_its_notation_boundaries() {
        let cases = [
            (0.0001, "0.0001"),
            (0.00001, "0.00001"),
            (0.000015, "0.000015"),
            (1e-6, "1e-6"),
            (-2.5e-6, "-2.5e-6"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e300, "1.5e+300"),
            (5e-324, "5e-324"),
            (100.0, "100.0"),
        ];
        for (x, expected) in cases {
            assert_eq!(pydantic_float(x), expected, "{x:e}");
        }
        assert_eq!(pydantic_float(f64::NAN), "null");
        assert_eq!(pydantic_float(f64::NEG_INFINITY), "null");
    }

    #[test]
    fn writes_non_finite_values_as_python_json_does() {
        assert_eq!(float_repr(f64::NAN), "NaN");
        assert_eq!(float_repr(f64::INFINITY), "Infinity");
        assert_eq!(float_repr(f64::NEG_INFINITY), "-Infinity");
    }
}

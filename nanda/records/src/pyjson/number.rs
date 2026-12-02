//! Reading JSON float tokens exactly as CPython's `float()` does, for any exponent.

/// Past this decimal exponent of the first significant digit every value is infinite (the
/// largest double is below 1e309) or zero (the smallest rounds up from 2.47e-324).
const SATURATION: i64 = 400;

/// The float a JSON number token denotes. The token has already matched JSON's grammar:
/// `integer` and `fraction` are ASCII digits and `exponent` is `[+-]?digits` or empty.
///
/// `f64::from_str` stops reading exponent digits past 65535, yet leading zeros or long digit
/// runs can bring a huge exponent back into range (`0.<699999 zeros>5e700000` is 5.0 in Python).
/// So the token is reduced to its significant digits and the exponent of the first one, which
/// either saturates or is small enough to re-read exactly.
pub(super) fn read_float(negative: bool, integer: &str, fraction: &str, exponent: &str) -> f64 {
    let sign = if negative { -1.0 } else { 1.0 };
    let digits = [integer, fraction].concat();
    let unpadded = digits.trim_start_matches('0');
    let significant = unpadded.trim_end_matches('0');
    if significant.is_empty() {
        return sign * 0.0;
    }
    let leading_zeros = digits.len() - unpadded.len();
    let first =
        (count(integer) - 1 - count_usize(leading_zeros)).saturating_add(saturating(exponent));
    if first > SATURATION {
        return sign * f64::INFINITY;
    }
    if first < -SATURATION {
        return sign * 0.0;
    }
    let (lead, rest) = significant.split_at(1);
    let dot = if rest.is_empty() { "" } else { "." };
    let small = format!("{lead}{dot}{rest}e{first}");
    sign * small
        .parse::<f64>()
        .expect("a reduced float token is valid Rust float syntax")
}

fn count(s: &str) -> i64 {
    count_usize(s.len())
}

fn count_usize(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// `[+-]?digits` as an i64, saturating; any exponent that large saturates the float anyway.
fn saturating(exponent: &str) -> i64 {
    let (negative, digits) = match exponent.as_bytes().first() {
        Some(b'-') => (true, &exponent[1..]),
        Some(b'+') => (false, &exponent[1..]),
        _ => (false, exponent),
    };
    let magnitude = digits.bytes().fold(0_i64, |acc, d| {
        acc.saturating_mul(10).saturating_add(i64::from(d - b'0'))
    });
    if negative { -magnitude } else { magnitude }
}

#[cfg(test)]
mod tests {
    use super::read_float;

    #[test]
    fn reads_ordinary_tokens_as_rust_does() {
        assert_eq!(read_float(false, "1", "5", ""), 1.5);
        assert_eq!(read_float(true, "0", "001", "+3"), -1.0);
        assert_eq!(read_float(false, "123", "", "-2"), 1.23);
        assert_eq!(read_float(false, "2", "5", "-324"), 5e-324);
    }

    #[test]
    fn keeps_the_sign_of_zero() {
        assert!(read_float(true, "0", "000", "").is_sign_negative());
        assert!(read_float(true, "0", "", "999999").is_sign_negative());
        assert!(read_float(false, "0", "", "-5").is_sign_positive());
    }

    #[test]
    fn saturates_exponents_far_out_of_range() {
        assert_eq!(read_float(false, "1", "", "309"), f64::INFINITY);
        assert_eq!(
            read_float(true, "9", "", "99999999999999999999999"),
            f64::NEG_INFINITY
        );
        assert_eq!(read_float(false, "1", "", "-99999999999999999999999"), 0.0);
    }
}

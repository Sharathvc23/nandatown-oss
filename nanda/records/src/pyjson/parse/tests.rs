use super::parse;
use crate::Error;
use crate::pyjson::{Int, MAX_DEPTH, MAX_INT_DIGITS, Value};

fn nested(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn a_repeated_key_keeps_its_first_position_and_last_value() {
    let Ok(Value::Object(object)) = parse(r#"{"a":1,"b":2,"a":3}"#) else {
        panic!("expected an object");
    };
    let entries: Vec<_> = object.iter().collect();
    assert_eq!(
        entries,
        [
            (&"a".to_owned(), &Value::Int(Int::from(3_i64))),
            (&"b".to_owned(), &Value::Int(Int::from(2_i64))),
        ]
    );
}

#[test]
fn integers_keep_every_digit_and_never_write_minus_zero() {
    let big = "123456789012345678901234567890";
    assert_eq!(parse(big), Ok(Value::Int(Int::from_token(big))));
    let Ok(Value::Int(zero)) = parse("-0") else {
        panic!("expected an int");
    };
    assert_eq!(zero.as_str(), "0");
}

#[test]
fn integer_digits_stop_at_pythons_limit() {
    let at_limit = "7".repeat(MAX_INT_DIGITS);
    assert!(parse(&at_limit).is_ok());
    assert!(
        parse(&format!("-{at_limit}")).is_ok(),
        "the sign is not a digit"
    );
    assert_eq!(
        parse(&format!("{at_limit}7")),
        Err(Error::IntTooLong {
            offset: 0,
            limit: MAX_INT_DIGITS
        })
    );
}

#[test]
fn nesting_stops_at_max_depth() {
    assert!(parse(&nested(MAX_DEPTH)).is_ok());
    assert_eq!(
        parse(&nested(MAX_DEPTH + 1)),
        Err(Error::TooDeep { limit: MAX_DEPTH })
    );
}

#[test]
fn surrogate_escapes_pair_or_are_reported_unpaired() {
    // `\u` escapes are assembled at run time so this source stays free of them.
    let u = |code: &str| ["\\", "u", code].concat();
    let pair = format!(r#""{}{}""#, u("d83d"), u("de00"));
    assert_eq!(parse(&pair), Ok(Value::Str("\u{1f600}".to_owned())));
    assert_eq!(
        parse(r#""a\ud83dz""#),
        Err(Error::UnpairedSurrogate { offset: 2 })
    );
    assert_eq!(
        parse(r#""\ude00""#),
        Err(Error::UnpairedSurrogate { offset: 1 })
    );
}

#[test]
fn a_decode_error_anywhere_wins_over_an_unpaired_surrogate() {
    assert!(matches!(
        parse(r#"["\ud800", }"#),
        Err(Error::Decode { .. })
    ));
}

#[test]
fn a_high_surrogate_before_a_malformed_escape_is_a_decode_error() {
    assert!(matches!(
        parse(r#""\ud83d\u12G4""#),
        Err(Error::Decode { .. })
    ));
}

#[test]
fn rejects_what_json_loads_rejects() {
    for text in [
        "",
        "\u{feff}{}",
        "01",
        "1.",
        ".5",
        "+1",
        "-",
        "1e",
        "nan",
        "-NaN",
        "[1,]",
        r#"{"a":1,}"#,
        "{a:1}",
        "\"a\tb\"",
        r#""\x""#,
        r#""\u12""#,
        "{} {}",
        "\"open",
    ] {
        assert!(
            matches!(parse(text), Err(Error::Decode { .. })),
            "{text:?} should not decode"
        );
    }
}

#[test]
fn reads_pythons_non_finite_literals() {
    assert!(matches!(parse("NaN"), Ok(Value::Float(x)) if x.is_nan()));
    assert_eq!(parse("Infinity"), Ok(Value::Float(f64::INFINITY)));
    assert_eq!(parse("-Infinity"), Ok(Value::Float(f64::NEG_INFINITY)));
    assert_eq!(parse("1e400"), Ok(Value::Float(f64::INFINITY)));
}

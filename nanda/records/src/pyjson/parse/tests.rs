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

/// Objects cost more stack per level than arrays. This runs on a default 2 MiB test thread, so
/// a debug build overflowing at the limit fails here instead of aborting a server worker.
#[test]
fn objects_nest_to_max_depth_without_exhausting_the_stack() {
    let objects = |depth: usize| format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth));
    assert!(parse(&objects(MAX_DEPTH)).is_ok());
    assert_eq!(
        parse(&objects(MAX_DEPTH + 1)),
        Err(Error::TooDeep { limit: MAX_DEPTH })
    );
}

/// Python reads any exponent; the leading zeros or digits around it can bring a huge exponent
/// back into range. These need more than 65535 in the exponent, which `f64::from_str` caps.
#[test]
fn huge_exponents_balanced_by_digits_read_like_python() {
    let cases = [
        (format!("0.{}1e655360", "0".repeat(655_359)), 1.0),
        (format!("1{}e-655360", "0".repeat(655_360)), 1.0),
        (format!("0.{}5e700000", "0".repeat(699_999)), 5.0),
        (format!("-0.{}25e700000", "0".repeat(699_999)), -2.5),
    ];
    for (text, expected) in cases {
        assert_eq!(parse(&text), Ok(Value::Float(expected)), "{}…", &text[..12]);
    }
}

#[test]
fn exponents_far_out_of_range_saturate_like_python() {
    assert_eq!(
        parse("1e99999999999999999999"),
        Ok(Value::Float(f64::INFINITY))
    );
    assert_eq!(
        parse("-1e99999999999999999999"),
        Ok(Value::Float(f64::NEG_INFINITY))
    );
    assert_eq!(parse("1e-99999999999999999999"), Ok(Value::Float(0.0)));
    let Ok(Value::Float(negative_zero)) = parse("-1e-99999999999999999999") else {
        panic!("expected a float");
    };
    assert!(negative_zero == 0.0 && negative_zero.is_sign_negative());
    assert_eq!(parse("0e99999999999999999999"), Ok(Value::Float(0.0)));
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

/// pydantic's reader counts only containers it descends into, and refuses any unpaired surrogate
/// escape outright, even one a repeated key would discard.
#[test]
fn the_pydantic_reader_has_its_own_depth_and_surrogate_rules() {
    use crate::pyjson::{PYDANTIC_READ_DEPTH, parse_pydantic};
    let around_one = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
    assert!(parse_pydantic(&around_one(PYDANTIC_READ_DEPTH)).is_ok());
    assert_eq!(
        parse_pydantic(&around_one(PYDANTIC_READ_DEPTH + 1)),
        Err(Error::TooDeep {
            limit: PYDANTIC_READ_DEPTH
        })
    );
    assert!(parse_pydantic(&nested(PYDANTIC_READ_DEPTH + 1)).is_ok());
    assert!(parse_pydantic(&nested(PYDANTIC_READ_DEPTH + 2)).is_err());
    let u = |code: &str| ["\\", "u", code].concat();
    let replaced = format!(r#"{{"a":"{}","a":1}}"#, u("d800"));
    assert!(
        parse(&replaced).is_ok(),
        "json.loads drops it with the replaced value"
    );
    assert_eq!(
        parse_pydantic(&replaced),
        Err(Error::UnpairedSurrogate { offset: 6 })
    );
}

/// pydantic refuses a number whose integer part passes 4300 digits even when a fraction or an
/// exponent follows; `json.loads` limits integers only.
#[test]
fn the_pydantic_reader_limits_a_floats_integer_part() {
    use crate::pyjson::parse_pydantic;
    let huge = format!("1{}e-700000", "0".repeat(700_000));
    assert_eq!(parse(&huge), Ok(Value::Float(1.0)));
    assert!(matches!(
        parse_pydantic(&huge),
        Err(Error::IntTooLong { .. })
    ));
    let at_limit = format!("{}.5", "1".repeat(MAX_INT_DIGITS));
    assert!(parse_pydantic(&at_limit).is_ok());
}

/// pydantic validates every pair of a typed dict as the document wrote it, so its reader keeps an
/// object's overwritten members; `json.loads` drops them, as a dict does.
#[test]
fn the_pydantic_reader_keeps_members_a_repeated_key_overwrote() {
    use crate::pyjson::parse_pydantic;
    let text = r#"{"a":1,"b":2,"a":3}"#;
    let as_written = |value: Value| -> Vec<(String, String)> {
        let Value::Object(object) = value else {
            panic!("expected an object");
        };
        object
            .members_as_written()
            .into_iter()
            .map(|(k, v)| (k.clone(), format!("{v:?}")))
            .collect()
    };
    let one = |n: i64| format!("{:?}", Value::Int(Int::from(n)));
    assert_eq!(
        as_written(parse_pydantic(text).expect("valid")),
        [
            ("a".into(), one(1)),
            ("b".into(), one(2)),
            ("a".into(), one(3))
        ]
    );
    assert_eq!(
        as_written(parse(text).expect("valid")),
        [("a".into(), one(3)), ("b".into(), one(2))]
    );
    assert_eq!(
        parse_pydantic(text),
        parse(text),
        "equality compares members only"
    );
}

/// A repeated key at every level of nesting must cost linear time and memory: each level of
/// `{"x":0,"x":...}` once doubled the work (22 levels, 680 bytes, took 14 s and 2.6 GiB).
#[test]
fn nested_repeated_keys_read_in_linear_time() {
    use crate::pyjson::{PYDANTIC_READ_DEPTH, parse_pydantic};
    let depth = PYDANTIC_READ_DEPTH - 1;
    let text = format!("{}1{}", r#"{"x":0,"x":"#.repeat(depth), "}".repeat(depth));
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(parse_pydantic(&text).is_ok()));
    let parsed = finished.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(
        parsed,
        Ok(true),
        "{depth} nested repeated keys must read promptly"
    );
}

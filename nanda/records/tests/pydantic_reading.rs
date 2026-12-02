//! Reading JSON the way pydantic's `model_validate_json` does, which the harness uses to load
//! every record of a bundle: its JSON reader, and its lax conversion of JSON values into `int`,
//! `float` and `str` fields. Checked against `tests/reference/coercions.jsonl`, recorded from the
//! harness (`provenance.json` says how).

mod common;

use common::{assert_none_failed, lines, short};
use nanda_records::pyjson::{self, Value, lax};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    r#type: String,
    input: String,
    ok: bool,
    written: Option<String>,
    #[serde(default)]
    errors: Vec<String>,
}

/// Accepted with what pydantic would then write, or rejected with pydantic's error type.
#[derive(Debug, PartialEq)]
enum Outcome {
    Written(String),
    Rejected(String),
}

fn rust_outcome(case: &Case) -> Outcome {
    let Ok(value) = pyjson::parse_pydantic(&case.input) else {
        return Outcome::Rejected("json_invalid".to_owned());
    };
    let written = match case.r#type.as_str() {
        "int" => lax::int(&value).map(|n| n.as_str().to_owned()),
        "float" => lax::float(&value).map(pyjson::pydantic_float),
        "str" => lax::string(&value)
            .map(|s| pyjson::pydantic_json(&Value::Str(s)).expect("a string is never too deep")),
        "any" => {
            Ok(pyjson::pydantic_json(&value).expect("pydantic reads less deep than it writes"))
        }
        other => panic!("unknown type {other}"),
    };
    match written {
        Ok(text) => Outcome::Written(text),
        Err(mismatch) => Outcome::Rejected(mismatch.0.to_owned()),
    }
}

fn python_outcome(case: &Case) -> Outcome {
    if case.ok {
        Outcome::Written(
            case.written
                .clone()
                .expect("an accepted case records what was written"),
        )
    } else {
        let [error] = case.errors.as_slice() else {
            panic!(
                "{}: expected one error type, got {:?}",
                short(&case.input),
                case.errors
            );
        };
        Outcome::Rejected(error.clone())
    }
}

#[test]
fn reading_matches_pydantic_case_by_case() {
    let cases: Vec<Case> = lines("coercions.jsonl");
    assert!(
        cases.len() >= 500,
        "the coercion reference set is unexpectedly small"
    );
    for kind in ["int", "float", "str", "any"] {
        assert!(
            cases.iter().any(|c| c.r#type == kind),
            "no {kind} cases recorded"
        );
    }
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let (rust, python) = (rust_outcome(case), python_outcome(case));
            (rust != python).then(|| {
                format!(
                    "{} {}: Rust {rust:?}, pydantic {python:?}",
                    case.r#type,
                    short(&case.input)
                )
            })
        })
        .collect();
    assert_none_failed("pydantic reading", &failures);
}

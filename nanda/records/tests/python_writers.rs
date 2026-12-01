//! The four JSON writers behind a bundle's files, against output recorded from the Python harness
//! (`tests/reference/provenance.json`): `json.dumps` with and without `indent=2`, and pydantic's
//! `dump_json` with and without `indent=2`.

mod common;

use common::{assert_none_failed, lines, short};
use nanda_records::pyjson::{self, Value};
use serde::Deserialize;

/// One of the writers under test, as a plain function.
type Writer = fn(&Value) -> String;

/// Every recorded document nests well within pydantic's limit, so these writers succeed.
fn pydantic(value: &Value) -> String {
    pyjson::pydantic_json(value).expect("recorded documents are within pydantic's depth")
}

fn pydantic_indented(value: &Value) -> String {
    pyjson::pydantic_json_indented(value).expect("recorded documents are within pydantic's depth")
}

#[derive(Deserialize)]
struct WriterCase {
    input: String,
    dumps: String,
    dumps_indent: String,
    pydantic: String,
    pydantic_indent: String,
}

#[test]
fn writers_produce_the_bytes_python_writes() {
    let cases: Vec<WriterCase> = lines("writers.jsonl");
    assert!(
        cases.len() >= 100,
        "the writer reference set is unexpectedly small"
    );
    let mut failures = Vec::new();
    for case in &cases {
        let value = match pyjson::parse(&case.input) {
            Ok(value) => value,
            Err(error) => {
                failures.push(format!("{}: does not parse: {error}", short(&case.input)));
                continue;
            }
        };
        let writers: [(&str, Writer, &str); 4] = [
            ("json.dumps", pyjson::dumps, &case.dumps),
            (
                "json.dumps(indent=2)",
                pyjson::dumps_indented,
                &case.dumps_indent,
            ),
            ("pydantic", pydantic, &case.pydantic),
            (
                "pydantic(indent=2)",
                pydantic_indented,
                &case.pydantic_indent,
            ),
        ];
        for (name, write, expected) in writers {
            let written = write(&value);
            if written != expected {
                failures.push(format!(
                    "{}: {name} wrote {} where Python wrote {}",
                    short(&case.input),
                    short(&written),
                    short(expected)
                ));
            }
        }
    }
    assert_none_failed("writer", &failures);
}

#[derive(Deserialize)]
struct PydanticFloat {
    bits: String,
    pydantic: String,
}

#[test]
fn floats_render_like_pydantic() {
    let cases: Vec<PydanticFloat> = lines("pydantic_floats.jsonl");
    assert!(
        cases.len() >= 6800,
        "the pydantic float set is unexpectedly small"
    );
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| {
            let bits = u64::from_str_radix(&case.bits, 16).expect("bits are hex");
            let rendered = pyjson::pydantic_float(f64::from_bits(bits));
            (rendered != case.pydantic)
                .then(|| format!("{}: {rendered} != pydantic {}", case.bits, case.pydantic))
        })
        .collect();
    assert_none_failed("pydantic float", &failures);
}

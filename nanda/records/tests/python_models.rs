//! The record models, against the Python harness: every case of `tests/reference/models.jsonl`
//! (how `model_validate_json` and `model_dump_json` treat each field), and every record file of
//! the harness's own bundles in `tests/reference/bundles`, read and written back byte for byte.

mod common;

use std::path::Path;

use common::{assert_none_failed, lines, reference, short};
use nanda_records::pyjson::{self, Value};
use nanda_records::{
    AgentMessage, Error, EvidenceRecord, EvidenceResult, Intent, QuoteTask, Record, ReleaseRef,
    RunRecord, StageResult, TestProfile, TownEvent,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct ModelCase {
    model: String,
    case: String,
    input: String,
    ok: bool,
    compact: Option<String>,
    indented: Option<String>,
    first_error: Option<FirstError>,
}

/// Where and why pydantic first rejected a record: its location, dotted, and its error type.
#[derive(Deserialize)]
struct FirstError {
    loc: String,
    r#type: String,
}

/// What reading and writing `case` with `R` gives, compared with what pydantic gave.
fn check<R: Record>(case: &ModelCase) -> Option<String> {
    let label = format!("{}.{} {}", case.model, case.case, short(&case.input));
    match (R::from_json(&case.input), case.ok) {
        (Ok(record), true) => {
            let compact = record.to_json().ok();
            let indented = record.to_json_indented().ok();
            if compact != case.compact {
                return Some(format!(
                    "{label}: wrote {compact:?}, pydantic {:?}",
                    case.compact
                ));
            }
            (indented != case.indented).then(|| format!("{label}: indented output differs"))
        }
        (Ok(_), false) => Some(format!("{label}: accepted; pydantic rejected it")),
        (Err(error), true) => Some(format!("{label}: rejected ({error}); pydantic accepted")),
        (Err(error), false) => {
            let first = case
                .first_error
                .as_ref()
                .expect("a rejected case records pydantic's first error");
            // A failure below the field level is pydantic's json_invalid, at the document.
            let rust = match &error {
                Error::Invalid { field, error, .. } => (field.as_str(), *error),
                _ => ("", "json_invalid"),
            };
            (rust != (first.loc.as_str(), first.r#type.as_str())).then(|| {
                format!(
                    "{label}: first error {}: {}; pydantic's {}: {}",
                    rust.0, rust.1, first.loc, first.r#type
                )
            })
        }
    }
}

#[test]
fn every_model_reads_and_writes_like_pydantic() {
    let cases: Vec<ModelCase> = lines("models.jsonl");
    assert!(
        cases.len() >= 800,
        "the model reference set is unexpectedly small"
    );
    let failures: Vec<String> = cases
        .iter()
        .filter_map(|case| match case.model.as_str() {
            "QuoteTask" => check::<QuoteTask>(case),
            "TestProfile" => check::<TestProfile>(case),
            "RunRecord" => check::<RunRecord>(case),
            "Intent" => check::<Intent>(case),
            "TownEvent" => check::<TownEvent>(case),
            "AgentMessage" => check::<AgentMessage>(case),
            "ReleaseRef" => check::<ReleaseRef>(case),
            "EvidenceRecord" => check::<EvidenceRecord>(case),
            "StageResult" => check::<StageResult>(case),
            "EvidenceResult" => check::<EvidenceResult>(case),
            other => Some(format!("unknown model {other}")),
        })
        .collect();
    assert_none_failed("model", &failures);
}

/// `text` read with `R` and written back with `write`, or why not.
fn round_trip<R: Record>(
    text: &str,
    write: fn(&R) -> Result<String, Error>,
) -> Result<String, Error> {
    write(&R::from_json(text)?)
}

/// Each JSON Lines record, without its line feed.
fn records(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').filter(|line| !line.is_empty())
}

/// Why `written` is not `original`, if it is not.
fn mismatch(written: Result<String, Error>, original: &str) -> Option<String> {
    match written {
        Ok(text) if text == original => None,
        Ok(text) => Some(format!("wrote {}", short(&text))),
        Err(error) => Some(error.to_string()),
    }
}

fn check_bundle(dir: &Path, failures: &mut Vec<String>) {
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut expect = |file: &str, written: Result<String, Error>, original: &str| {
        if let Some(problem) = mismatch(written, original) {
            failures.push(format!("{name}/{file}: {problem}"));
        }
    };
    let manifest = read("manifest.json").expect("a bundle has a manifest");
    let mode = match pyjson::parse(&manifest) {
        Ok(Value::Object(m)) => match m.get("mode") {
            Some(Value::Str(mode)) => mode.clone(),
            _ => "track".to_owned(),
        },
        _ => panic!("{name}: manifest.json is not an object"),
    };
    let generic = |text: &str, write: fn(&Value) -> Result<String, Error>| {
        pyjson::parse(text).and_then(|value| write(&value))
    };
    let dumps_indented = |v: &Value| Ok(pyjson::dumps_indented(v));
    let dumps = |v: &Value| Ok(pyjson::dumps(v));
    expect(
        "manifest.json",
        generic(&manifest, dumps_indented),
        &manifest,
    );
    if let Some(attestation) = read("attestation.json") {
        expect(
            "attestation.json",
            generic(&attestation, dumps_indented),
            &attestation,
        );
    }
    let run = read("run.json").expect("run.json");
    expect(
        "run.json",
        round_trip::<RunRecord>(&run, RunRecord::to_json_indented),
        &run,
    );
    let result = read("result.json").expect("result.json");
    expect(
        "result.json",
        round_trip::<EvidenceResult>(&result, EvidenceResult::to_json_indented),
        &result,
    );
    let profile = read("profile.json").expect("profile.json");
    let written = if mode == "track" {
        round_trip::<TestProfile>(&profile, TestProfile::to_json_indented)
    } else {
        // Lab and Path profiles get their models in later phases; their bytes already pin the
        // pydantic writer.
        generic(&profile, pyjson::pydantic_json_indented)
    };
    expect("profile.json", written, &profile);
    let events = read("events.jsonl").expect("events.jsonl");
    for (n, line) in records(&events).enumerate() {
        expect(
            &format!("events.jsonl:{}", n + 1),
            round_trip::<TownEvent>(line, TownEvent::to_json),
            line,
        );
    }
    let intents = read("intents.jsonl").expect("intents.jsonl");
    for (n, line) in records(&intents).enumerate() {
        let file = format!("intents.jsonl:{}", n + 1);
        // The harness writes intents as plain dicts with json.dumps, not through the model, but
        // reads them back through it.
        let read_back = Intent::from_json(line).and_then(|_| generic(line, dumps));
        expect(&file, read_back, line);
    }
}

#[test]
fn the_harness_bundles_round_trip_byte_for_byte() {
    let mut bundles = Vec::new();
    for top in [
        "credential-url-path-bundle",
        "historical-lab-0.2.0-voting",
        "track-0.2.0",
        "track-0.2.0-early",
    ] {
        let path = reference("bundles").join(top);
        if path.join("manifest.json").exists() {
            bundles.push(path);
        } else {
            let mut inner: Vec<_> = std::fs::read_dir(&path)
                .expect("a bundle group is a directory")
                .map(|entry| entry.expect("readable entry").path())
                .filter(|p| p.join("manifest.json").exists())
                .collect();
            inner.sort();
            bundles.extend(inner);
        }
    }
    assert_eq!(bundles.len(), 6, "expected the six harness bundles");
    let mut failures = Vec::new();
    for bundle in &bundles {
        check_bundle(bundle, &mut failures);
    }
    assert_none_failed("bundle round-trip", &failures);
}

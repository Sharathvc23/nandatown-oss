//! nanda-records against behaviour recorded from the Python harness
//! (`tests/reference/provenance.json` says how). Each test reports every mismatch, not just the
//! first, so one run shows the whole gap.

use std::path::{Path, PathBuf};

use nanda_records::pyjson::{self, MAX_DEPTH};
use nanda_records::{Error, canonical_json, fingerprint};
use serde::Deserialize;
use sha2::{Digest, Sha256};

fn reference(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/reference")
        .join(name)
}

fn lines<T: for<'de> Deserialize<'de>>(name: &str) -> Vec<T> {
    let text = std::fs::read_to_string(reference(name)).expect("reference file is readable");
    text.lines()
        .map(|line| serde_json::from_str(line).expect("reference line is JSON"))
        .collect()
}

fn assert_none_failed(what: &str, failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} {what} mismatch(es); first ones:\n{}",
        failures.len(),
        failures
            .iter()
            .take(12)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// How deep `input`'s arrays and objects nest, outside strings.
fn nesting(input: &str) -> usize {
    let (mut depth, mut deepest, mut in_string, mut escaped) = (0usize, 0, false, false);
    for c in input.chars() {
        match (in_string, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (true, false, '"') | (false, _, '"') => in_string = !in_string,
            (false, _, '[' | '{') => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            (false, _, ']' | '}') => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

fn short(text: &str) -> String {
    let mut out: String = text.chars().take(60).collect();
    if text.chars().count() > 60 {
        out.push('…');
    }
    format!("{out:?}")
}

#[derive(Deserialize)]
struct Provenance {
    files: std::collections::BTreeMap<String, RecordedFile>,
}

#[derive(Deserialize)]
struct RecordedFile {
    sha256: String,
}

#[test]
fn reference_files_match_their_provenance() {
    let provenance: Provenance = serde_json::from_str(
        &std::fs::read_to_string(reference("provenance.json")).expect("provenance is readable"),
    )
    .expect("provenance is JSON");
    assert!(!provenance.files.is_empty());
    for (name, file) in provenance.files {
        let bytes = std::fs::read(reference(&name)).expect("recorded file is readable");
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            file.sha256,
            "{name} changed since it was recorded; re-record it with new provenance instead"
        );
    }
}

#[derive(Deserialize)]
struct CanonicalCase {
    input: String,
    canonical: Option<String>,
    fingerprint: Option<String>,
    error: Option<String>,
}

#[test]
fn canonical_json_and_fingerprints_match_python() {
    let cases: Vec<CanonicalCase> = lines("canonical.jsonl");
    assert!(
        cases.len() > 100,
        "the canonical reference set is unexpectedly small"
    );
    let mut failures = Vec::new();
    for case in &cases {
        let parsed = pyjson::parse(&case.input);
        let label = short(&case.input);
        if nesting(&case.input) > MAX_DEPTH {
            // The one recorded divergence (provenance.json, known_divergences).
            if !matches!(parsed, Err(Error::TooDeep { .. })) {
                failures.push(format!("{label}: expected TooDeep, got {parsed:?}"));
            }
            continue;
        }
        match (case.error.as_deref(), parsed) {
            (Some("decode"), Err(Error::UnpairedSurrogate { .. })) => failures.push(format!(
                "{label}: Python failed to decode; Rust blamed a surrogate"
            )),
            (Some("decode"), Err(_)) => {}
            (Some("encode"), Err(Error::UnpairedSurrogate { .. })) => {}
            (Some(stage), outcome) => failures.push(format!(
                "{label}: Python failed at {stage}, Rust gave {outcome:?}"
            )),
            (None, Err(error)) => failures.push(format!("{label}: Rust rejected it: {error}")),
            (None, Ok(value)) => {
                let canonical = canonical_json(&value);
                if Some(&canonical) != case.canonical.as_ref() {
                    failures.push(format!(
                        "{label}: canonical {} != Python {}",
                        short(&canonical),
                        short(case.canonical.as_deref().unwrap_or_default())
                    ));
                }
                if Some(&fingerprint(&value)) != case.fingerprint.as_ref() {
                    failures.push(format!("{label}: fingerprint differs"));
                }
            }
        }
    }
    assert_none_failed("canonical", &failures);
}

#[derive(Deserialize)]
struct FloatCase {
    bits: String,
    repr: String,
}

fn float_failures(name: &str, at_least: usize) -> Vec<String> {
    let cases: Vec<FloatCase> = lines(name);
    assert!(
        cases.len() >= at_least,
        "{name} has {} lines, expected at least {at_least}",
        cases.len()
    );
    cases
        .iter()
        .filter_map(|case| {
            let bits = u64::from_str_radix(&case.bits, 16).expect("bits are hex");
            let rendered = pyjson::float_repr(f64::from_bits(bits));
            (rendered != case.repr)
                .then(|| format!("{}: {rendered} != Python {}", case.bits, case.repr))
        })
        .collect()
}

#[test]
fn floats_render_like_python_json_dumps() {
    assert_none_failed("float", &float_failures("floats.jsonl", 6000));
}

/// Values whose shortest repr is a tie between two equally close digit strings; Python picks
/// the one ending in an even digit. Timestamps from `time.time()` hit this.
#[test]
fn float_ties_resolve_to_the_even_digit_like_python() {
    assert_none_failed("float tie", &float_failures("float_ties.jsonl", 500));
}

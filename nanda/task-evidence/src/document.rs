//! Separate explicit-span document criterion; the sum profile is unchanged.
use crate::{Checked, digest, need};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

pub const PROFILE: &str = "nanda.document-redaction/1";
pub const MAX_DOCUMENT_BYTES: usize = 16_384;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub data: String,
    pub spans: Vec<[usize; 2]>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub text: String,
    pub source_sha256: String,
    pub output_sha256: String,
    pub redactions: usize,
}
fn source(input: &Input) -> Checked<String> {
    need(
        input.data.len() <= 4 * MAX_DOCUMENT_BYTES.div_ceil(3),
        "document_size",
    )?;
    let raw = STANDARD
        .decode(&input.data)
        .map_err(|_| "document_base64")?;
    need(
        raw.len() <= MAX_DOCUMENT_BYTES && STANDARD.encode(&raw) == input.data,
        "document_base64",
    )?;
    String::from_utf8(raw).map_err(|_| "document_utf8")
}
fn valid(input: &Input, count: usize) -> Checked<()> {
    need(input.spans.len() <= 64, "document_spans")?;
    let mut previous = 0;
    for [start, end] in &input.spans {
        need(
            previous <= *start && start < end && *end <= count,
            "document_spans",
        )?;
        previous = *end;
    }
    Ok(())
}
/// Producer iterates Unicode scalar values (Python code points for valid UTF-8).
pub fn redact(input: &Input) -> Checked<Output> {
    let text = source(input)?;
    let chars: Vec<char> = text.chars().collect();
    valid(input, chars.len())?;
    let mut output = String::new();
    let mut cursor = 0;
    for [start, end] in &input.spans {
        output.extend(&chars[cursor..*start]);
        output.push_str("[REDACTED]");
        cursor = *end;
    }
    output.extend(&chars[cursor..]);
    Ok(Output {
        text: output.clone(),
        source_sha256: digest(text.as_bytes()).trim_start_matches("sha256:").into(),
        output_sha256: digest(output.as_bytes())
            .trim_start_matches("sha256:")
            .into(),
        redactions: input.spans.len(),
    })
}
/// Independent checker compares unchanged UTF-8 byte segments and markers. It
/// does not call the producer, trust signatures or accept a caller's digest.
pub fn assess(input: &Input, output: &Output) -> Checked<()> {
    let text = source(input)?;
    valid(input, text.chars().count())?;
    need(
        output.text.len() <= MAX_DOCUMENT_BYTES + 64 * 10,
        "document_size",
    )?;
    let mut boundaries: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    boundaries.push(text.len());
    let mut expected_at = 0;
    let mut source_at = 0;
    for [start, end] in &input.spans {
        let segment = &text.as_bytes()[source_at..boundaries[*start]];
        need(
            output
                .text
                .as_bytes()
                .get(expected_at..expected_at + segment.len())
                == Some(segment),
            "document_result",
        )?;
        expected_at += segment.len();
        need(
            output.text.as_bytes().get(expected_at..expected_at + 10) == Some(b"[REDACTED]"),
            "document_result",
        )?;
        expected_at += 10;
        source_at = boundaries[*end];
    }
    need(
        output.text.as_bytes().get(expected_at..) == Some(&text.as_bytes()[source_at..]),
        "document_result",
    )?;
    need(
        output.source_sha256 == digest(text.as_bytes()).trim_start_matches("sha256:")
            && output.output_sha256 == digest(output.text.as_bytes()).trim_start_matches("sha256:")
            && output.redactions == input.spans.len(),
        "document_result",
    )
}
pub fn criteria() -> serde_json::Value {
    serde_json::json!({"id":"exact-explicit-span-redaction","verifier":"urn:nanda:explicit-code-point-spans","verifier_version":"1","profile":PROFILE,"required":true})
}

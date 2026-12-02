//! What a run concluded: releases, evidence records, stage results and the evaluator's verdict.

use super::{Fields, FromValue, Record, literal, object, text, texts};
use crate::Error;
use crate::pyjson::Value;

literal! {
    /// `ReleaseRef.kind`: what a release reference points at.
    ReleaseKind {
        Skill = "skill",
        Scenario = "scenario",
        Plugin = "plugin",
        Package = "package",
        Profile = "profile",
        Service = "service",
    }
}

literal! {
    /// `EvidenceRecord.result`: one observer's finding.
    RecordOutcome {
        Passed = "passed",
        Failed = "failed",
        NotEnoughEvidence = "not_enough_evidence",
    }
}

literal! {
    /// `StageStatus`: how one stage of a run was judged.
    StageStatus {
        Passed = "passed",
        Failed = "failed",
        NotEnoughEvidence = "not_enough_evidence",
        NotTested = "not_tested",
        Error = "error",
    }
}

literal! {
    /// `EvidenceResult.verdict`: the evaluator's scoped conclusion about a run.
    Verdict {
        Passed = "passed",
        Failed = "failed",
        Incomplete = "incomplete",
        Error = "error",
    }
}

/// `ReleaseRef`: the exact release of a skill, scenario, plugin, package, profile or service.
#[derive(Debug, Clone, PartialEq)]
pub struct ReleaseRef {
    pub kind: ReleaseKind,
    pub name: String,
    pub version: String,
    pub content_fingerprint: String,
}

impl FromValue for ReleaseRef {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            kind: f.literal("kind", ReleaseKind::from_text)?,
            name: f.string("name")?,
            version: f.string("version")?,
            content_fingerprint: f.string("content_fingerprint")?,
        })
    }
}

impl Record for ReleaseRef {
    const MODEL: &'static str = "ReleaseRef";

    fn to_value(&self) -> Value {
        object([
            ("kind", text(self.kind.as_str())),
            ("name", text(&self.name)),
            ("version", text(&self.version)),
            ("content_fingerprint", text(&self.content_fingerprint)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}

/// `EvidenceRecord`: one observer's result about one exact subject at one time.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceRecord {
    pub record_id: String,
    pub observer: String,
    pub subject: String,
    pub capability: String,
    pub test: String,
    pub result: RecordOutcome,
    pub at: f64,
    /// Defaults to empty.
    pub evidence: Vec<String>,
}

impl FromValue for EvidenceRecord {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            record_id: f.string("record_id")?,
            observer: f.string("observer")?,
            subject: f.string("subject")?,
            capability: f.string("capability")?,
            test: f.string("test")?,
            result: f.literal("result", RecordOutcome::from_text)?,
            at: f.float("at")?,
            evidence: f.str_list("evidence", true)?,
        })
    }
}

impl Record for EvidenceRecord {
    const MODEL: &'static str = "EvidenceRecord";

    fn to_value(&self) -> Value {
        object([
            ("record_id", text(&self.record_id)),
            ("observer", text(&self.observer)),
            ("subject", text(&self.subject)),
            ("capability", text(&self.capability)),
            ("test", text(&self.test)),
            ("result", text(self.result.as_str())),
            ("at", Value::Float(self.at)),
            ("evidence", texts(&self.evidence)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}

/// `StageResult`: one judged stage, with the events behind it.
#[derive(Debug, Clone, PartialEq)]
pub struct StageResult {
    pub name: String,
    pub status: StageStatus,
    /// Defaults to empty.
    pub evidence: Vec<String>,
    /// Defaults to empty.
    pub note: String,
}

impl FromValue for StageResult {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            name: f.string("name")?,
            status: f.literal("status", StageStatus::from_text)?,
            evidence: f.str_list("evidence", true)?,
            note: f.string_or("note", "")?,
        })
    }
}

impl Record for StageResult {
    const MODEL: &'static str = "StageResult";

    fn to_value(&self) -> Value {
        object([
            ("name", text(&self.name)),
            ("status", text(self.status.as_str())),
            ("evidence", texts(&self.evidence)),
            ("note", text(&self.note)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}

/// `EvidenceResult`: the evaluator's output — one scoped observation, never a certificate.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceResult {
    pub run_id: String,
    pub evaluator_version: String,
    pub stages: Vec<StageResult>,
    pub verdict: Verdict,
    pub evaluated_at: f64,
}

impl FromValue for EvidenceResult {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            run_id: f.string("run_id")?,
            evaluator_version: f.string("evaluator_version")?,
            stages: f.records("stages")?,
            verdict: f.literal("verdict", Verdict::from_text)?,
            evaluated_at: f.float("evaluated_at")?,
        })
    }
}

impl Record for EvidenceResult {
    const MODEL: &'static str = "EvidenceResult";

    fn to_value(&self) -> Value {
        object([
            ("run_id", text(&self.run_id)),
            ("evaluator_version", text(&self.evaluator_version)),
            (
                "stages",
                Value::Array(self.stages.iter().map(Record::to_value).collect()),
            ),
            ("verdict", text(self.verdict.as_str())),
            ("evaluated_at", Value::Float(self.evaluated_at)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}

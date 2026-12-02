//! The records every NANDA Town mode writes, and the canonical JSON that fingerprints them.
//!
//! This is the Rust home of the Python harness's `records.py` and `schemas.py`
//! (`projnanda/nandatown` at the parity baseline in `docs/NANDA_PORT.md`). Bytes must match the
//! harness's exactly, or bundles it wrote stop verifying, so [`pyjson`] reads and writes JSON the
//! way Python's `json` module does and `tests/python_reference.rs` checks it against behaviour
//! recorded from the harness.
#![forbid(unsafe_code)]

mod error;
mod fingerprint;
mod model;
pub mod pyjson;

pub use error::Error;
pub use fingerprint::{canonical_json, fingerprint};
pub use model::{
    AgentMessage, EvidenceRecord, EvidenceResult, Fault, Intent, Map, QuoteTask, Record,
    RecordOutcome, ReleaseKind, ReleaseRef, RunRecord, StageResult, StageStatus, TaskKind,
    TestProfile, TownEvent, Verdict,
};

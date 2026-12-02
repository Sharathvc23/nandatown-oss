//! JSON values as the Python harness's `json` module sees them.
//!
//! Evidence written by the harness is defined by what CPython's `json.loads` accepts and what
//! `json.dumps` writes, and serde_json differs from both in ways that change bytes, and so
//! fingerprints:
//! - Integers here keep any number of digits. serde_json caps them at 64 bits.
//! - Floats are written with Python's `repr` (`1e-05`). serde_json writes `1e-5`.
//! - `NaN`, `Infinity` and `-Infinity` are accepted and written. serde_json rejects them.
//! - Objects keep insertion order, and a repeated key keeps its first position with its last
//!   value, as a Python dict does.

mod float;
pub mod lax;
mod number;
mod object;
mod parse;
mod write;

pub use float::{float_repr, pydantic_float};
pub use object::Object;
pub use parse::{parse, parse_pydantic};
pub use write::{
    PYDANTIC_WRITE_DEPTH, dumps, dumps_indented, pydantic_json, pydantic_json_indented,
};
pub(crate) use write::{canonical, check_pydantic_write_depth, render_pydantic};

/// How deeply arrays and objects may nest. Python accepts deeper documents (9997 levels on
/// 3.12), but the parser recurses: 512 levels fit a 2 MiB thread stack even in a debug build
/// (tested), and no harness record nests near it. Recorded as the one known divergence in
/// `tests/reference/provenance.json`.
pub const MAX_DEPTH: usize = 512;

/// The deepest document pydantic's reader accepts, counting only containers with items (pydantic
/// 2.14.4: 200 arrays around `1` read, 201 do not; 201 nested empty arrays read).
pub const PYDANTIC_READ_DEPTH: usize = 200;

/// The most digits an integer may have: Python's default `int` string-conversion limit.
pub const MAX_INT_DIGITS: usize = 4300;

/// A decoded JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(Int),
    Float(f64),
    Str(String),
    Array(Vec<Value>),
    Object(Object),
}

/// An integer of any size, held as the decimal text Python's `int` prints for it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Int(String);

impl Int {
    /// The decimal text, with a leading `-` for negative values and never `-0`.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// From an integer token the parser has already validated against JSON's grammar, where the
    /// only redundant spelling is `-0`.
    pub(crate) fn from_token(token: &str) -> Self {
        let text = if token == "-0" { "0" } else { token };
        Self(text.to_owned())
    }
}

impl From<i64> for Int {
    fn from(n: i64) -> Self {
        Self(n.to_string())
    }
}

impl TryFrom<&Int> for i64 {
    type Error = std::num::ParseIntError;

    /// The integer as an `i64`, when it fits.
    fn try_from(n: &Int) -> Result<Self, Self::Error> {
        n.0.parse()
    }
}

impl From<u64> for Int {
    fn from(n: u64) -> Self {
        Self(n.to_string())
    }
}

impl std::fmt::Display for Int {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::Int;

    #[test]
    fn an_int_converts_to_i64_when_it_fits() {
        assert_eq!(i64::try_from(&Int::from(-7_i64)), Ok(-7));
        let big = Int::from(u64::MAX);
        assert!(i64::try_from(&big).is_err());
    }
}

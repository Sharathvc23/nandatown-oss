//! The one error type of nanda-records.

/// Why a document could not be read the way the Python harness reads it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not JSON as Python's `json.loads` accepts it. `offset` is a byte offset into the input.
    #[error("invalid JSON at byte {offset}: {reason}")]
    Decode { offset: usize, reason: &'static str },

    /// A `\uXXXX` escape left a UTF-16 surrogate unpaired. Python decodes such a string but then
    /// fails to encode it to UTF-8 when fingerprinting; a Rust `String` cannot hold it at all.
    #[error("string escape at byte {offset} leaves an unpaired UTF-16 surrogate")]
    UnpairedSurrogate { offset: usize },

    /// Arrays and objects nest deeper than [`crate::pyjson::MAX_DEPTH`].
    #[error("JSON nests deeper than {limit} levels")]
    TooDeep { limit: usize },

    /// A record failed pydantic's validation: `field` is the path to the offending value (dotted,
    /// list positions as numbers; empty for the record itself) and `error` is pydantic's error
    /// type, such as `missing`, `string_type` or `literal_error`.
    #[error("{model} {field}: {error}")]
    Invalid {
        model: &'static str,
        field: String,
        error: &'static str,
    },

    /// pydantic refuses to write values nested this deep ([`crate::pyjson::PYDANTIC_WRITE_DEPTH`]
    /// values along one root-to-leaf path, the leaf included); `json.dumps` has no such limit.
    #[error("pydantic writes at most {limit} nested values along a path")]
    TooDeepToWrite { limit: usize },

    /// An integer has more digits than Python converts by default (`sys.int_info`'s 4300).
    #[error("integer at byte {offset} has more than {limit} digits")]
    IntTooLong { offset: usize, limit: usize },
}

//! Signing backends, each behind a Cargo feature (`ed25519`, `pq`). With a
//! feature off, the dispatch in the crate root reports
//! [`crate::Error::BackendNotInstalled`] for that suite.

#[cfg(feature = "ed25519")]
pub(crate) mod ed25519;
#[cfg(feature = "pq")]
pub(crate) mod mldsa;

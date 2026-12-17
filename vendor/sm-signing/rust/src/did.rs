//! DID resolution: from a DID URL to the public key it names (SPEC §10).
//!
//! `did:key` needs nothing else. `did:web` names an HTTPS URL that serves a DID
//! document; the caller passes the fetch function, so caching, proxies and
//! offline copies stay the caller's. This crate has no HTTP client, so there is
//! no default fetcher: pass one built on the client you already use.
//!
//! A resolved key says which key the DID's controller lists. It does not say
//! whether to trust that controller: that is the caller's trust policy.

use std::fmt;

use serde_json::{Map, Value};

use crate::base::{ed25519_key_problem, Error, SigAlg};
use crate::multicodec::{multikey_decode, parse_did_key, MAX_MULTIBASE_CHARS};
use crate::strict_json::parse_json_strict;

/// The longest DID URL accepted.
pub const MAX_DID_URL_CHARS: usize = 8192;
/// The largest DID document accepted, in bytes.
pub const MAX_DID_DOCUMENT_BYTES: usize = 65536;
/// The most verification methods, and the most entries in one relationship.
pub const MAX_VERIFICATION_METHODS: usize = 16;
/// The most path segments a `did:web` identifier may have.
pub const MAX_DID_WEB_SEGMENTS: usize = 16;
/// Verification method types whose `publicKeyMultibase` is read.
pub const KEY_TYPES: [&str; 2] = ["Multikey", "Ed25519VerificationKey2020"];

/// A verification relationship (SPEC §10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Relationship {
    /// `assertionMethod`: the key signs statements. The default.
    #[default]
    AssertionMethod,
    /// `authentication`.
    Authentication,
    /// `capabilityInvocation`.
    CapabilityInvocation,
    /// `capabilityDelegation`.
    CapabilityDelegation,
}

impl Relationship {
    /// Every relationship, in SPEC order.
    pub const ALL: [Relationship; 4] = [
        Relationship::AssertionMethod,
        Relationship::Authentication,
        Relationship::CapabilityInvocation,
        Relationship::CapabilityDelegation,
    ];

    /// The member name in a DID document.
    pub fn as_str(self) -> &'static str {
        match self {
            Relationship::AssertionMethod => "assertionMethod",
            Relationship::Authentication => "authentication",
            Relationship::CapabilityInvocation => "capabilityInvocation",
            Relationship::CapabilityDelegation => "capabilityDelegation",
        }
    }

    /// The relationship with this member name.
    pub fn parse(name: &str) -> Result<Relationship, Error> {
        Relationship::ALL
            .into_iter()
            .find(|r| r.as_str() == name)
            .ok_or_else(|| Error::Usage(format!("{name:?} is not a verification relationship")))
    }
}

/// Why a DID URL could not be resolved (SPEC §10.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DidErrorCode {
    /// `invalid-did`
    InvalidDid,
    /// `unsupported-method`
    UnsupportedMethod,
    /// `no-fetcher`
    NoFetcher,
    /// `fetch-failed`
    FetchFailed,
    /// `invalid-document`
    InvalidDocument,
    /// `key-not-found`
    KeyNotFound,
    /// `ambiguous-key`
    AmbiguousKey,
    /// `not-authorized`
    NotAuthorized,
    /// `unsupported-key-type`
    UnsupportedKeyType,
    /// `weak-key`
    WeakKey,
}

impl DidErrorCode {
    /// Every code, in SPEC order.
    pub const ALL: [DidErrorCode; 10] = [
        DidErrorCode::InvalidDid,
        DidErrorCode::UnsupportedMethod,
        DidErrorCode::NoFetcher,
        DidErrorCode::FetchFailed,
        DidErrorCode::InvalidDocument,
        DidErrorCode::KeyNotFound,
        DidErrorCode::AmbiguousKey,
        DidErrorCode::NotAuthorized,
        DidErrorCode::UnsupportedKeyType,
        DidErrorCode::WeakKey,
    ];

    /// The code as the SPEC and the vectors write it.
    pub fn as_str(self) -> &'static str {
        match self {
            DidErrorCode::InvalidDid => "invalid-did",
            DidErrorCode::UnsupportedMethod => "unsupported-method",
            DidErrorCode::NoFetcher => "no-fetcher",
            DidErrorCode::FetchFailed => "fetch-failed",
            DidErrorCode::InvalidDocument => "invalid-document",
            DidErrorCode::KeyNotFound => "key-not-found",
            DidErrorCode::AmbiguousKey => "ambiguous-key",
            DidErrorCode::NotAuthorized => "not-authorized",
            DidErrorCode::UnsupportedKeyType => "unsupported-key-type",
            DidErrorCode::WeakKey => "weak-key",
        }
    }
}

/// The error a fetch function returns.
pub type FetchError = Box<dyn std::error::Error + Send + Sync>;

/// A fetch function: from an HTTPS URL to the response body.
pub type Fetcher<'a> = &'a dyn Fn(&str) -> Result<Vec<u8>, FetchError>;

/// A DID URL could not be resolved to a key.
#[derive(Debug)]
pub struct DidResolutionError {
    /// Why.
    pub code: DidErrorCode,
    /// A human-readable detail.
    pub message: String,
    source: Option<FetchError>,
}

impl fmt::Display for DidResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for DidResolutionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

fn fail<T>(code: DidErrorCode, message: impl Into<String>) -> Result<T, DidResolutionError> {
    Err(DidResolutionError {
        code,
        message: message.into(),
        source: None,
    })
}

/// A verification key and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedKey {
    /// The absolute DID URL of the verification method (`did#fragment`).
    pub id: String,
    /// The DID that controls the key.
    pub controller: String,
    /// The key's suite.
    pub alg: SigAlg,
    /// The raw public key bytes.
    pub public_key: Vec<u8>,
}

fn visible_ascii(text: &str) -> bool {
    text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn is_fragment(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_MULTIBASE_CHARS
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b':' | b'-'))
}

fn is_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
}

fn is_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    if bytes.is_empty() || segment == "." || segment == ".." {
        return false;
    }
    let upper_hex = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-');
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() || !upper_hex(bytes[i + 1]) || !upper_hex(bytes[i + 2]) {
                return false;
            }
            // An escape of an unreserved character or of "/" is a second spelling of a path.
            let hex = |c: u8| {
                if c.is_ascii_digit() {
                    c - b'0'
                } else {
                    c - b'A' + 10
                }
            };
            let decoded = hex(bytes[i + 1]) * 16 + hex(bytes[i + 2]);
            if unreserved(decoded) || decoded == b'/' {
                return false;
            }
            i += 3;
        } else if unreserved(b) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

fn is_port(port: &str) -> bool {
    let bytes = port.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 5
        && bytes.iter().all(u8::is_ascii_digit)
        && bytes[0] != b'0'
        && port != "443"
        && port.parse::<u32>().is_ok_and(|n| n <= 65535)
}

/// Splits `did` or `did#fragment` into `(did, fragment)`.
pub fn split_did_url(did_url: &str) -> Result<(String, Option<String>), DidResolutionError> {
    if did_url.len() > MAX_DID_URL_CHARS {
        return fail(
            DidErrorCode::InvalidDid,
            format!("a DID URL is at most {MAX_DID_URL_CHARS} characters"),
        );
    }
    if !visible_ascii(did_url) || did_url.contains('?') {
        return fail(
            DidErrorCode::InvalidDid,
            "a DID URL is visible ASCII, with no spaces and no query",
        );
    }
    let (did, fragment) = match did_url.split_once('#') {
        Some((did, fragment)) => (did, Some(fragment)),
        None => (did_url, None),
    };
    if !did.starts_with("did:") || did.contains('/') {
        return fail(
            DidErrorCode::InvalidDid,
            "expected did:<method>:<id>, optionally with #fragment",
        );
    }
    if let Some(fragment) = fragment {
        if !is_fragment(fragment) {
            return fail(
                DidErrorCode::InvalidDid,
                "a fragment is 1-4096 of A-Z a-z 0-9 . _ ~ : -",
            );
        }
    }
    Ok((did.to_string(), fragment.map(str::to_string)))
}

/// The HTTPS URL of the DID document for a `did:web` identifier (SPEC §10.3),
/// with one spelling per document.
pub fn did_web_url(did: &str) -> Result<String, DidResolutionError> {
    let Some(rest) = did.strip_prefix("did:web:") else {
        return fail(DidErrorCode::InvalidDid, "not a did:web identifier");
    };
    if did.len() > MAX_DID_URL_CHARS || !visible_ascii(did) || did.contains(['#', '?', '/']) {
        return fail(
            DidErrorCode::InvalidDid,
            "a did:web identifier has no fragment, query, path or spaces",
        );
    }
    let mut parts = rest.split(':');
    let authority = parts.next().unwrap_or_default();
    let segments: Vec<&str> = parts.collect();
    let (host, port) = match authority.split_once("%3A") {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port {
        if !is_port(port) {
            return fail(
                DidErrorCode::InvalidDid,
                "a did:web port is 1-65535 but not 443, written %3A<port>",
            );
        }
    }
    let labels: Vec<&str> = host.split('.').collect();
    let last_is_digits = labels
        .last()
        .is_some_and(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()));
    if host.len() > 253 || labels.len() < 2 || !labels.iter().all(|l| is_label(l)) || last_is_digits
    {
        return fail(
            DidErrorCode::InvalidDid,
            "a did:web host is a lower-case DNS name, not an IP address",
        );
    }
    if segments.len() > MAX_DID_WEB_SEGMENTS {
        return fail(
            DidErrorCode::InvalidDid,
            format!("a did:web identifier has at most {MAX_DID_WEB_SEGMENTS} segments"),
        );
    }
    if !segments.iter().all(|s| is_segment(s)) {
        return fail(
            DidErrorCode::InvalidDid,
            "a did:web path segment is unreserved characters, or %XX for any other byte but /",
        );
    }
    let mut url = format!("https://{host}");
    if let Some(port) = port {
        url.push(':');
        url.push_str(port);
    }
    if segments.is_empty() {
        url.push_str("/.well-known/did.json");
    } else {
        url.push('/');
        url.push_str(&segments.join("/"));
        url.push_str("/did.json");
    }
    Ok(url)
}

fn check_strength(alg: SigAlg, key: &[u8], method_id: &str) -> Result<(), DidResolutionError> {
    if alg == SigAlg::Ed25519 {
        if let Some(problem) = ed25519_key_problem(key) {
            return fail(DidErrorCode::WeakKey, format!("{method_id}: {problem}"));
        }
    }
    Ok(())
}

fn decode_key(
    method: &Map<String, Value>,
    method_id: &str,
) -> Result<(SigAlg, Vec<u8>), DidResolutionError> {
    let kind = method.get("type").and_then(Value::as_str).unwrap_or("");
    if !KEY_TYPES.contains(&kind) {
        return fail(
            DidErrorCode::UnsupportedKeyType,
            format!("{method_id} has type {kind:?}; expected {KEY_TYPES:?}"),
        );
    }
    let Some(text) = method.get("publicKeyMultibase").and_then(Value::as_str) else {
        return fail(
            DidErrorCode::InvalidDocument,
            format!("{method_id} has no publicKeyMultibase"),
        );
    };
    let (alg, key) = match multikey_decode(text) {
        Ok(decoded) => decoded,
        Err(Error::UnsupportedAlgorithm(m)) => {
            return fail(
                DidErrorCode::UnsupportedKeyType,
                format!("{method_id}: {m}"),
            )
        }
        Err(e) => return fail(DidErrorCode::InvalidDocument, format!("{method_id}: {e}")),
    };
    if kind == "Ed25519VerificationKey2020" && alg != SigAlg::Ed25519 {
        return fail(
            DidErrorCode::InvalidDocument,
            format!("{method_id} is Ed25519VerificationKey2020 but holds {alg}"),
        );
    }
    check_strength(alg, &key, method_id)?;
    Ok((alg, key))
}

fn absolute(reference: &Value, did: &str) -> Result<String, DidResolutionError> {
    let Some(text) = reference.as_str() else {
        return fail(
            DidErrorCode::InvalidDocument,
            "a verification method id is a string",
        );
    };
    let full = if text.starts_with('#') {
        format!("{did}{text}")
    } else {
        text.to_string()
    };
    match full.split_once('#') {
        Some((head, fragment)) if head == did && is_fragment(fragment) => Ok(full),
        _ => fail(
            DidErrorCode::InvalidDocument,
            format!("verification method {text:?} is not {did}#<fragment>"),
        ),
    }
}

fn bounded_list<'a>(
    document: &'a Map<String, Value>,
    member: &str,
) -> Result<&'a [Value], DidResolutionError> {
    match document.get(member) {
        None => Ok(&[]),
        Some(Value::Array(list)) if list.len() <= MAX_VERIFICATION_METHODS => Ok(list),
        Some(_) => fail(
            DidErrorCode::InvalidDocument,
            format!("{member} is a list of at most {MAX_VERIFICATION_METHODS}"),
        ),
    }
}

/// Selects the key a parsed DID document gives for `did` and `fragment`
/// (SPEC §10.4).
pub fn key_from_document(
    document: &Value,
    did: &str,
    fragment: Option<&str>,
    relationship: Relationship,
) -> Result<ResolvedKey, DidResolutionError> {
    let Some(doc) = document.as_object() else {
        return fail(
            DidErrorCode::InvalidDocument,
            "a DID document is a JSON object",
        );
    };
    if doc.get("id").and_then(Value::as_str) != Some(did) {
        return fail(
            DidErrorCode::InvalidDocument,
            format!("the document's id is not {did}"),
        );
    }

    let mut methods: Vec<(String, &Map<String, Value>)> = Vec::new();

    fn add_method<'a>(
        entry: &'a Value,
        did: &str,
        methods: &mut Vec<(String, &'a Map<String, Value>)>,
    ) -> Result<String, DidResolutionError> {
        let Some(method) = entry.as_object() else {
            return fail(
                DidErrorCode::InvalidDocument,
                "a verification method is a JSON object",
            );
        };
        let method_id = absolute(method.get("id").unwrap_or(&Value::Null), did)?;
        if methods.iter().any(|(id, _)| *id == method_id) {
            return fail(
                DidErrorCode::InvalidDocument,
                format!("{method_id} is listed twice"),
            );
        }
        methods.push((method_id.clone(), method));
        Ok(method_id)
    }

    for entry in bounded_list(doc, "verificationMethod")? {
        add_method(entry, did, &mut methods)?;
    }
    let name = relationship.as_str();
    let mut authorized: Vec<String> = Vec::new();
    for entry in bounded_list(doc, name)? {
        let method_id = if entry.is_object() {
            add_method(entry, did, &mut methods)?
        } else {
            absolute(entry, did)?
        };
        if !authorized.contains(&method_id) {
            authorized.push(method_id);
        }
    }

    let chosen = match fragment {
        Some(fragment) => {
            let chosen = format!("{did}#{fragment}");
            if !methods.iter().any(|(id, _)| *id == chosen) {
                return fail(
                    DidErrorCode::KeyNotFound,
                    format!("{chosen} is not in the document"),
                );
            }
            if !authorized.contains(&chosen) {
                return fail(
                    DidErrorCode::NotAuthorized,
                    format!("{chosen} is not listed under {name}"),
                );
            }
            chosen
        }
        None => match authorized.as_slice() {
            [only] => only.clone(),
            [] => {
                return fail(
                    DidErrorCode::KeyNotFound,
                    format!("no method is listed under {name}"),
                )
            }
            many => {
                return fail(
                    DidErrorCode::AmbiguousKey,
                    format!("{} methods are listed; name one with #fragment", many.len()),
                )
            }
        },
    };

    let Some((_, method)) = methods.iter().find(|(id, _)| *id == chosen) else {
        return fail(
            DidErrorCode::KeyNotFound,
            format!("{chosen} is listed under {name} but not defined"),
        );
    };
    if method.get("controller").and_then(Value::as_str) != Some(did) {
        return fail(
            DidErrorCode::NotAuthorized,
            format!("{chosen} is not controlled by {did}"),
        );
    }
    let (alg, public_key) = decode_key(method, &chosen)?;
    Ok(ResolvedKey {
        id: chosen,
        controller: did.to_string(),
        alg,
        public_key,
    })
}

fn resolve_did_key(did: &str, fragment: Option<&str>) -> Result<ResolvedKey, DidResolutionError> {
    let (alg, key) = match parse_did_key(did) {
        Ok(decoded) => decoded,
        Err(Error::UnsupportedAlgorithm(m)) => return fail(DidErrorCode::UnsupportedKeyType, m),
        Err(e) => return fail(DidErrorCode::InvalidDid, e.to_string()),
    };
    let multibase = &did["did:key:".len()..];
    if fragment.is_some_and(|f| f != multibase) {
        return fail(
            DidErrorCode::KeyNotFound,
            "a did:key has one method, whose fragment is the key itself",
        );
    }
    check_strength(alg, &key, did)?;
    Ok(ResolvedKey {
        id: format!("{did}#{multibase}"),
        controller: did.to_string(),
        alg,
        public_key: key,
    })
}

/// Resolves a DID URL (`did` or `did#fragment`) to a verification key.
///
/// `did:key` needs nothing else. `did:web` needs `fetch`; any error it returns
/// is `fetch-failed` and becomes the error's `source`. The body is read with
/// the strict JSON reader (SPEC §8.3).
pub fn resolve_key(
    did_url: &str,
    relationship: Relationship,
    fetch: Option<Fetcher<'_>>,
) -> Result<ResolvedKey, DidResolutionError> {
    let (did, fragment) = split_did_url(did_url)?;
    if did.starts_with("did:key:") {
        return resolve_did_key(&did, fragment.as_deref());
    }
    if !did.starts_with("did:web:") {
        let parts: Vec<&str> = did.splitn(3, ':').collect();
        let method = if parts.len() == 3 { parts[1] } else { "" };
        return fail(
            DidErrorCode::UnsupportedMethod,
            format!("did:{method} is not supported; use did:key or did:web"),
        );
    }
    let url = did_web_url(&did)?;
    let Some(fetch) = fetch else {
        return fail(
            DidErrorCode::NoFetcher,
            "resolving did:web needs a fetch function",
        );
    };
    let body = match fetch(&url) {
        Ok(body) => body,
        Err(source) => {
            return Err(DidResolutionError {
                code: DidErrorCode::FetchFailed,
                message: format!("{url}: {source}"),
                source: Some(source),
            })
        }
    };
    if body.len() > MAX_DID_DOCUMENT_BYTES {
        return fail(
            DidErrorCode::InvalidDocument,
            format!("{url}: larger than {MAX_DID_DOCUMENT_BYTES} bytes"),
        );
    }
    let document = match parse_json_strict(&body) {
        Ok(document) => document,
        Err(e) => return fail(DidErrorCode::InvalidDocument, format!("{url}: {e}")),
    };
    key_from_document(&document, &did, fragment.as_deref(), relationship)
}

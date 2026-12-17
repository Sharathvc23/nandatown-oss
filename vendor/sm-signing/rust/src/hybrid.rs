//! Hybrid signature profile `sm-signing/hybrid/v1` (SPEC §4, §5).
//!
//! A signed object keeps its classical (Ed25519) signature and carries one or
//! more post-quantum (ML-DSA, FIPS 204) signatures in a small container placed
//! INSIDE its signed body:
//!
//! ```json
//! {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}]}
//! ```
//!
//! Signing is nested: [`prepare_container`], compute the object's canonical
//! bytes `C` (without the classical signature field, no `sig` in the container),
//! [`complete_container`] (each ML-DSA key signs `b"sm-signing/hybrid/v1\0" || C`),
//! then compute the classical signature as before.
//!
//! Verification is [`verify_hybrid`]: the caller verifies the classical
//! signature as it always has and passes the outcome in; this module decides
//! what the container adds under a [`Policy`]. It never panics and never
//! returns an error on hostile data: only caller mistakes and binding-store
//! failures are errors.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

use serde_json::{Map, Value};

use crate::base::{short, Error, SigAlg, Signer};
use crate::multicodec::{
    did_key, multikey_decode_bounded, multikey_encode, parse_did_key_bounded, public_key_size,
    MAX_MULTIBASE_CHARS,
};
use crate::text::{
    b64decode_strict, b64encode, canonical_binding_bytes, chars_exceed, is_kid, json_integer,
    key_id, now_issued_at, valid_issued_at,
};

// ── Constants ────────────────────────────────────────────────────────────────

/// The profile identifier.
pub const HYBRID_PROFILE: &str = "sm-signing/hybrid/v1";
/// Domain-separation prefix of every post-quantum signing input.
pub const HYBRID_DOMAIN_PREFIX: &[u8] = b"sm-signing/hybrid/v1\x00";
/// The only container version produced or accepted.
pub const CONTAINER_VERSION: i64 = 1;
/// Algorithms a v1 container entry may name.
pub const HYBRID_ALGS: [SigAlg; 3] = [SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87];
/// Default and recommended post-quantum algorithm.
pub const DEFAULT_HYBRID_ALG: SigAlg = SigAlg::MlDsa65;
/// `type` of the standalone key-binding object.
pub const KEY_BINDING_TYPE: &str = "sm-signing/key-binding/v1";
/// Member of a key-binding object that holds the hybrid container.
pub const BINDING_CONTAINER_MEMBER: &str = "hybrid";
/// Member of a key-binding object that holds the classical (Ed25519) signature.
pub const BINDING_SIGNATURE_MEMBER: &str = "signature";

/// Most entries a container may hold.
pub const MAX_CONTAINER_ENTRIES: usize = 8;
/// Longest `pub` text, in characters.
pub const MAX_PUB_CHARS: usize = MAX_MULTIBASE_CHARS;
/// Longest `sig` text, in characters.
pub const MAX_SIG_CHARS: usize = 8192;
/// Length of a `kid`: `"sha256:"` and 64 hex digits.
pub const MAX_KID_CHARS: usize = 71;
/// Longest `subject` (an Ed25519 `did:key`), in characters.
pub const MAX_SUBJECT_CHARS: usize = 64;
/// Deepest nesting of objects and arrays inside a container (the container is
/// level 1), and inside a key-binding object.
pub const MAX_NESTING_DEPTH: usize = 32;
/// Most objects and arrays a container may hold in total, itself included.
pub const MAX_CONTAINER_NODES: usize = 1024;

const ED25519_SIGNATURE_SIZE: usize = 64;
const ED25519_SIGNATURE_CHARS: usize = 88;

const BINDING_MEMBERS: [&str; 8] = [
    "type",
    "subject",
    "alg",
    "kid",
    "pub",
    "issued_at",
    BINDING_CONTAINER_MEMBER,
    BINDING_SIGNATURE_MEMBER,
];

/// FIPS 204 signature size in bytes, for the ML-DSA suites.
pub fn signature_size(alg: SigAlg) -> usize {
    match alg {
        SigAlg::Ed25519 => ED25519_SIGNATURE_SIZE,
        SigAlg::MlDsa44 => 2420,
        SigAlg::MlDsa65 => 3309,
        SigAlg::MlDsa87 => 4627,
    }
}

// ── Enums ────────────────────────────────────────────────────────────────────

macro_rules! kebab_enum {
    ($(#[$doc:meta])* $name:ident { $($(#[$vdoc:meta])* $variant:ident => $text:literal,)+ }) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$vdoc])* $variant,)+
        }

        impl $name {
            /// The wire string.
            pub fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $text,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

kebab_enum! {
    /// Verification policy (SPEC §4.3). Chosen by the verifier, never by the object.
    Policy {
        /// The container is ignored.
        Classical => "classical",
        /// The migration policy: a present, checkable post-quantum signature must verify.
        Auto => "auto",
        /// A post-quantum signature must verify under a key the verifier trusts.
        PqRequired => "pq-required",
    }
}

impl Policy {
    /// The policy named `name`. An unknown name is an error, not a default.
    pub fn parse(name: &str) -> Result<Policy, Error> {
        match name {
            "classical" => Ok(Policy::Classical),
            "auto" => Ok(Policy::Auto),
            "pq-required" => Ok(Policy::PqRequired),
            _ => Err(Error::Usage(format!("unknown policy {}", short(name)))),
        }
    }
}

kebab_enum! {
    /// Outcome of the post-quantum check. `NotChecked` is not `Verified`.
    PqStatus {
        /// A post-quantum signature verified.
        Verified => "verified",
        /// A post-quantum check failed.
        Failed => "failed",
        /// Nothing was verified.
        NotChecked => "not-checked",
    }
}

kebab_enum! {
    /// Where the public key used for a post-quantum check came from.
    KeySource {
        /// The verifier's own key resolver returned it.
        Resolver => "resolver",
        /// It is the key pinned for the subject in the binding store.
        Pinned => "pinned",
        /// Only the object vouches for it (the entry's own `pub`).
        Inline => "inline",
    }
}

kebab_enum! {
    /// Why the post-quantum status is what it is (SPEC §4.4).
    Reason {
        /// A post-quantum signature verified.
        Verified => "verified",
        /// Policy `classical`: the container was ignored.
        PolicyClassical => "policy-classical",
        /// The object carries no container.
        NoContainer => "no-container",
        /// No public key: none resolved, no `pub`, none recorded in a pin.
        KeyUnavailable => "key-unavailable",
        /// The signature verifies, but only under the object's own `pub`.
        KeyUntrusted => "key-untrusted",
        /// The ML-DSA backend is not compiled in.
        BackendUnavailable => "backend-unavailable",
        /// Not a well-formed v1 container, or outside the limits.
        MalformedContainer => "malformed-container",
        /// An entry names an algorithm outside the v1 set.
        UnknownAlg => "unknown-alg",
        /// `kid` is not the SHA-256 of the key supplied for it.
        KidMismatch => "kid-mismatch",
        /// The entry's `pub` is not the key the resolver returned.
        KeyConflict => "key-conflict",
        /// The signature does not verify over the signing input.
        BadSignature => "bad-signature",
        /// The verified key is not the one pinned for the subject.
        BindingMismatch => "binding-mismatch",
        /// The key-binding object is not well formed.
        MalformedBinding => "malformed-binding",
        /// `subject` is not a canonical Ed25519 `did:key` (with a binding store).
        InvalidSubject => "invalid-subject",
        /// The key resolver failed.
        ResolverError => "resolver-error",
        /// The canonical-bytes function or canonicalizer failed.
        CanonicalizerError => "canonicalizer-error",
    }
}

// ── Result types ─────────────────────────────────────────────────────────────

/// Outcome for one container entry.
#[derive(Clone, Debug, PartialEq)]
pub struct EntryResult {
    /// The entry's `alg`.
    pub alg: String,
    /// The entry's `kid`.
    pub kid: String,
    /// The entry's status.
    pub status: PqStatus,
    /// Why.
    pub reason: Reason,
    /// Human-readable; not part of the contract.
    pub detail: String,
    /// Where the key used for this entry came from; `None` if no key was used.
    pub key_source: Option<KeySource>,
}

/// A subject's pinned post-quantum key.
#[derive(Clone, Debug, PartialEq)]
pub struct PinnedBinding {
    /// The Ed25519 `did:key` the key is bound to.
    pub subject: String,
    /// The suite of the pinned key.
    pub alg: SigAlg,
    /// The `kid` of the pinned key.
    pub kid: String,
    /// When the binding was first recorded: seconds since the Unix epoch (UTC),
    /// read from the store's clock. Never updated afterwards.
    pub first_seen: f64,
    /// `multibase(multicodec || raw public key)`, if it was known when pinned.
    pub pub_multikey: Option<String>,
}

/// What [`verify_hybrid`] and [`verify_key_binding`] return (SPEC §4.4).
#[derive(Clone, Debug, PartialEq)]
pub struct HybridResult {
    /// The decision under `policy`.
    pub accepted: bool,
    /// The policy applied.
    pub policy: Policy,
    /// The classical result (passed in, or for a key binding computed here).
    pub classical_ok: bool,
    /// Whether the object carries a container at all.
    pub pq_present: bool,
    /// The post-quantum status.
    pub pq_status: PqStatus,
    /// Why `pq_status` is what it is.
    pub reason: Reason,
    /// One human-readable sentence; not part of the contract.
    pub detail: String,
    /// Per container entry.
    pub entries: Vec<EntryResult>,
    /// The pinned binding the verified key matched, or the one just created.
    pub binding: Option<PinnedBinding>,
    /// Where the key behind `pq_status` came from.
    pub key_source: Option<KeySource>,
    /// The binding store already held a pin for the subject.
    pub pin_required: bool,
}

impl HybridResult {
    /// `Some(true)` verified, `Some(false)` failed, `None` not checked.
    pub fn pq_verified(&self) -> Option<bool> {
        match self.pq_status {
            PqStatus::Verified => Some(true),
            PqStatus::Failed => Some(false),
            PqStatus::NotChecked => None,
        }
    }
}

// ── Binding store ────────────────────────────────────────────────────────────

/// A binding store failed (it is unavailable). Propagated by verification.
#[derive(Debug)]
pub struct StoreError(pub Box<dyn std::error::Error + Send + Sync>);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for StoreError {}

/// Why [`BindingStore::pin`] did not pin.
#[derive(Debug)]
pub enum PinError {
    /// The subject is already pinned to a different key.
    Conflict(String),
    /// The store failed.
    Store(StoreError),
}

impl fmt::Display for PinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PinError::Conflict(m) => write!(f, "binding conflict: {m}"),
            PinError::Store(e) => write!(f, "binding store: {e}"),
        }
    }
}

impl std::error::Error for PinError {}

/// Record of which post-quantum key belongs to which subject (SPEC §5.3).
///
/// `pin` MUST be an atomic compare-and-set: of several concurrent calls for one
/// unpinned subject with different keys, exactly one succeeds and every other
/// returns [`PinError::Conflict`]. In a database that is a unique constraint on
/// the subject, not a read followed by a write.
pub trait BindingStore: Send + Sync {
    /// The binding pinned for `subject`, or `None`.
    fn get(&self, subject: &str) -> Result<Option<PinnedBinding>, StoreError>;

    /// Pin `(alg, kid)` for `subject` if it has no binding yet and return the
    /// binding. If it is already pinned to the same `(alg, kid)`, return the
    /// existing binding unchanged; if to a different key, [`PinError::Conflict`].
    fn pin(
        &self,
        subject: &str,
        alg: SigAlg,
        kid: &str,
        pub_multikey: Option<&str>,
    ) -> Result<PinnedBinding, PinError>;
}

/// A clock for [`InMemoryBindingStore`]: seconds since the Unix epoch.
pub type Clock = Box<dyn Fn() -> f64 + Send + Sync>;

/// A [`BindingStore`] held in process memory. Thread-safe; not persistent.
pub struct InMemoryBindingStore {
    clock: Clock,
    bindings: Mutex<BTreeMap<String, PinnedBinding>>,
}

impl fmt::Debug for InMemoryBindingStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryBindingStore")
            .field("bindings", &self.bindings())
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryBindingStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBindingStore {
    /// An empty store using the system clock.
    pub fn new() -> Self {
        Self::with_clock(Box::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64())
        }))
    }

    /// An empty store using `clock`.
    pub fn with_clock(clock: Clock) -> Self {
        Self {
            clock,
            bindings: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, PinnedBinding>> {
        // A panic while holding the lock cannot leave the map half-updated
        // (every update is a single insert), so a poisoned lock is still usable.
        self.bindings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every binding, sorted by subject.
    pub fn bindings(&self) -> Vec<PinnedBinding> {
        self.lock().values().cloned().collect()
    }
}

impl BindingStore for InMemoryBindingStore {
    fn get(&self, subject: &str) -> Result<Option<PinnedBinding>, StoreError> {
        Ok(self.lock().get(subject).cloned())
    }

    fn pin(
        &self,
        subject: &str,
        alg: SigAlg,
        kid: &str,
        pub_multikey: Option<&str>,
    ) -> Result<PinnedBinding, PinError> {
        let mut map = self.lock();
        if let Some(existing) = map.get(subject) {
            if existing.alg == alg && existing.kid == kid {
                return Ok(existing.clone());
            }
            return Err(PinError::Conflict(format!(
                "{subject} is already pinned to {} {}; refusing {alg} {kid}",
                existing.alg, existing.kid
            )));
        }
        let binding = PinnedBinding {
            subject: subject.to_string(),
            alg,
            kid: kid.to_string(),
            first_seen: (self.clock)(),
            pub_multikey: pub_multikey.map(str::to_string),
        };
        map.insert(subject.to_string(), binding.clone());
        Ok(binding)
    }
}

// ── Caller-supplied callables ────────────────────────────────────────────────

/// An error from a caller-supplied callable.
pub type CallbackError = Box<dyn std::error::Error + Send + Sync>;

/// Looks up a raw ML-DSA public key by `(alg, kid)`; `Ok(None)` when it has no
/// key for that `kid`. An `Err` is a `resolver-error`. A resolver that panics
/// is not caught: the panic unwinds out of verification.
pub type KeyResolver<'a> = dyn Fn(SigAlg, &str) -> Result<Option<Vec<u8>>, CallbackError> + 'a;

/// The object's canonical bytes for the post-quantum check (SPEC §4.2).
pub enum CanonicalSource<'a> {
    /// The bytes themselves.
    Bytes(&'a [u8]),
    /// A function called with the container with every `sig` removed (see
    /// [`strip_signatures`]) that returns the bytes. An `Err` is a
    /// `canonicalizer-error`. It is called only for a well-formed container
    /// under `auto` / `pq-required`.
    Function(&'a dyn Fn(&Value) -> Result<Vec<u8>, CallbackError>),
}

/// Why a [`Canonicalizer`] failed.
#[derive(Debug)]
pub enum CanonicalizeError {
    /// The content is outside the canonicalizer's domain (gives `malformed-binding`).
    NotCanonicalizable(String),
    /// The canonicalizer itself failed (gives `canonicalizer-error`).
    Failed(CallbackError),
}

impl fmt::Display for CanonicalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CanonicalizeError::NotCanonicalizable(m) => write!(f, "cannot be canonicalized: {m}"),
            CanonicalizeError::Failed(e) => write!(f, "canonicalizer failed: {e}"),
        }
    }
}

impl std::error::Error for CanonicalizeError {}

/// Turns a key-binding object into its canonical bytes. The default is
/// [`canonical_binding_bytes`].
pub type Canonicalizer<'a> = dyn Fn(&Value) -> Result<Vec<u8>, CanonicalizeError> + 'a;

fn default_canonicalize(value: &Value) -> Result<Vec<u8>, CanonicalizeError> {
    canonical_binding_bytes(value).map_err(|e| CanonicalizeError::NotCanonicalizable(e.to_string()))
}

// ── Building ─────────────────────────────────────────────────────────────────

/// The bytes a post-quantum key signs: `b"sm-signing/hybrid/v1\0" || canonical_bytes`.
pub fn hybrid_signing_input(canonical_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HYBRID_DOMAIN_PREFIX.len() + canonical_bytes.len());
    out.extend_from_slice(HYBRID_DOMAIN_PREFIX);
    out.extend_from_slice(canonical_bytes);
    out
}

fn require_hybrid_alg(alg: SigAlg) -> Result<SigAlg, Error> {
    if HYBRID_ALGS.contains(&alg) {
        Ok(alg)
    } else {
        Err(Error::UnsupportedAlgorithm(format!(
            "{alg} is not allowed in a {HYBRID_PROFILE} container (ML-DSA only)"
        )))
    }
}

/// One container entry without `sig`: `alg`, `kid` and, if `include_pub`, `pub`.
pub fn prepare_entry(alg: SigAlg, public_key: &[u8], include_pub: bool) -> Result<Value, Error> {
    let alg = require_hybrid_alg(alg)?;
    if public_key.len() != public_key_size(alg) {
        return Err(Error::Hybrid(format!(
            "{alg} public key must be {} bytes, got {}",
            public_key_size(alg),
            public_key.len()
        )));
    }
    let mut entry = Map::new();
    entry.insert("alg".into(), Value::from(alg.as_str()));
    entry.insert("kid".into(), Value::from(key_id(public_key)));
    if include_pub {
        entry.insert("pub".into(), Value::from(multikey_encode(alg, public_key)));
    }
    Ok(Value::Object(entry))
}

/// Signing step 1: the container with one entry per ML-DSA signer and no `sig`.
/// At most [`MAX_CONTAINER_ENTRIES`] signers, no key twice.
pub fn prepare_container(signers: &[&dyn Signer], include_pub: bool) -> Result<Value, Error> {
    let mut entries = Vec::with_capacity(signers.len());
    let mut kids: Vec<String> = Vec::new();
    for signer in signers {
        let public = signer.public_key_bytes();
        let entry = prepare_entry(signer.alg(), &public, include_pub)?;
        kids.push(key_id(&public));
        entries.push(entry);
    }
    if entries.is_empty() {
        return Err(Error::Hybrid(
            "a container needs at least one post-quantum signer".into(),
        ));
    }
    if entries.len() > MAX_CONTAINER_ENTRIES {
        return Err(Error::Hybrid(format!(
            "a container holds at most {MAX_CONTAINER_ENTRIES} entries"
        )));
    }
    let mut unique = kids.clone();
    unique.sort();
    unique.dedup();
    if unique.len() != kids.len() {
        return Err(Error::Hybrid("the same key appears more than once".into()));
    }
    let mut container = Map::new();
    container.insert("v".into(), Value::from(CONTAINER_VERSION));
    container.insert("signatures".into(), Value::Array(entries));
    Ok(Value::Object(container))
}

/// A container failed a structural check.
#[derive(Debug)]
struct Malformed {
    reason: Reason,
    message: String,
}

fn malformed(message: impl Into<String>) -> Malformed {
    Malformed {
        reason: Reason::MalformedContainer,
        message: message.into(),
    }
}

fn malformed_as(reason: Reason, message: impl Into<String>) -> Malformed {
    Malformed {
        reason,
        message: message.into(),
    }
}

/// Fails if `value` nests objects/arrays deeper than [`MAX_NESTING_DEPTH`] or
/// holds more than [`MAX_CONTAINER_NODES`] of them. Iterative.
fn check_nesting(value: &Value, what: &str) -> Result<(), Malformed> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 1)];
    let mut nodes: usize = 0;
    while let Some((item, depth)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match item {
            Value::Object(map) => Box::new(map.values()),
            Value::Array(items) => Box::new(items.iter()),
            _ => continue,
        };
        nodes += 1;
        if depth > MAX_NESTING_DEPTH {
            return Err(malformed(format!(
                "{what} is nested deeper than {MAX_NESTING_DEPTH} levels"
            )));
        }
        if nodes > MAX_CONTAINER_NODES {
            return Err(malformed(format!(
                "{what} holds more than {MAX_CONTAINER_NODES} objects and arrays"
            )));
        }
        for child in children {
            if child.is_object() || child.is_array() {
                stack.push((child, depth + 1));
            }
        }
    }
    Ok(())
}

/// Structural check shared by every function that reads a container: shape,
/// entry count, nesting. Decodes nothing.
fn container_entries(container: &Value) -> Result<Vec<&Map<String, Value>>, Malformed> {
    let Value::Object(map) = container else {
        return Err(malformed("container must be a JSON object"));
    };
    if map.get("v").and_then(json_integer) != Some(CONTAINER_VERSION) {
        return Err(malformed(format!(
            "container 'v' must be the integer {CONTAINER_VERSION}"
        )));
    }
    let entries = match map.get("signatures") {
        Some(Value::Array(items)) if !items.is_empty() => items,
        _ => {
            return Err(malformed(
                "container 'signatures' must be a non-empty array",
            ))
        }
    };
    if entries.len() > MAX_CONTAINER_ENTRIES {
        return Err(malformed(format!(
            "container holds {} entries; at most {MAX_CONTAINER_ENTRIES} are allowed",
            entries.len()
        )));
    }
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let Value::Object(entry) = entry else {
            return Err(malformed("every container entry must be a JSON object"));
        };
        out.push(entry);
    }
    check_nesting(container, "container")?;
    Ok(out)
}

fn strip(container: &Value) -> Value {
    let mut stripped = container.clone();
    if let Some(Value::Array(entries)) = stripped.get_mut("signatures") {
        for entry in entries.iter_mut() {
            if let Value::Object(map) = entry {
                map.remove("sig");
            }
        }
    }
    stripped
}

/// A copy of `container` with the `sig` member removed from every entry.
///
/// Verifiers need this to rebuild the post-quantum signing input. Fails
/// ([`Error::Hybrid`]) if `container` is not a v1 container, which includes more
/// than [`MAX_CONTAINER_ENTRIES`] entries and nesting deeper than
/// [`MAX_NESTING_DEPTH`].
pub fn strip_signatures(container: &Value) -> Result<Value, Error> {
    container_entries(container)
        .map_err(|m| Error::Hybrid(format!("malformed container: {}", m.message)))?;
    Ok(strip(container))
}

/// Signing step 3: a copy of `container` with every entry's `sig` filled in.
///
/// `canonical_bytes` is the object's canonical bytes with `container` embedded
/// and without the classical signature field. Each entry is signed by the
/// signer whose `(alg, kid)` matches.
pub fn complete_container(
    container: &Value,
    signers: &[&dyn Signer],
    canonical_bytes: &[u8],
) -> Result<Value, Error> {
    let mut by_kid: Vec<((SigAlg, String), &dyn Signer)> = Vec::new();
    for signer in signers {
        let alg = require_hybrid_alg(signer.alg())?;
        by_kid.push(((alg, key_id(&signer.public_key_bytes())), *signer));
    }
    let message = hybrid_signing_input(canonical_bytes);
    container_entries(container)
        .map_err(|m| Error::Hybrid(format!("malformed container: {}", m.message)))?;
    let mut completed = container.clone();
    if let Some(Value::Array(entries)) = completed.get_mut("signatures") {
        for entry in entries.iter_mut() {
            let Value::Object(map) = entry else {
                return Err(Error::Hybrid("container entry is not an object".into()));
            };
            if map.contains_key("sig") {
                return Err(Error::Hybrid("container entry is already signed".into()));
            }
            let alg = map
                .get("alg")
                .and_then(Value::as_str)
                .and_then(SigAlg::parse);
            let kid = map.get("kid").and_then(Value::as_str);
            let signer = by_kid
                .iter()
                .find(|((a, k), _)| Some(*a) == alg && Some(k.as_str()) == kid)
                .map(|(_, s)| *s)
                .ok_or_else(|| Error::Hybrid("no signer for a container entry".into()))?;
            let signature = signer.sign(&message)?;
            map.insert("sig".into(), Value::from(b64encode(&signature)));
        }
    }
    Ok(completed)
}

// ── Verification ─────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct Entry {
    alg: SigAlg,
    kid: String,
    sig: Vec<u8>,
    key: Option<Vec<u8>>,
}

#[derive(Debug)]
struct Checked {
    entry: Entry,
    result: EntryResult,
    /// The signature verified under `key` (whether or not the policy trusts it).
    signature_ok: bool,
    key: Option<Vec<u8>>,
}

fn parse_alg(value: Option<&Value>) -> Result<SigAlg, Malformed> {
    let Some(Value::String(text)) = value else {
        return Err(malformed("entry 'alg' must be a string"));
    };
    match SigAlg::parse(text) {
        None => Err(malformed_as(
            Reason::UnknownAlg,
            format!("unknown alg {}", short(text)),
        )),
        Some(alg) if !HYBRID_ALGS.contains(&alg) => Err(malformed_as(
            Reason::UnknownAlg,
            format!("alg {} is not allowed in a v1 container", short(text)),
        )),
        Some(alg) => Ok(alg),
    }
}

fn parse_kid(value: Option<&Value>) -> Result<String, Malformed> {
    match value {
        Some(Value::String(text)) if is_kid(text) => Ok(text.clone()),
        _ => Err(malformed(
            "entry 'kid' must be 'sha256:' followed by 64 lowercase hex digits",
        )),
    }
}

/// Decode a `pub` member and check it names `alg`. Length checked first.
fn parse_pub(value: Option<&Value>, alg: SigAlg) -> Result<Vec<u8>, Malformed> {
    let Some(Value::String(text)) = value else {
        return Err(malformed("'pub' must be a multibase string"));
    };
    parse_pub_text(text, alg)
}

fn parse_pub_text(text: &str, alg: SigAlg) -> Result<Vec<u8>, Malformed> {
    if chars_exceed(text, MAX_PUB_CHARS) {
        return Err(malformed(format!(
            "'pub' is longer than {MAX_PUB_CHARS} characters"
        )));
    }
    let (pub_alg, key) = multikey_decode_bounded(text, Some(MAX_PUB_CHARS)).map_err(|_| {
        malformed("'pub' is not the canonical multibase(base58btc) of multicodec || public key")
    })?;
    if pub_alg != alg {
        return Err(malformed(format!(
            "'pub' holds a {pub_alg} key but 'alg' is {alg}"
        )));
    }
    Ok(key)
}

fn parse_container(container: &Value) -> Result<Vec<Entry>, Malformed> {
    let mut entries: Vec<Entry> = Vec::new();
    for raw in container_entries(container)? {
        let alg = parse_alg(raw.get("alg"))?;
        let kid = parse_kid(raw.get("kid"))?;
        let Some(sig) = raw.get("sig") else {
            return Err(malformed("entry has no 'sig'"));
        };
        let Value::String(sig) = sig else {
            return Err(malformed("entry 'sig' must be a base64 string"));
        };
        let sig = b64decode_strict(sig, MAX_SIG_CHARS)
            .map_err(|why| malformed(format!("entry 'sig' {why}")))?;
        let key = if raw.contains_key("pub") {
            Some(parse_pub(raw.get("pub"), alg)?)
        } else {
            None
        };
        if entries.iter().any(|e| e.alg == alg && e.kid == kid) {
            return Err(malformed("the same key appears more than once"));
        }
        entries.push(Entry { alg, kid, sig, key });
    }
    Ok(entries)
}

/// The Ed25519 key of a canonical Ed25519 `did:key`; malformed otherwise.
fn parse_subject(subject: &str) -> Result<Vec<u8>, Malformed> {
    if chars_exceed(subject, MAX_SUBJECT_CHARS) {
        return Err(malformed(format!(
            "'subject' is longer than {MAX_SUBJECT_CHARS} characters"
        )));
    }
    let (alg, key) = parse_did_key_bounded(subject, Some(MAX_SUBJECT_CHARS))
        .map_err(|_| malformed("'subject' is not a did:key in canonical form"))?;
    if alg != SigAlg::Ed25519 {
        return Err(malformed("'subject' must be an Ed25519 did:key"));
    }
    if let Some(problem) = crate::base::ed25519_key_problem(&key) {
        return Err(malformed(format!(
            "'subject' is not a usable Ed25519 key: {problem}"
        )));
    }
    Ok(key)
}

/// The raw key recorded in a pin, if it recorded one matching its own `alg` and `kid`.
fn pinned_key(pinned: &PinnedBinding) -> Option<Vec<u8>> {
    let text = pinned.pub_multikey.as_deref()?;
    let key = parse_pub_text(text, pinned.alg).ok()?;
    (key_id(&key) == pinned.kid).then_some(key)
}

fn check_entry(
    entry: &Entry,
    message: &[u8],
    resolver: Option<&KeyResolver<'_>>,
    pinned: Option<&PinnedBinding>,
    strict: bool,
    trust_inline_pub: bool,
) -> Checked {
    let mut source: Option<KeySource> = None;
    let mut key: Option<Vec<u8>> = None;
    let done = |status: PqStatus,
                reason: Reason,
                detail: String,
                signature_ok: bool,
                source: Option<KeySource>,
                key: Option<Vec<u8>>| Checked {
        entry: entry.clone(),
        result: EntryResult {
            alg: entry.alg.as_str().to_string(),
            kid: entry.kid.clone(),
            status,
            reason,
            detail,
            key_source: source,
        },
        signature_ok,
        key,
    };

    // 1. Find the key. The verifier's resolver is always asked and its answer wins.
    if let Some(resolver) = resolver {
        match resolver(entry.alg, &entry.kid) {
            Err(e) => {
                return done(
                    PqStatus::Failed,
                    Reason::ResolverError,
                    format!("key resolver failed: {}", short(&e.to_string())),
                    false,
                    source,
                    key,
                )
            }
            Ok(Some(resolved)) => {
                source = Some(KeySource::Resolver);
                let mismatch = key_id(&resolved) != entry.kid;
                let conflict = entry.key.as_ref().is_some_and(|k| *k != resolved);
                key = Some(resolved);
                if mismatch {
                    return done(
                        PqStatus::Failed,
                        Reason::KidMismatch,
                        "'kid' is not the SHA-256 of the resolver's key".into(),
                        false,
                        source,
                        key,
                    );
                }
                if conflict {
                    return done(
                        PqStatus::Failed,
                        Reason::KeyConflict,
                        "'pub' is not the key the resolver returned".into(),
                        false,
                        source,
                        key,
                    );
                }
            }
            Ok(None) => {}
        }
    }
    let pin_match = pinned.is_some_and(|p| p.alg == entry.alg && p.kid == entry.kid);
    if key.is_none() {
        if let Some(inline) = &entry.key {
            key = Some(inline.clone());
            source = Some(KeySource::Inline);
            if key_id(inline) != entry.kid {
                return done(
                    PqStatus::Failed,
                    Reason::KidMismatch,
                    "'kid' is not the SHA-256 of the public key".into(),
                    false,
                    source,
                    key,
                );
            }
            if pin_match {
                source = Some(KeySource::Pinned); // same kid as the pin, so it is the pinned key
            }
        }
    }
    if key.is_none() && pin_match {
        if let Some(p) = pinned {
            key = pinned_key(p);
            if key.is_some() {
                source = Some(KeySource::Pinned);
            }
        }
    }
    let Some(found) = key.clone() else {
        return done(
            PqStatus::NotChecked,
            Reason::KeyUnavailable,
            "no public key: none resolved, no 'pub', none recorded in a pin".into(),
            false,
            source,
            key,
        );
    };

    // 2. Checks that need no cryptography.
    if found.len() != public_key_size(entry.alg) {
        return done(
            PqStatus::Failed,
            Reason::BadSignature,
            format!("public key is not a {} key", entry.alg),
            false,
            source,
            key,
        );
    }
    if entry.sig.len() != signature_size(entry.alg) {
        return done(
            PqStatus::Failed,
            Reason::BadSignature,
            format!("signature is not {} bytes", signature_size(entry.alg)),
            false,
            source,
            key,
        );
    }

    // 3. The signature.
    let verifier = match crate::verifier_for_key(entry.alg, &found) {
        Ok(v) => v,
        Err(Error::BackendNotInstalled(m)) => {
            return done(
                PqStatus::NotChecked,
                Reason::BackendUnavailable,
                m,
                false,
                source,
                key,
            )
        }
        Err(_) => {
            return done(
                PqStatus::Failed,
                Reason::BadSignature,
                format!("public key is not a valid {} key", entry.alg),
                false,
                source,
                key,
            )
        }
    };
    if !verifier.verify(message, &entry.sig) {
        return done(
            PqStatus::Failed,
            Reason::BadSignature,
            format!("{} signature does not verify", entry.alg),
            false,
            source,
            key,
        );
    }

    // 4. Does the policy trust the key the signature verified under?
    if strict && source == Some(KeySource::Inline) && !trust_inline_pub {
        return done(
            PqStatus::NotChecked,
            Reason::KeyUntrusted,
            format!(
                "{} signature verifies, but only under the object's own 'pub': \
                 no resolver or pinned binding vouches for that key",
                entry.alg
            ),
            true,
            source,
            key,
        );
    }
    let from = source.map_or("none", KeySource::as_str);
    done(
        PqStatus::Verified,
        Reason::Verified,
        format!("{} signature verified (key from {from})", entry.alg),
        true,
        source,
        key,
    )
}

/// Orders the ML-DSA suites 44 < 65 < 87.
fn strength(alg: SigAlg) -> usize {
    public_key_size(alg)
}

/// A key the object carries outside the container: a key binding's own `pub`.
struct InlineKey {
    alg: SigAlg,
    kid: String,
    key: Vec<u8>,
}

struct Decision<'a> {
    policy: Policy,
    classical_ok: bool,
    present: bool,
    strict: bool,
    pinned: Option<PinnedBinding>,
    subject: Option<&'a str>,
    classical_note: Option<&'a str>,
}

impl Decision<'_> {
    fn finish(
        &self,
        status: PqStatus,
        reason: Reason,
        why: &str,
        entries: Vec<EntryResult>,
        binding: Option<PinnedBinding>,
        key_source: Option<KeySource>,
    ) -> HybridResult {
        let pq_allows = if self.strict {
            status == PqStatus::Verified
        } else {
            status != PqStatus::Failed
        };
        let accepted = self.classical_ok && pq_allows;
        let policy = self.policy;
        let detail = if accepted {
            format!("accepted under '{policy}': {why}")
        } else if !self.classical_ok {
            let note = self
                .classical_note
                .unwrap_or("classical signature did not verify");
            format!("rejected: {note}; post-quantum: {why}")
        } else if self.pinned.is_some() && policy == Policy::Auto && status == PqStatus::NotChecked
        {
            format!(
                "rejected under '{policy}': {} has a pinned post-quantum key, so a verified \
                 signature from that key is required; {why}",
                self.subject.unwrap_or_default()
            )
        } else {
            format!("rejected under '{policy}': {why}")
        };
        HybridResult {
            accepted,
            policy,
            classical_ok: self.classical_ok,
            pq_present: self.present,
            pq_status: status,
            reason,
            detail,
            entries,
            binding,
            key_source,
            pin_required: self.pinned.is_some(),
        }
    }
}

#[allow(clippy::too_many_arguments)] // mirrors the reference's keyword arguments one to one
fn decide(
    container: Option<&Value>,
    canonical: Option<CanonicalSource<'_>>,
    classical_ok: bool,
    policy: Policy,
    resolver: Option<&KeyResolver<'_>>,
    binding_store: Option<&dyn BindingStore>,
    subject: Option<&str>,
    trust_inline_pub: bool,
    pin_new: bool,
    inline_key: Option<&InlineKey>,
    classical_note: Option<&str>,
) -> Result<HybridResult, Error> {
    let pinned = match (binding_store, subject) {
        (Some(store), Some(subject)) => store.get(subject).map_err(Error::Store)?,
        _ => None,
    };
    // A pin is a commitment: for a pinned subject `auto` is as strict as `pq-required`.
    let strict = policy == Policy::PqRequired || pinned.is_some();
    let d = Decision {
        policy,
        classical_ok,
        present: container.is_some(),
        strict,
        pinned,
        subject,
        classical_note,
    };

    let Some(container) = container else {
        return Ok(d.finish(
            PqStatus::NotChecked,
            Reason::NoContainer,
            "the object carries no post-quantum container",
            Vec::new(),
            None,
            None,
        ));
    };

    let mut entries = match parse_container(container) {
        Ok(entries) => entries,
        Err(m) => {
            return Ok(d.finish(
                PqStatus::Failed,
                m.reason,
                &m.message,
                Vec::new(),
                None,
                None,
            ))
        }
    };
    if let Some(inline) = inline_key {
        for entry in entries.iter_mut() {
            if entry.key.is_none() && entry.alg == inline.alg && entry.kid == inline.kid {
                entry.key = Some(inline.key.clone());
            }
        }
    }

    let message = match canonical {
        None => {
            return Err(Error::Usage(
                "canonical bytes are required to check a container".into(),
            ))
        }
        Some(CanonicalSource::Bytes(bytes)) => hybrid_signing_input(bytes),
        Some(CanonicalSource::Function(function)) => {
            // parse_container established that the container is well formed.
            let stripped = strip(container);
            match function(&stripped) {
                Ok(bytes) => hybrid_signing_input(&bytes),
                Err(e) => {
                    return Ok(d.finish(
                        PqStatus::Failed,
                        Reason::CanonicalizerError,
                        &format!(
                            "the canonical-bytes function failed: {}",
                            short(&e.to_string())
                        ),
                        Vec::new(),
                        None,
                        None,
                    ))
                }
            }
        }
    };

    let checked: Vec<Checked> = entries
        .iter()
        .map(|entry| {
            check_entry(
                entry,
                &message,
                resolver,
                d.pinned.as_ref(),
                strict,
                trust_inline_pub,
            )
        })
        .collect();
    let results: Vec<EntryResult> = checked.iter().map(|c| c.result.clone()).collect();

    if let Some(failed) = checked.iter().find(|c| c.result.status == PqStatus::Failed) {
        let r = &failed.result;
        return Ok(d.finish(
            PqStatus::Failed,
            r.reason,
            &r.detail,
            results.clone(),
            None,
            r.key_source,
        ));
    }

    // A failure in an earlier branch returned already, so `checked` is non-empty
    // (a parsed container has at least one entry).
    let Some(first) = results.first().cloned() else {
        return Ok(d.finish(
            PqStatus::Failed,
            Reason::MalformedContainer,
            "container has no entries",
            results,
            None,
            None,
        ));
    };

    if let Some(pinned) = d.pinned.clone() {
        if let Some(c) = checked
            .iter()
            .find(|c| c.signature_ok && c.entry.alg == pinned.alg && c.entry.kid == pinned.kid)
        {
            let why = format!(
                "{}; it is the key pinned for {}",
                c.result.detail,
                subject.unwrap_or_default()
            );
            return Ok(d.finish(
                PqStatus::Verified,
                Reason::Verified,
                &why,
                results.clone(),
                Some(pinned.clone()),
                c.result.key_source,
            ));
        }
        if checked.iter().any(|c| c.signature_ok) {
            let why = format!(
                "{} is pinned to {} {}; no verified signature is from that key",
                subject.unwrap_or_default(),
                pinned.alg,
                pinned.kid
            );
            return Ok(d.finish(
                PqStatus::Failed,
                Reason::BindingMismatch,
                &why,
                results,
                None,
                None,
            ));
        }
        return Ok(d.finish(
            PqStatus::NotChecked,
            first.reason,
            &first.detail,
            results.clone(),
            None,
            first.key_source,
        ));
    }

    let verified: Vec<&Checked> = checked
        .iter()
        .filter(|c| c.result.status == PqStatus::Verified)
        .collect();
    let Some(&first_verified) = verified.first() else {
        return Ok(d.finish(
            PqStatus::NotChecked,
            first.reason,
            &first.detail,
            results.clone(),
            None,
            first.key_source,
        ));
    };

    // The decision rests on a key the verifier vouches for, if there is one.
    let mut basis: &Checked = verified
        .iter()
        .copied()
        .find(|c| c.result.key_source != Some(KeySource::Inline))
        .unwrap_or(first_verified);
    let mut binding: Option<PinnedBinding> = None;
    if let (true, Some(store), Some(subject), true, true) = (
        pin_new,
        binding_store,
        subject,
        classical_ok,
        verified.len() == checked.len(),
    ) {
        // Everything verified: enrol. The verifier, not the signer's array
        // order, chooses which key: the strongest suite, then the first such entry.
        let mut choice = first_verified;
        for c in &verified {
            if strength(c.entry.alg) > strength(choice.entry.alg) {
                choice = c;
            }
        }
        let Some(choice_key) = choice.key.as_ref() else {
            // A verified entry always has a key; refuse rather than pin nothing.
            return Ok(d.finish(
                PqStatus::Failed,
                Reason::KeyUnavailable,
                "verified entry has no key",
                results,
                None,
                None,
            ));
        };
        let pub_text = multikey_encode(choice.entry.alg, choice_key);
        let pinned = match store.pin(
            subject,
            choice.entry.alg,
            &choice.entry.kid,
            Some(&pub_text),
        ) {
            Ok(b) => b,
            Err(PinError::Conflict(m)) => {
                // Another verification pinned a different key first.
                return Ok(d.finish(
                    PqStatus::Failed,
                    Reason::BindingMismatch,
                    &m,
                    results,
                    None,
                    None,
                ));
            }
            Err(PinError::Store(e)) => return Err(Error::Store(e)),
        };
        if pinned.alg != choice.entry.alg || pinned.kid != choice.entry.kid {
            let why = format!(
                "{subject} is pinned to {} {}; no verified signature is from that key",
                pinned.alg, pinned.kid
            );
            return Ok(d.finish(
                PqStatus::Failed,
                Reason::BindingMismatch,
                &why,
                results,
                None,
                None,
            ));
        }
        binding = Some(pinned);
        basis = choice;
    }
    Ok(d.finish(
        PqStatus::Verified,
        Reason::Verified,
        &basis.result.detail,
        results,
        binding,
        basis.result.key_source,
    ))
}

/// Options for [`verify_hybrid`]: the reference's keyword arguments.
#[derive(Clone, Copy)]
pub struct VerifyOptions<'a> {
    /// The outcome of the classical signature check, made by the caller.
    pub classical_ok: bool,
    /// The policy (default [`Policy::Auto`]).
    pub policy: Policy,
    /// The verifier's own key resolver.
    pub resolver: Option<&'a KeyResolver<'a>>,
    /// A binding store; requires `subject`.
    pub binding_store: Option<&'a dyn BindingStore>,
    /// The classical identity that signed the object (a canonical Ed25519 `did:key`).
    pub subject: Option<&'a str>,
    /// Count a key from the object's own `pub` under `pq-required` (trust on first use).
    pub trust_inline_pub: bool,
    /// Pin the subject's key if it has none yet and everything verified.
    pub pin_new: bool,
}

impl<'a> VerifyOptions<'a> {
    /// Options with the given classical outcome and every other field at its default.
    pub fn new(classical_ok: bool) -> Self {
        Self {
            classical_ok,
            policy: Policy::Auto,
            resolver: None,
            binding_store: None,
            subject: None,
            trust_inline_pub: false,
            pin_new: false,
        }
    }
}

/// Decide what an object's hybrid container establishes, under `opts.policy`
/// (SPEC §4.3, §5.3).
///
/// `container` is the value at the object's extension point, or `None` (a JSON
/// `null` counts as `None`). `canonical` is the object's canonical bytes without
/// the classical signature field and with every `sig` absent, or a function
/// producing them from the stripped container; it may be `None` only when there
/// is no container or the policy is `classical`.
///
/// Returns `Err` only for caller mistakes (a binding store without a subject,
/// no canonical bytes for a container that needs them) and for a failing
/// binding store. Never panics and never errors on hostile object data.
pub fn verify_hybrid(
    container: Option<&Value>,
    canonical: Option<CanonicalSource<'_>>,
    opts: &VerifyOptions<'_>,
) -> Result<HybridResult, Error> {
    let container = container.filter(|c| !c.is_null());
    if opts.binding_store.is_some() && opts.subject.is_none() {
        return Err(Error::Usage(
            "binding_store needs subject: the classical identity the key is bound to".into(),
        ));
    }
    let policy = opts.policy;
    let classical_ok = opts.classical_ok;
    if policy == Policy::Classical {
        return Ok(HybridResult {
            accepted: classical_ok,
            policy,
            classical_ok,
            pq_present: container.is_some(),
            pq_status: PqStatus::NotChecked,
            reason: Reason::PolicyClassical,
            detail: if classical_ok {
                "accepted under 'classical': policy 'classical' ignores the container".into()
            } else {
                "rejected: classical signature did not verify; post-quantum: policy \
                 'classical' ignores the container"
                    .into()
            },
            entries: Vec::new(),
            binding: None,
            key_source: None,
            pin_required: false,
        });
    }
    if opts.binding_store.is_some() {
        // `subject` usually comes from the object, so a bad one is a rejection.
        if let Err(m) = parse_subject(opts.subject.unwrap_or_default()) {
            return Ok(HybridResult {
                accepted: false,
                policy,
                classical_ok,
                pq_present: container.is_some(),
                pq_status: PqStatus::Failed,
                reason: Reason::InvalidSubject,
                detail: format!(
                    "rejected under '{policy}': a binding store needs a canonical Ed25519 \
                     did:key: {}",
                    m.message
                ),
                entries: Vec::new(),
                binding: None,
                key_source: None,
                pin_required: false,
            });
        }
    }
    decide(
        container,
        canonical,
        classical_ok,
        policy,
        opts.resolver,
        opts.binding_store,
        if opts.binding_store.is_some() {
            opts.subject
        } else {
            None
        },
        opts.trust_inline_pub,
        opts.pin_new,
        None,
        None,
    )
}

// ── Key binding ──────────────────────────────────────────────────────────────

/// Build a `sm-signing/key-binding/v1` object signed by both keys (SPEC §5.2).
///
/// The ML-DSA key signs `hybrid_signing_input(canonicalize(object without
/// "signature", entries without "sig"))`; the Ed25519 key then signs
/// `canonicalize(object without "signature")`. `issued_at` defaults to now
/// (UTC); `canonicalize` defaults to [`canonical_binding_bytes`].
pub fn build_key_binding(
    classical_signer: &dyn Signer,
    pq_signer: &dyn Signer,
    issued_at: Option<&str>,
    canonicalize: Option<&Canonicalizer<'_>>,
) -> Result<Value, Error> {
    if classical_signer.alg() != SigAlg::Ed25519 {
        return Err(Error::Hybrid(
            "the classical signer of a key binding must be Ed25519".into(),
        ));
    }
    let alg = require_hybrid_alg(pq_signer.alg())?;
    let issued_at = match issued_at {
        None => now_issued_at(),
        Some(text) if valid_issued_at(text) => text.to_string(),
        Some(_) => {
            return Err(Error::Hybrid(
                "issued_at must be UTC in the form YYYY-MM-DDTHH:MM:SSZ".into(),
            ))
        }
    };
    let canon = |value: &Value| -> Result<Vec<u8>, Error> {
        let result = match canonicalize {
            Some(f) => f(value),
            None => default_canonicalize(value),
        };
        result.map_err(|e| match e {
            CanonicalizeError::NotCanonicalizable(m) => Error::Invalid(m),
            CanonicalizeError::Failed(e) => Error::Hybrid(format!("canonicalizer failed: {e}")),
        })
    };
    let pq_public = pq_signer.public_key_bytes();
    let mut binding = Map::new();
    binding.insert("type".into(), Value::from(KEY_BINDING_TYPE));
    binding.insert(
        "subject".into(),
        Value::from(did_key(
            SigAlg::Ed25519,
            &classical_signer.public_key_bytes(),
        )),
    );
    binding.insert("alg".into(), Value::from(alg.as_str()));
    binding.insert("kid".into(), Value::from(key_id(&pq_public)));
    binding.insert("pub".into(), Value::from(multikey_encode(alg, &pq_public)));
    binding.insert("issued_at".into(), Value::from(issued_at));
    let prepared = prepare_container(&[pq_signer], false)?;
    binding.insert(BINDING_CONTAINER_MEMBER.into(), prepared.clone());
    let pq_input = canon(&Value::Object(binding.clone()))?;
    let completed = complete_container(&prepared, &[pq_signer], &pq_input)?;
    binding.insert(BINDING_CONTAINER_MEMBER.into(), completed);
    let classical_input = canon(&Value::Object(binding.clone()))?;
    let signature = classical_signer.sign(&classical_input)?;
    binding.insert(
        BINDING_SIGNATURE_MEMBER.into(),
        Value::from(b64encode(&signature)),
    );
    Ok(Value::Object(binding))
}

struct ParsedBinding<'a> {
    subject: String,
    classical_key: Vec<u8>,
    inline: InlineKey,
    container: &'a Value,
    signature: Vec<u8>,
    unsigned: Map<String, Value>,
}

fn parse_binding(binding: &Value) -> Result<ParsedBinding<'_>, Malformed> {
    let Value::Object(map) = binding else {
        return Err(malformed_as(
            Reason::MalformedBinding,
            "key binding must be a JSON object",
        ));
    };
    parse_binding_members(map).map_err(|mut m| {
        if m.reason == Reason::MalformedContainer {
            m.reason = Reason::MalformedBinding;
        }
        m
    })
}

fn parse_binding_members(map: &Map<String, Value>) -> Result<ParsedBinding<'_>, Malformed> {
    if map.get("type").and_then(Value::as_str) != Some(KEY_BINDING_TYPE) {
        return Err(malformed(format!("'type' must be {KEY_BINDING_TYPE:?}")));
    }
    if let Some(name) = map.keys().find(|k| !BINDING_MEMBERS.contains(&k.as_str())) {
        return Err(malformed(format!(
            "a v1 key binding has no member {}",
            short(name)
        )));
    }
    let Some(Value::String(subject)) = map.get("subject") else {
        return Err(malformed("'subject' must be a did:key string"));
    };
    let classical_key = parse_subject(subject)?;
    let alg = parse_alg(map.get("alg"))?;
    let kid = parse_kid(map.get("kid"))?;
    let pq_key = parse_pub(map.get("pub"), alg)?;
    if key_id(&pq_key) != kid {
        return Err(malformed_as(
            Reason::KidMismatch,
            "'kid' is not the SHA-256 of the key in 'pub'",
        ));
    }
    if !map
        .get("issued_at")
        .and_then(Value::as_str)
        .is_some_and(valid_issued_at)
    {
        return Err(malformed(
            "'issued_at' must be UTC in the form YYYY-MM-DDTHH:MM:SSZ",
        ));
    }
    let Some(container) = map.get(BINDING_CONTAINER_MEMBER) else {
        return Err(malformed("container must be a JSON object"));
    };
    let entries = container_entries(container)?;
    let single = match entries.as_slice() {
        [only] => {
            only.get("alg").and_then(Value::as_str) == Some(alg.as_str())
                && only.get("kid").and_then(Value::as_str) == Some(kid.as_str())
        }
        _ => false,
    };
    if !single {
        return Err(malformed(format!(
            "'{BINDING_CONTAINER_MEMBER}' must hold exactly one entry, for the bound key"
        )));
    }
    let Some(Value::String(signature)) = map.get(BINDING_SIGNATURE_MEMBER) else {
        return Err(malformed(format!(
            "'{BINDING_SIGNATURE_MEMBER}' must be a base64 string"
        )));
    };
    let signature = b64decode_strict(signature, ED25519_SIGNATURE_CHARS)
        .map_err(|why| malformed(format!("'{BINDING_SIGNATURE_MEMBER}' {why}")))?;
    if signature.len() != ED25519_SIGNATURE_SIZE {
        return Err(malformed(format!(
            "'{BINDING_SIGNATURE_MEMBER}' is not an Ed25519 signature"
        )));
    }
    let mut unsigned = map.clone();
    unsigned.remove(BINDING_SIGNATURE_MEMBER);
    Ok(ParsedBinding {
        subject: subject.clone(),
        classical_key,
        inline: InlineKey {
            alg,
            kid,
            key: pq_key,
        },
        container,
        signature,
        unsigned,
    })
}

/// Options for [`verify_key_binding`].
#[derive(Clone, Copy, Default)]
pub struct KeyBindingOptions<'a> {
    /// The canonicalizer both sides use; `None` for [`canonical_binding_bytes`].
    pub canonicalize: Option<&'a Canonicalizer<'a>>,
    /// A binding store to check the binding against (and enrol into, with `pin_new`).
    pub binding_store: Option<&'a dyn BindingStore>,
    /// Enrol the binding if its subject has no pin yet.
    pub pin_new: bool,
}

/// Verify a `sm-signing/key-binding/v1` object (SPEC §5.2). Both signatures
/// must verify; always fail closed (policy `pq-required`).
///
/// Never errors on a bad object or a failing canonicalizer; only a failing
/// binding store is an `Err`.
pub fn verify_key_binding(
    binding: &Value,
    opts: &KeyBindingOptions<'_>,
) -> Result<HybridResult, Error> {
    let rejected = |reason: Reason, why: String| HybridResult {
        accepted: false,
        policy: Policy::PqRequired,
        classical_ok: false,
        pq_present: binding
            .as_object()
            .is_some_and(|m| m.contains_key(BINDING_CONTAINER_MEMBER)),
        pq_status: PqStatus::Failed,
        reason,
        detail: format!("rejected: {why}"),
        entries: Vec::new(),
        binding: None,
        key_source: None,
        pin_required: false,
    };

    let parsed = match parse_binding(binding) {
        Ok(p) => p,
        Err(m) => {
            return Ok(rejected(
                m.reason,
                format!("malformed key binding: {}", m.message),
            ))
        }
    };

    let mut pq_unsigned = parsed.unsigned.clone();
    pq_unsigned.insert(BINDING_CONTAINER_MEMBER.into(), strip(parsed.container));
    let canon = |value: Value| match opts.canonicalize {
        Some(f) => f(&value),
        None => default_canonicalize(&value),
    };
    let inputs = canon(Value::Object(parsed.unsigned.clone()))
        .and_then(|classical| canon(Value::Object(pq_unsigned)).map(|pq| (classical, pq)));
    let (classical_input, pq_input) = match inputs {
        Ok(pair) => pair,
        Err(CanonicalizeError::NotCanonicalizable(m)) => {
            return Ok(rejected(
                Reason::MalformedBinding,
                format!(
                    "malformed key binding: cannot be canonicalized: {}",
                    short(&m)
                ),
            ))
        }
        Err(CanonicalizeError::Failed(e)) => {
            return Ok(rejected(
                Reason::CanonicalizerError,
                format!("the canonicalizer failed: {}", short(&e.to_string())),
            ))
        }
    };

    let (classical_ok, note) = match crate::verifier_for_key(SigAlg::Ed25519, &parsed.classical_key)
    {
        Ok(v) => (v.verify(&classical_input, &parsed.signature), None),
        Err(Error::BackendNotInstalled(_)) => (
            false,
            Some(
                "the Ed25519 backend is not installed, so the classical signature could not be \
                 checked",
            ),
        ),
        Err(_) => (false, Some("the subject is not a usable Ed25519 key")),
    };

    decide(
        Some(parsed.container),
        Some(CanonicalSource::Bytes(&pq_input)),
        classical_ok,
        Policy::PqRequired,
        None,
        opts.binding_store,
        Some(&parsed.subject),
        true, // a key binding is the statement that introduces the key
        opts.pin_new,
        Some(&parsed.inline),
        note,
    )
}

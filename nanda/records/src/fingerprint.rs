//! Canonical JSON and the content fingerprints built on it (`records.py`'s `canonical_json` and
//! `fingerprint`).

use sha2::{Digest, Sha256};

use crate::pyjson::{Value, write_canonical};

/// `value` as `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// `"sha256:"` and the hex SHA-256 of `value`'s canonical JSON in UTF-8.
pub fn fingerprint(value: &Value) -> String {
    let digest = Sha256::digest(canonical_json(value).as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::{canonical_json, fingerprint};
    use crate::pyjson::parse;

    #[test]
    fn fingerprints_the_canonical_bytes() {
        let value = parse(r#"{"b": 1, "a": [1.0, 1e-05, "é"]}"#).expect("valid");
        assert_eq!(canonical_json(&value), r#"{"a":[1.0,1e-05,"é"],"b":1}"#);
        // Recorded from the harness: fingerprint({"a": 1}).
        let one = parse(r#"{"a": 1}"#).expect("valid");
        assert_eq!(
            fingerprint(&one),
            "sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
        );
    }
}

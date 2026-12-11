//! Optional resource ownership namespace for control planes sharing a daemon.
//! Names are encoded to keep prefixes disjoint even when one namespace prefixes another.

use crate::{Result, RuntimeError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DockerResourceNamespace(String);

impl DockerResourceNamespace {
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || value.starts_with('-')
            || value.ends_with('-')
        {
            return Err(RuntimeError::InvalidSpec(
                "Docker resource namespace must be 1..32 lowercase letters, digits or internal hyphens".into(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(super) fn prefix(namespace: Option<&DockerResourceNamespace>, kind: &str) -> String {
    match namespace {
        None => format!("nasiko-{kind}-"),
        Some(namespace) => {
            let encoded: String = namespace.0.bytes().map(|b| format!("{b:02x}")).collect();
            format!("nasiko-ns-{encoded}-{kind}-")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_ambiguous_or_injectable_namespaces() {
        for value in [
            "",
            "-town",
            "town-",
            "Town",
            "town/1",
            "town.*",
            "town\n",
            "town:1",
            &"a".repeat(33),
        ] {
            assert!(DockerResourceNamespace::new(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn prefixes_cannot_overlap_legacy_or_other_namespaces() {
        let scopes: Vec<_> = [
            "a",
            "ab",
            "a-agent-b",
            "agent",
            "test-town-1",
            "test-town-2",
        ]
        .map(|s| DockerResourceNamespace::new(s).unwrap())
        .into();
        for kind in ["agent", "sbx", "batch"] {
            let mut prefixes = vec![prefix(None, kind)];
            prefixes.extend(scopes.iter().map(|s| prefix(Some(s), kind)));
            for (i, a) in prefixes.iter().enumerate() {
                for (j, b) in prefixes.iter().enumerate() {
                    if i != j {
                        assert!(!a.starts_with(b), "{a} overlaps {b}");
                    }
                }
            }
        }
        assert_eq!(prefix(None, "agent"), "nasiko-agent-");
    }
}

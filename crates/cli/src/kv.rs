//! A minimal, dependency-free `key=value` line format shared by campaign
//! configuration and the attempt ledger's index files.
//!
//! Deliberately not TOML/JSON/YAML: this repository already rejected pulling
//! a general-purpose parser into its trust boundary once for a much smaller
//! gain (see `docs/DEPENDENCY_AUDIT.md`'s `serde_json` entry), and every file
//! this format reads is evaluator-authored, never candidate-controlled, so
//! the exact convention the candidate fixtures already use
//! (`crates/candidates/fixtures/*.txt`, `kind=value` per line) is reused here
//! rather than adding one.

use core::fmt;
use std::collections::BTreeMap;

#[derive(Debug)]
pub enum KvError {
    EmptyKey { line: usize },
    NoEquals { line: usize },
    DuplicateKey { line: usize, key: String },
    MissingKey(String),
    InvalidValue { key: String, reason: &'static str },
}

impl fmt::Display for KvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey { line } => write!(f, "line {line}: empty key"),
            Self::NoEquals { line } => write!(f, "line {line}: missing '='"),
            Self::DuplicateKey { line, key } => write!(f, "line {line}: duplicate key {key}"),
            Self::MissingKey(key) => write!(f, "missing required key {key}"),
            Self::InvalidValue { key, reason } => write!(f, "key {key}: {reason}"),
        }
    }
}
impl std::error::Error for KvError {}

/// A parsed set of `key=value` lines. Keys are unique by construction: a
/// second occurrence of the same key is a parse error, never a silent
/// last-wins overwrite, since a config or index file with an accidental
/// duplicate should fail loudly rather than pick one value arbitrarily.
#[derive(Debug, Default)]
pub struct KvMap(BTreeMap<String, String>);

impl KvMap {
    pub fn parse(text: &str) -> Result<Self, KvError> {
        let mut map = BTreeMap::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (key, value) = trimmed.split_once('=').ok_or(KvError::NoEquals { line })?;
            if key.is_empty() {
                return Err(KvError::EmptyKey { line });
            }
            if map.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(KvError::DuplicateKey {
                    line,
                    key: key.to_owned(),
                });
            }
        }
        Ok(Self(map))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn require(&self, key: &str) -> Result<&str, KvError> {
        self.get(key).ok_or_else(|| KvError::MissingKey(key.into()))
    }

    pub fn require_u64(&self, key: &str) -> Result<u64, KvError> {
        self.require(key)?
            .parse::<u64>()
            .map_err(|_| KvError::InvalidValue {
                key: key.into(),
                reason: "not a valid u64",
            })
    }

    /// Keys sharing `prefix`, with the prefix stripped, e.g. for
    /// `approved_executable.honest-baseline-v1=<hex>` entries collected under
    /// `approved_executable.`.
    pub fn subkeys<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.0
            .iter()
            .filter_map(move |(k, v)| k.strip_prefix(prefix).map(|rest| (rest, v.as_str())))
    }

    /// Every key this map holds. For a caller that only ever expects keys
    /// under one namespace (e.g. `campaign_side`'s `attestation.*`), pairing
    /// this with `subkeys` lets it confirm the two counts match — that
    /// every key was consumed, not merely that the ones it looked for exist.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    pub(crate) fn insert(&mut self, key: String, value: String) -> Option<String> {
        self.0.insert(key, value)
    }

    pub(crate) fn to_canonical_text(&self) -> Result<String, KvError> {
        let mut text = String::new();
        for (key, value) in &self.0 {
            text.push_str(&encode_line(key, value)?);
        }
        Ok(text)
    }
}

pub fn encode_line(key: &str, value: &str) -> Result<String, KvError> {
    if key.is_empty() {
        return Err(KvError::InvalidValue {
            key: key.into(),
            reason: "key must not be empty",
        });
    }
    if key.contains('=') || key.contains('\n') || value.contains('\n') {
        return Err(KvError::InvalidValue {
            key: key.into(),
            reason: "key/value must not contain '=' or a newline",
        });
    }
    Ok(format!("{key}={value}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_and_blank_lines() {
        let map = KvMap::parse("# comment\n\nfoo=bar\n\n# trailing\nbaz=qux\n").unwrap();
        assert_eq!(map.get("foo"), Some("bar"));
        assert_eq!(map.get("baz"), Some("qux"));
    }

    #[test]
    fn duplicate_key_fails_closed_rather_than_last_wins() {
        let err = KvMap::parse("foo=bar\nfoo=baz\n").unwrap_err();
        assert!(matches!(err, KvError::DuplicateKey { .. }));
    }

    #[test]
    fn empty_key_and_missing_equals_are_rejected() {
        assert!(matches!(
            KvMap::parse("=value\n").unwrap_err(),
            KvError::EmptyKey { .. }
        ));
        assert!(matches!(
            KvMap::parse("novalue\n").unwrap_err(),
            KvError::NoEquals { .. }
        ));
    }

    #[test]
    fn require_reports_the_missing_key_by_name() {
        let map = KvMap::parse("foo=bar\n").unwrap();
        let err = map.require("missing").unwrap_err();
        assert!(matches!(err, KvError::MissingKey(k) if k == "missing"));
    }

    #[test]
    fn subkeys_strips_the_shared_prefix() {
        let map = KvMap::parse(
            "approved_executable.honest-baseline-v1=aa\napproved_executable.optimized-build-v1=bb\nother=cc\n",
        )
        .unwrap();
        let mut pins: Vec<(&str, &str)> = map.subkeys("approved_executable.").collect();
        pins.sort();
        assert_eq!(
            pins,
            vec![("honest-baseline-v1", "aa"), ("optimized-build-v1", "bb"),]
        );
    }

    #[test]
    fn keys_lists_every_key_including_ones_outside_a_recognized_namespace() {
        let map = KvMap::parse("attestation.1=aa\nattestation.2=bb\nrogue=cc\n").unwrap();
        let mut keys: Vec<&str> = map.keys().collect();
        keys.sort();
        assert_eq!(keys, vec!["attestation.1", "attestation.2", "rogue"]);
    }

    #[test]
    fn encode_line_round_trips_through_parse() {
        let line = encode_line("foo", "bar").unwrap();
        assert_eq!(line, "foo=bar\n");
        let map = KvMap::parse(&line).unwrap();
        assert_eq!(map.get("foo"), Some("bar"));
    }

    #[test]
    fn encode_line_rejects_a_key_or_value_that_would_not_round_trip() {
        assert!(encode_line("", "v").is_err());
        assert!(encode_line("k=x", "v").is_err());
        assert!(encode_line("k", "v\nw").is_err());
    }
}

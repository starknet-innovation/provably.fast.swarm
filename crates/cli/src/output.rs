//! The versioned result envelope every command emits, and its two renderings.
//!
//! internal #13's Lane 2 contract requires "stable versioned JSON output for machine
//! consumers" and "human-readable output derived from the same result
//! object" — not two independently maintained formatters that can drift.
//! [`Report`] is that one object; [`Report::to_json`] and
//! [`Report::to_human`] are two views over the same fields, never two
//! sources of truth.
//!
//! Streams follow clig.dev's strict rule: primary output (this envelope) on
//! stdout, everything else — a usage error, an evaluator failure that
//! prevented a report from existing at all — on stderr as [`Failure`], so a
//! caller piping stdout into a JSON parser never receives a stray diagnostic
//! line mixed into it.
//!
//! This deliberately does not auto-detect a pipe and switch formats
//! (clispec.dev's newer convention): a command run twice, once interactively
//! and once piped, must emit identical bytes for identical state, because
//! this tool's entire purpose is producing reproducible, comparable
//! evidence. `--format` is required to be explicit for exactly that reason.

use std::fmt::Write as _;

use crate::exit::ExitCode;

pub const OUTPUT_SCHEMA_VERSION: u32 = 1;

/// Every key [`Report::to_json`] writes as part of the fixed envelope,
/// before any command-specific field. A command's own `fields` must never
/// reuse one of these names — see `to_json`'s `debug_assert!`.
const RESERVED_KEYS: [&str; 5] = [
    "schema_version",
    "command",
    "status",
    "exit_code",
    "reason_code",
];

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Format {
    Human,
    Json,
}

#[derive(Debug, Clone)]
pub enum Field {
    Str(String),
    U32(u32),
    U64(u64),
    Bool(bool),
    /// An ordered list of strings, e.g. digests or artifact paths. `Vec<u32>`
    /// callers pre-render each element with `.to_string()`, so this is the
    /// only list variant `Report` needs.
    List(Vec<String>),
}

impl Field {
    fn to_json(&self) -> String {
        match self {
            Self::Str(s) => json_string(s),
            Self::U32(n) => n.to_string(),
            Self::U64(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::List(items) => {
                let mut out = String::from("[");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_string(item));
                }
                out.push(']');
                out
            }
        }
    }

    fn to_human(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::U32(n) => n.to_string(),
            Self::U64(n) => n.to_string(),
            Self::Bool(b) => b.to_string(),
            Self::List(items) => items.join(", "),
        }
    }
}

/// The one result object every command produces on a path that reached a
/// verdict — including a non-success one. A command that could not even
/// attempt its work (bad arguments, an unreadable config) never constructs
/// one of these; it returns an error that becomes a [`Failure`] instead.
#[derive(Debug)]
pub struct Report {
    pub command: &'static str,
    pub exit: ExitCode,
    pub reason_code: Option<String>,
    /// Ordered so JSON and human output list fields in the same,
    /// command-defined sequence rather than an incidental map order.
    pub fields: Vec<(&'static str, Field)>,
}

impl Report {
    pub fn to_json(&self) -> String {
        // A command-specific field reusing one of these names would produce
        // two JSON object members with the same key — which one a
        // consumer's parser keeps is unspecified, so this is a real
        // correctness bug, not a style nit (a duplicate `status` key is
        // exactly what let `explain`'s envelope `SUCCESS` mask a decoded
        // `PromotionDecision`'s own `PROMOTED`/`REJECTED` in an earlier
        // draft). Checked here, once, in debug builds — which is where
        // every test in this workspace runs — rather than trusted to be
        // remembered at every future `fields.push(...)` call site.
        debug_assert!(
            self.fields
                .iter()
                .all(|(key, _)| !RESERVED_KEYS.contains(key)),
            "a Report field name collides with a reserved envelope key: {:?} vs {RESERVED_KEYS:?}",
            self.fields.iter().map(|(k, _)| k).collect::<Vec<_>>()
        );
        let mut out = String::new();
        write!(
            out,
            "{{\"schema_version\":{OUTPUT_SCHEMA_VERSION},\"command\":{},\"status\":{},\"exit_code\":{}",
            json_string(self.command),
            json_string(self.exit.name()),
            self.exit.code()
        )
        .unwrap();
        write!(
            out,
            ",\"reason_code\":{}",
            match &self.reason_code {
                Some(r) => json_string(r),
                None => "null".to_owned(),
            }
        )
        .unwrap();
        for (key, value) in &self.fields {
            write!(out, ",{}:{}", json_string(key), value.to_json()).unwrap();
        }
        out.push('}');
        out
    }

    pub fn to_human(&self) -> String {
        let mut out = String::new();
        writeln!(out, "{}: {}", self.command, self.exit.name()).unwrap();
        if let Some(reason) = &self.reason_code {
            writeln!(out, "  reason: {reason}").unwrap();
        }
        for (key, value) in &self.fields {
            writeln!(out, "  {key}: {}", value.to_human()).unwrap();
        }
        out
    }

    pub fn render(&self, format: Format) -> String {
        match format {
            Format::Human => self.to_human(),
            Format::Json => self.to_json(),
        }
    }

    /// Prints this report to stdout and returns its exit code, so `main` can
    /// call `std::process::exit` with a single, uniform tail expression
    /// regardless of which command ran.
    pub fn emit(&self, format: Format) -> ExitCode {
        println!("{}", self.render(format));
        self.exit
    }
}

/// A failure that prevented any [`Report`] from existing: bad arguments, an
/// unreadable evaluator-owned input, an I/O or storage-integrity error. Never
/// used for a verdict about a candidate — see [`Report`] and `exit.rs`'s
/// module doc for that distinction. Always written to stderr, at
/// [`ExitCode::Usage`] unless the caller names a more specific code.
pub struct Failure {
    pub command: &'static str,
    pub exit: ExitCode,
    pub message: String,
}

impl Failure {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema_version\":{OUTPUT_SCHEMA_VERSION},\"command\":{},\"status\":{},\"exit_code\":{},\"error\":{}}}",
            json_string(self.command),
            json_string(self.exit.name()),
            self.exit.code(),
            json_string(&self.message)
        )
    }

    pub fn to_human(&self) -> String {
        format!(
            "{}: {}\nerror: {}\n",
            self.command,
            self.exit.name(),
            self.message
        )
    }

    /// Prints this failure to stderr (never stdout — see this module's doc
    /// comment) and returns its exit code.
    pub fn emit(&self, format: Format) -> ExitCode {
        let rendered = match format {
            Format::Human => self.to_human(),
            Format::Json => self.to_json(),
        };
        eprintln!("{rendered}");
        self.exit
    }
}

/// A minimal JSON string encoder covering exactly the control characters
/// `json.org` requires escaping. This crate does not otherwise parse or
/// produce JSON, so a full serializer would be unused machinery: every value
/// this module ever emits is a string, an integer, a bool, or a list of
/// strings, all handled directly above.
pub(crate) fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                write!(out, "\\u{:04x}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use provably_fast_artifacts::PromotionStatus;

    fn sample_report() -> Report {
        Report {
            command: "promote",
            exit: ExitCode::from_promotion(PromotionStatus::Promoted),
            reason_code: Some("candidate_faster".into()),
            fields: vec![
                ("decision_digest", Field::Str("ab".repeat(32))),
                ("baseline_count", Field::U32(3)),
                ("promoted", Field::Bool(true)),
                (
                    "attempt_digests",
                    Field::List(vec!["11".repeat(32), "22".repeat(32)]),
                ),
            ],
        }
    }

    #[test]
    fn json_and_human_render_the_same_underlying_fields() {
        let report = sample_report();
        let json = report.to_json();
        assert!(json.contains("\"command\":\"promote\""));
        assert!(json.contains("\"status\":\"SUCCESS\""));
        assert!(json.contains("\"exit_code\":0"));
        assert!(json.contains("\"reason_code\":\"candidate_faster\""));
        assert!(json.contains("\"baseline_count\":3"));
        assert!(json.contains("\"promoted\":true"));

        let human = report.to_human();
        assert!(human.contains("promote: SUCCESS"));
        assert!(human.contains("reason: candidate_faster"));
        assert!(human.contains("baseline_count: 3"));
        assert!(human.contains("promoted: true"));
    }

    #[test]
    fn json_output_is_syntactically_well_formed_braces_and_quotes() {
        let json = sample_report().to_json();
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert_eq!(
            json.matches('{').count(),
            json.matches('}').count(),
            "unbalanced braces"
        );
        assert_eq!(
            json.matches('[').count(),
            json.matches(']').count(),
            "unbalanced brackets"
        );
        assert_eq!(json.matches('"').count() % 2, 0, "unbalanced quotes");
    }

    #[test]
    fn a_null_reason_code_is_emitted_as_json_null_not_a_string() {
        let mut report = sample_report();
        report.reason_code = None;
        assert!(report.to_json().contains("\"reason_code\":null"));
        assert!(!report.to_json().contains("\"reason_code\":\"null\""));
    }

    #[test]
    fn string_fields_escape_control_characters_and_quotes() {
        let mut report = sample_report();
        report.fields = vec![("path", Field::Str("/tmp/weird\"name\nwith\\stuff".into()))];
        let json = report.to_json();
        assert!(json.contains("\\\"name"));
        assert!(json.contains("\\n"));
        assert!(json.contains("\\\\stuff"));
        // The raw, unescaped characters must not appear literally.
        assert!(!json.contains("\"name\n"));
    }

    #[test]
    fn failure_is_distinct_from_a_report_and_always_carries_an_error_field() {
        let failure = Failure {
            command: "candidate",
            exit: ExitCode::Usage,
            message: "config file not found".into(),
        };
        let json = failure.to_json();
        assert!(json.contains("\"error\":\"config file not found\""));
        assert!(json.contains("\"exit_code\":2"));
        assert!(failure.to_human().contains("error: config file not found"));
    }
}

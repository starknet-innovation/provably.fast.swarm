//! `--format` must govern *every* failure path, including one clap itself
//! detects before this program's own `--format` field is even readable —
//! see `main.rs`'s `best_effort_format` doc comment for why that value is
//! otherwise unavailable on a parse error at all, not merely inconvenient
//! to read.
//!
//! Unlike `demo_spine.rs`, none of this needs `SwarmContained` or a real
//! worker — it is pure argument-parsing behavior, so it runs on every
//! platform this workspace builds on, not gated to Linux.

use std::process::Command;

fn run(args: &[&str]) -> (String, String, i32) {
    let output = Command::new(env!("CARGO_BIN_EXE_provably-fast"))
        .args(args)
        .output()
        .unwrap();
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

#[test]
fn a_missing_required_argument_with_format_json_is_reported_as_json_on_stderr() {
    // `candidate run` with none of its required flags (`--config`, `--kind`,
    // `--side`, `--worker`, `--ordinal`) at all: clap fails before `Cli`
    // itself ever exists, so the *only* way this program can still honor
    // `--format json` for the failure is `best_effort_format`'s own raw
    // scan of these exact argv tokens.
    let (stdout, stderr, code) = run(&["candidate", "run", "--format", "json"]);
    assert_eq!(code, 2, "a usage error is exit code 2: stderr={stderr}");
    assert!(
        stdout.is_empty(),
        "primary output must stay empty on a usage error: {stdout}"
    );
    let trimmed = stderr.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected a JSON Failure envelope on stderr, got: {stderr}"
    );
    assert!(trimmed.contains("\"exit_code\":2"), "{stderr}");
    assert!(trimmed.contains("\"error\":"), "{stderr}");
}

#[test]
fn the_same_missing_argument_with_format_human_stays_human_readable() {
    let (stdout, stderr, code) = run(&["candidate", "run", "--format", "human"]);
    assert_eq!(code, 2, "stderr={stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let trimmed = stderr.trim();
    assert!(
        !trimmed.starts_with('{'),
        "human format must not emit the JSON envelope: {stderr}"
    );
    assert!(trimmed.contains("error"), "{stderr}");
}

#[test]
fn format_appearing_after_the_flag_that_fails_is_still_honored() {
    // `--ordinal` given a non-numeric value fails during value parsing,
    // *before* clap reaches the later `--format json` token in this same
    // command line — proving the scan does not depend on `--format`
    // appearing before the point of failure.
    let (_, stderr, code) = run(&[
        "candidate",
        "run",
        "--config",
        "c",
        "--kind",
        "k",
        "--side",
        "baseline",
        "--worker",
        "/w",
        "--ordinal",
        "not-a-number",
        "--format",
        "json",
    ]);
    assert_eq!(code, 2, "stderr={stderr}");
    let trimmed = stderr.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected a JSON Failure envelope, got: {stderr}"
    );
}

#[test]
fn an_invalid_format_value_itself_falls_back_to_human_for_its_own_error() {
    // `--format nonsense` can never resolve to a real `Format` — there is
    // no format left to honor for reporting that specific mistake, so this
    // asserts the fallback (human-readable, not a panic) rather than any
    // particular JSON shape.
    let (stdout, stderr, code) = run(&["candidate", "run", "--format", "nonsense"]);
    assert_eq!(code, 2, "stderr={stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    assert!(!stderr.trim().starts_with('{'), "{stderr}");
}

#[test]
fn help_still_exits_zero_and_is_not_wrapped_in_the_failure_envelope() {
    // `--help`/`--version` are not usage errors this program's own
    // envelope should ever wrap — clap's own text *is* the intended
    // human-facing output for them, unconditionally, regardless of
    // `--format`.
    let (stdout, stderr, code) = run(&["--help"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        stdout.contains("provably-fast"),
        "expected clap's own help text on stdout: {stdout}"
    );
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn an_unknown_subcommand_with_format_json_is_still_a_json_envelope() {
    let (stdout, stderr, code) = run(&["not-a-real-command", "--format", "json"]);
    assert_eq!(code, 2, "stderr={stderr}");
    assert!(stdout.is_empty(), "{stdout}");
    let trimmed = stderr.trim();
    assert!(
        trimmed.starts_with('{') && trimmed.ends_with('}'),
        "expected a JSON Failure envelope, got: {stderr}"
    );
}

#[test]
fn every_verification_command_keeps_json_on_a_parse_failure() {
    for args in [
        vec!["receipt", "verify", "--unknown", "--format", "json"],
        vec!["replay", "--unknown", "--format", "json"],
        vec!["compare", "--unknown", "--format", "json"],
        vec!["profile", "verify", "--unknown", "--format", "json"],
        vec!["export-site", "--unknown", "--format", "json"],
    ] {
        let (stdout, stderr, code) = run(&args);
        assert_eq!(code, 2, "args={args:?} stderr={stderr}");
        assert!(stdout.is_empty(), "args={args:?} stdout={stdout}");
        assert!(
            stderr.trim().starts_with('{') && stderr.trim().ends_with('}'),
            "args={args:?} stderr={stderr}"
        );
    }
}

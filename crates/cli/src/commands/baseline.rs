//! `provably-fast baseline build`
//!
//! Wraps `provably_fast_baseline::build` unchanged: this command adds no new
//! evaluator logic, only the campaign-config plumbing and typed output
//! every command shares (see `crates/cli/src/main.rs`'s module doc and
//! `docs/REVIEW_PROCESS.md`'s Interface risk class — "the interface
//! explains verdicts but does not create or modify them").

use std::path::Path;

use crate::config::Campaign;
use crate::error::CliError;
use crate::output::{Field, Report};

pub fn build(config_path: &Path) -> Result<Report, CliError> {
    let campaign = Campaign::load(config_path)?;
    let package_root = provably_fast_baseline::build(&campaign.baseline_root)?;
    // `build` succeeding is itself the verdict: there is no distinct
    // rejected/unsupported shape for this command, so its exit code is
    // unconditionally success when this line is reached at all — a build
    // failure is always the `Err` path above, becoming an
    // `INFRASTRUCTURE_FAILED`-shaped `Failure`, never a differently-coded
    // `Report`.
    Ok(Report {
        command: "baseline build",
        exit: crate::exit::ExitCode::Success,
        reason_code: None,
        fields: vec![(
            "package_root",
            Field::Str(package_root.display().to_string()),
        )],
    })
}

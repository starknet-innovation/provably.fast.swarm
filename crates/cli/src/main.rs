//! `provably-fast`: the MVP CLI interface for humans, agents, and the future
//! evidence site (internal issue #13's Lane 2).
//!
//! Every command here wraps an already-reviewed library call in
//! `provably-fast-replay`, `provably-fast-baseline`, or
//! `provably-fast-artifacts` and adds only two things: durable, verified
//! retention (`ledger.rs`) and the versioned output contract (`output.rs`,
//! `exit.rs`). It adds no promotion, verification, or attestation logic of
//! its own — see `docs/REVIEW_PROCESS.md`'s Interface risk class.

mod commands;
mod config;
mod error;
mod exit;
mod kv;
mod ledger;
mod output;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use provably_fast_replay::Boundary;

use crate::commands::candidate::{parse_boundary, parse_side, RunArgs};
use crate::commands::promote::PromoteArgs;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Side;
use crate::output::{Failure, Format, Report};

#[derive(Parser, Debug)]
#[command(name = "provably-fast", version, about = "provably.fast evaluator CLI")]
struct Cli {
    /// Output format for both a successful report and a failure. Explicit
    /// and required-by-default (see `output.rs`'s module doc for why this
    /// tool does not auto-detect a pipe and switch formats).
    #[arg(long, value_enum, default_value = "human", global = true)]
    format: Format,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Build or verify the pinned baseline package.
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
    /// Run one checked candidate worker and retain its record.
    Candidate {
        #[command(subcommand)]
        action: CandidateAction,
    },
    /// Finalize an unresolved ordinal reservation without reusing its slot.
    Reservation {
        #[command(subcommand)]
        action: ReservationAction,
    },
    /// Strictly verify one receipt reached through a retained attestation.
    Receipt {
        #[command(subcommand)]
        action: ReceiptAction,
    },
    /// Re-verify one complete retained evaluation record.
    Replay {
        #[arg(long)]
        config: PathBuf,
        /// The retained attempt attestation's 64-character sha256 digest.
        #[arg(long)]
        digest: String,
    },
    /// Report matched timing data without making a promotion decision.
    Compare {
        #[arg(long)]
        config: PathBuf,
        /// Declared per-side timing spread ceiling. A numeric ratio is
        /// emitted only when both sides satisfy this bound.
        #[arg(long)]
        max_spread_bps: u32,
    },
    /// Verify the evaluator-owned strict profile and baseline package.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Decide promotion over a retained campaign.
    Promote {
        /// Evaluator-authored campaign configuration file.
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        max_spread_bps: u32,
        #[arg(long)]
        minimum_speedup_bps: u32,
    },
    /// Print the retained artifact at one digest.
    Explain {
        #[arg(long)]
        config: PathBuf,
        /// The object's 64-character hex sha256 digest.
        #[arg(long)]
        digest: String,
    },
    /// Export a deterministic static evidence tree from verified artifacts.
    ExportSite {
        /// One or more evaluator-authored campaign configuration files.
        #[arg(long, required = true, action = clap::ArgAction::Append)]
        config: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum BaselineAction {
    /// Build the baseline package at the campaign's configured
    /// `baseline_root`.
    Build {
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum CandidateAction {
    /// Stage a worker, run it under `run_candidate`, and retain the result.
    Run {
        #[arg(long)]
        config: PathBuf,
        /// A `CandidateKind::id()`, e.g. `honest-baseline-v1`.
        #[arg(long)]
        kind: String,
        #[arg(long, value_parser = parse_side)]
        side: Side,
        /// Absolute path to the worker binary to stage and run.
        #[arg(long)]
        worker: PathBuf,
        #[arg(long, value_parser = parse_boundary, default_value = "checked-in-worker")]
        boundary: Boundary,
        /// One counter shared across the whole campaign: baseline attempts
        /// 1..=3, then candidate attempts continuing at 4..=6 — never both
        /// sides restarting at 1 (`promote` fails closed as STALE if they
        /// do; see `commands/candidate.rs`'s module doc).
        #[arg(long)]
        ordinal: u32,
    },
}

#[derive(Subcommand, Debug)]
enum ReservationAction {
    /// Show the token for an unresolved reservation.
    Show {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = parse_side)]
        side: Side,
        #[arg(long)]
        ordinal: u32,
    },
    /// Link an already-retained signed attempt to its unresolved reservation.
    Finalize {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = parse_side)]
        side: Side,
        #[arg(long)]
        ordinal: u32,
        #[arg(long)]
        reservation: String,
        #[arg(long)]
        attestation: String,
        /// Digest of the evaluator-signed reservation-to-attempt binding.
        #[arg(long)]
        finalization: String,
    },
    /// Retain a terminal failure for a worker process that cannot finalize.
    Fail {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = parse_side)]
        side: Side,
        #[arg(long)]
        ordinal: u32,
        #[arg(long)]
        reservation: String,
        #[arg(long, value_enum)]
        status: commands::reservation::FailureKind,
        #[arg(long)]
        reason_code: String,
    },
}

#[derive(Subcommand, Debug)]
enum ReceiptAction {
    /// Verify receipt bytes reached through one retained attestation.
    Verify {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        digest: String,
    },
}

#[derive(Subcommand, Debug)]
enum ProfileAction {
    /// Verify the canonical baseline's pinned profile and security floors.
    Verify {
        #[arg(long)]
        config: PathBuf,
    },
}

fn dispatch(command: Command) -> Result<Report, CliError> {
    match command {
        Command::Baseline {
            action: BaselineAction::Build { config },
        } => commands::baseline::build(&config),
        Command::Candidate {
            action:
                CandidateAction::Run {
                    config,
                    kind,
                    side,
                    worker,
                    boundary,
                    ordinal,
                },
        } => commands::candidate::run(RunArgs {
            config_path: &config,
            kind_id: &kind,
            side,
            worker: &worker,
            boundary,
            ordinal,
        }),
        Command::Reservation {
            action:
                ReservationAction::Show {
                    config,
                    side,
                    ordinal,
                },
        } => commands::reservation::show(commands::reservation::ShowArgs {
            config_path: &config,
            side,
            ordinal,
        }),
        Command::Reservation {
            action:
                ReservationAction::Finalize {
                    config,
                    side,
                    ordinal,
                    reservation,
                    attestation,
                    finalization,
                },
        } => commands::reservation::finalize(commands::reservation::FinalizeArgs {
            config_path: &config,
            side,
            ordinal,
            reservation: &reservation,
            attestation: &attestation,
            finalization: &finalization,
        }),
        Command::Reservation {
            action:
                ReservationAction::Fail {
                    config,
                    side,
                    ordinal,
                    reservation,
                    status,
                    reason_code,
                },
        } => commands::reservation::fail(commands::reservation::FailArgs {
            config_path: &config,
            side,
            ordinal,
            reservation: &reservation,
            status,
            reason_code: &reason_code,
        }),
        Command::Receipt {
            action: ReceiptAction::Verify { config, digest },
        } => commands::receipt::verify(&config, &digest),
        Command::Replay { config, digest } => commands::replay::run(&config, &digest),
        Command::Compare {
            config,
            max_spread_bps,
        } => commands::compare::run(&config, max_spread_bps),
        Command::Profile {
            action: ProfileAction::Verify { config },
        } => commands::profile::verify(&config),
        Command::Promote {
            config,
            max_spread_bps,
            minimum_speedup_bps,
        } => commands::promote::run(PromoteArgs {
            config_path: &config,
            max_spread_bps,
            minimum_speedup_bps,
        }),
        Command::Explain { config, digest } => commands::explain::run(&config, &digest),
        Command::ExportSite { config, out } => commands::export_site::run(&config, &out),
    }
}

fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Baseline { .. } => "baseline build",
        Command::Candidate { .. } => "candidate run",
        Command::Reservation {
            action: ReservationAction::Show { .. },
        } => "reservation show",
        Command::Reservation {
            action: ReservationAction::Finalize { .. },
        } => "reservation finalize",
        Command::Reservation {
            action: ReservationAction::Fail { .. },
        } => "reservation fail",
        Command::Receipt { .. } => "receipt verify",
        Command::Replay { .. } => "replay",
        Command::Compare { .. } => "compare",
        Command::Profile { .. } => "profile verify",
        Command::Promote { .. } => "promote",
        Command::Explain { .. } => "explain",
        Command::ExportSite { .. } => "export-site",
    }
}

/// Best-effort `--format` recovery for a command line that `Cli::try_parse`
/// is about to fail on (or already has).
///
/// `--format` is a `global = true` clap argument, so it can legally appear
/// after the subcommand and its own flags — exactly where a *different*
/// missing or malformed argument would make the real, validated parse fail
/// before clap ever reaches it. Without this, a caller invoking `--format
/// json` against an otherwise-malformed command line would get clap's own
/// human-formatted diagnostic on stderr regardless, breaking the one
/// contract `output.rs`'s module doc exists to keep: a caller that asked
/// for JSON gets JSON, on every path, including a usage error. This is
/// deliberately a plain scan of the raw tokens, not a second clap parse —
/// it only ever needs to answer "was `--format json` written down
/// somewhere," and reusing `Format`'s own `ValueEnum::from_str` keeps its
/// notion of a valid value in sync with the real flag's, without a second,
/// hand-rolled copy of clap's matching rules (case sensitivity, kebab
/// casing) that could drift from it.
fn best_effort_format<I: IntoIterator<Item = String>>(args: I) -> Format {
    let args: Vec<String> = args.into_iter().collect();
    for (i, arg) in args.iter().enumerate() {
        let value = if let Some(v) = arg.strip_prefix("--format=") {
            Some(v)
        } else if arg == "--format" {
            args.get(i + 1).map(String::as_str)
        } else {
            None
        };
        if let Some(value) = value {
            if let Ok(format) = Format::from_str(value, false) {
                return format;
            }
        }
    }
    Format::Human
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(clap_err) => {
            // `--help`/`--version` (and clap's own "did you mean a
            // subcommand" help-on-missing-input) are not usage *errors* —
            // clap's own message *is* the intended human-facing output for
            // them, and its own convention is to exit 0. Wrapping those in
            // this program's `Failure` JSON envelope would be a regression
            // in `--help`/`--version` output, not a fix to anything; only a
            // genuine parse failure gets the envelope treatment below.
            use clap::error::ErrorKind;
            if matches!(
                clap_err.kind(),
                ErrorKind::DisplayHelp
                    | ErrorKind::DisplayVersion
                    | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) {
                clap_err.exit();
            }
            let format = best_effort_format(args);
            let exit = Failure {
                command: "parse",
                exit: ExitCode::Usage,
                message: clap_err.to_string(),
            }
            .emit(format);
            std::process::exit(i32::from(exit.code()));
        }
    };
    let format = cli.format;
    let name = command_name(&cli.command);
    let exit = match dispatch(cli.command) {
        Ok(report) => report.emit(format),
        Err(err) => Failure {
            command: name,
            exit: err.exit_code(),
            message: err.to_string(),
        }
        .emit(format),
    };
    std::process::exit(i32::from(exit.code()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_clap_command_graph_is_internally_consistent() {
        // `debug_assert()` walks the whole derived command tree (every
        // subcommand, every argument) and panics on a definition error such
        // as a duplicate argument name or a required positional after an
        // optional one. Cheap and exhaustive, so it runs as a unit test
        // rather than only being discovered by a human running `--help`.
        Cli::command().debug_assert();
    }

    #[test]
    fn every_number_13_lane_2_demo_command_parses() {
        for args in [
            vec!["provably-fast", "baseline", "build", "--config", "c"],
            vec![
                "provably-fast",
                "candidate",
                "run",
                "--config",
                "c",
                "--kind",
                "honest-baseline-v1",
                "--side",
                "baseline",
                "--worker",
                "/abs/worker",
                "--ordinal",
                "1",
            ],
            vec![
                "provably-fast",
                "promote",
                "--config",
                "c",
                "--max-spread-bps",
                "5000",
                "--minimum-speedup-bps",
                "15000",
            ],
            vec![
                "provably-fast",
                "explain",
                "--config",
                "c",
                "--digest",
                "ab",
            ],
            vec![
                "provably-fast",
                "receipt",
                "verify",
                "--config",
                "c",
                "--digest",
                "ab",
            ],
            vec!["provably-fast", "replay", "--config", "c", "--digest", "ab"],
            vec![
                "provably-fast",
                "compare",
                "--config",
                "c",
                "--max-spread-bps",
                "10000",
            ],
            vec!["provably-fast", "profile", "verify", "--config", "c"],
            vec![
                "provably-fast",
                "export-site",
                "--config",
                "c",
                "--out",
                "site",
            ],
        ] {
            Cli::try_parse_from(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
        }
    }

    #[test]
    fn an_unknown_boundary_value_is_a_usage_error_not_a_panic() {
        let err = Cli::try_parse_from([
            "provably-fast",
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
            "1",
            "--boundary",
            "not-a-real-boundary",
        ])
        .unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::ValueValidation);
    }
}

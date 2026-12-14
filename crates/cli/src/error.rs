//! The one error type every command function returns, and how it maps to an
//! exit code.
//!
//! This is deliberately *not* the exit code a candidate's status implies
//! (`exit.rs` owns that): every variant here means the command could not
//! even reach a verdict, which is always [`ExitCode::Usage`] (bad input this
//! evaluator supplied to itself) or [`ExitCode::InfrastructureFailed`]
//! (storage, codec, or I/O failure) — never [`ExitCode::Rejected`], since
//! rejecting a candidate is a verdict, not a failure to produce one.

use core::fmt;

use crate::exit::ExitCode;
use crate::{config, ledger};

#[derive(Debug)]
pub enum CliError {
    Config(config::ConfigError),
    Ledger(ledger::LedgerError),
    Replay(provably_fast_replay::ReplayError),
    Baseline(provably_fast_baseline::BaselineError),
    Artifact(provably_fast_artifacts::ArtifactError),
    ExecutableStore(provably_fast_replay::ExecutableStoreError),
    ReservationTerminalization {
        primary: Box<CliError>,
        terminalization: ledger::LedgerError,
    },
    AttemptRetention {
        attestation: String,
        primary: ledger::LedgerError,
        retry: ledger::LedgerError,
    },
    FinalizationRetention {
        finalization: String,
        attestation: String,
        primary: Box<ledger::LedgerError>,
        retry: Box<ledger::LedgerError>,
    },
    AttemptFinalization {
        attestation: String,
        finalization: String,
        primary: Box<ledger::LedgerError>,
        retry: Box<ledger::LedgerError>,
    },
    Io(std::io::Error),
    UnknownCandidateKind(String),
    InvalidArgument(&'static str),
}

impl CliError {
    /// Whether this failure reflects bad input this evaluator gave itself
    /// (a typo'd path, an unrecognized kind id, an out-of-range threshold)
    /// versus a storage, codec, or I/O failure once the command was already
    /// underway. The distinction matters for exit codes: only the first
    /// kind is `Usage`.
    ///
    /// Two config variants need infrastructure classification rather than
    /// the operator-usage classification used by the rest:
    ///
    /// - `ConfigError::Io` is a filesystem failure (a permission error, a
    ///   disk read error) — `INFRASTRUCTURE_FAILED`, not `USAGE`, even
    ///   though malformed config values remain operator input.
    /// - `ConfigError::Artifact` means the evaluator could not form its own
    ///   typed public campaign identity, which is likewise infrastructure.
    ///
    /// `ReplayError::InvalidInput` is *not* one of these: it is always
    /// `INFRASTRUCTURE_FAILED` here, because `promote.rs`'s
    /// `validate_thresholds` rejects an out-of-range `--max-spread-bps`/
    /// `--minimum-speedup-bps` as `CliError::InvalidArgument` *before*
    /// `decide_promotion` ever runs. Every `ReplayError::InvalidInput` that
    /// still reaches this point therefore reflects `decide_promotion`'s
    /// *other* uses of that variant — an artifact linkage mismatch, unequal
    /// or incomplete repetition counts — which are corrupt or incomplete
    /// retained evidence, not a caller mistake. (An earlier version of this
    /// match classified the whole variant as `USAGE`, which correctly
    /// covered the threshold case but also silently misclassified tampered
    /// evidence as a usage error.)
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Config(config::ConfigError::Io(_) | config::ConfigError::Artifact(_)) => {
                ExitCode::InfrastructureFailed
            }
            Self::Config(_) | Self::UnknownCandidateKind(_) | Self::InvalidArgument(_) => {
                ExitCode::Usage
            }
            Self::Ledger(_)
            | Self::Replay(_)
            | Self::Baseline(_)
            | Self::Artifact(_)
            | Self::ExecutableStore(_)
            | Self::ReservationTerminalization { .. }
            | Self::AttemptRetention { .. }
            | Self::FinalizationRetention { .. }
            | Self::AttemptFinalization { .. }
            | Self::Io(_) => ExitCode::InfrastructureFailed,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(e) => write!(f, "{e}"),
            Self::Ledger(e) => write!(f, "{e}"),
            Self::Replay(e) => write!(f, "{e}"),
            // `BaselineError` does not implement `Display` (only `Debug`);
            // shown with `{e:?}` rather than adding a trait impl to a
            // trusted crate this PR does not otherwise touch.
            Self::Baseline(e) => write!(f, "{e:?}"),
            Self::Artifact(e) => write!(f, "{e}"),
            Self::ExecutableStore(e) => write!(f, "{e}"),
            Self::ReservationTerminalization {
                primary,
                terminalization,
            } => write!(
                f,
                "candidate run failed: {primary}; reservation terminalization also failed: {terminalization}"
            ),
            Self::AttemptRetention {
                attestation,
                primary,
                retry,
            } => write!(
                f,
                "candidate produced signed attempt {attestation}, but retaining it failed twice; \
                 the reservation remains unresolved: first failure: {primary}; retry: {retry}"
            ),
            Self::AttemptFinalization {
                attestation,
                finalization,
                primary,
                retry,
            } => write!(
                f,
                "signed attempt {attestation} and reservation finalization {finalization} are \
                 retained, but linking them to the reservation failed \
                 twice; the reservation remains unresolved and must be retried with `reservation \
                 finalize`: first failure: {primary}; retry: {retry}"
            ),
            Self::FinalizationRetention {
                finalization,
                attestation,
                primary,
                retry,
            } => write!(
                f,
                "signed attempt {attestation} is retained, but retaining its reservation \
                 finalization {finalization} failed twice; the reservation remains unresolved: \
                 first failure: {primary}; retry: {retry}"
            ),
            Self::Io(e) => write!(f, "{e}"),
            Self::UnknownCandidateKind(id) => write!(f, "unknown candidate kind id: {id}"),
            Self::InvalidArgument(reason) => write!(f, "invalid argument: {reason}"),
        }
    }
}
impl std::error::Error for CliError {}

impl From<config::ConfigError> for CliError {
    fn from(value: config::ConfigError) -> Self {
        Self::Config(value)
    }
}
impl From<ledger::LedgerError> for CliError {
    fn from(value: ledger::LedgerError) -> Self {
        Self::Ledger(value)
    }
}
impl From<provably_fast_replay::ReplayError> for CliError {
    fn from(value: provably_fast_replay::ReplayError) -> Self {
        Self::Replay(value)
    }
}
impl From<provably_fast_baseline::BaselineError> for CliError {
    fn from(value: provably_fast_baseline::BaselineError) -> Self {
        Self::Baseline(value)
    }
}
impl From<provably_fast_artifacts::ArtifactError> for CliError {
    fn from(value: provably_fast_artifacts::ArtifactError) -> Self {
        Self::Artifact(value)
    }
}
impl From<provably_fast_replay::ExecutableStoreError> for CliError {
    fn from(value: provably_fast_replay::ExecutableStoreError) -> Self {
        Self::ExecutableStore(value)
    }
}
impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_errors_are_distinct_from_infrastructure_errors() {
        assert_eq!(
            CliError::InvalidArgument("bad").exit_code(),
            ExitCode::Usage
        );
        assert_eq!(
            CliError::UnknownCandidateKind("x".into()).exit_code(),
            ExitCode::Usage
        );
        assert_eq!(
            CliError::Io(std::io::Error::from(std::io::ErrorKind::NotFound)).exit_code(),
            ExitCode::InfrastructureFailed
        );
    }

    #[test]
    fn a_config_io_failure_is_infrastructure_not_usage() {
        // The one `ConfigError` variant that is a technical failure, not an
        // operator mistake, even though `CliError::Config` is `Usage` for
        // every other variant.
        let err = CliError::Config(config::ConfigError::Io(std::io::Error::from(
            std::io::ErrorKind::PermissionDenied,
        )));
        assert_eq!(err.exit_code(), ExitCode::InfrastructureFailed);
    }

    #[test]
    fn a_malformed_config_value_is_still_usage() {
        // Confirms the fix above did not accidentally reclassify the whole
        // `Config` variant to `InfrastructureFailed` — only its `Io` case.
        let err = CliError::Config(config::ConfigError::UnknownCandidateKind {
            id: "not-a-real-kind".into(),
        });
        assert_eq!(err.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn a_replay_invalid_input_reaching_here_is_infrastructure_failed_not_usage() {
        // `promote.rs`'s `validate_thresholds` intercepts an out-of-range
        // `--max-spread-bps`/`--minimum-speedup-bps` before `decide_
        // promotion` ever runs (see `commands::promote`'s own tests for
        // that ordering). Any `ReplayError::InvalidInput` that still reaches
        // `CliError::exit_code` therefore means `decide_promotion`'s *other*
        // use of that variant — corrupt or incomplete retained evidence,
        // e.g. an artifact linkage mismatch — which is this evaluator's own
        // storage failing to hold what it attested, not a caller mistake.
        let err = CliError::Replay(provably_fast_replay::ReplayError::InvalidInput(
            "artifact linkage mismatch",
        ));
        assert_eq!(err.exit_code(), ExitCode::InfrastructureFailed);
    }

    #[test]
    fn other_replay_errors_remain_infrastructure_failed() {
        // Confirms `Replay` is classified uniformly now that `InvalidInput`
        // no longer gets a special case.
        let err = CliError::Replay(provably_fast_replay::ReplayError::Internal(
            "evaluator failure".into(),
        ));
        assert_eq!(err.exit_code(), ExitCode::InfrastructureFailed);
    }
}

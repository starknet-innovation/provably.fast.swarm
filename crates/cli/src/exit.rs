//! The documented, stable exit-code contract.
//!
//! Internal issue #13's Lane 2 requirements are explicit that machine consumers depend
//! on these: no success exit for `REJECTED`, `INFRASTRUCTURE_FAILED`,
//! `UNSUPPORTED`, or `STALE`, and an *explicit distinction* between a valid
//! non-promotion and an invalid candidate. That second requirement is why
//! `VALID_BUT_NOT_PROMOTED` gets a code of its own rather than sharing either
//! `SUCCESS` or `REJECTED`: a campaign that ran correctly and found no
//! qualifying improvement is a complete, publishable result (invariant 5 in
//! internal #13), while a rejected candidate is an invalid one. Collapsing them would
//! erase the distinction this evaluator exists to make.
//!
//! Codes are a closed, tested set: the tests below pin both the numeric
//! values and their pairwise distinctness, so a later edit cannot silently
//! renumber a code that a script depends on, and cannot make two statuses
//! collide.
//!
//! The constructors below cover the three status enums exposed by the merged
//! command surface: promotion decisions, individual attempts, and replay
//! verdicts. Exhaustive matches make a newly added status fail compilation
//! until its machine-visible meaning is chosen explicitly.

use provably_fast_artifacts::{AttemptStatus, PromotionStatus, ReplayStatus};

/// A process exit status with a documented meaning.
///
/// Values below 64 only: the 64+ range is reserved by `sysexits.h`
/// convention, and 128+ collides with shell signal reporting
/// (`128 + signum`), so a caller cannot distinguish `exit(137)` from a
/// SIGKILL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    /// The command did what was asked and the outcome was affirmative:
    /// a successful build, a verified receipt, a `PROMOTED` decision.
    Success = 0,
    /// The command could not run as asked: bad arguments, unreadable
    /// evaluator-owned input, a refused key file. Never used for a verdict
    /// about a candidate — that distinction is the whole point of the codes
    /// below.
    Usage = 2,
    /// A candidate was evaluated and found invalid: it failed strict
    /// verification, changed the statement, weakened security, or skipped
    /// required work. This is a statement about the candidate.
    Rejected = 3,
    /// The candidate is valid and the campaign completed, but no qualifying
    /// stable improvement was measured. A complete result, not a failure of
    /// either the candidate's validity or the evaluator.
    ValidButNotPromoted = 4,
    /// The evaluator or its host failed: a crash, a timeout, a panic, a
    /// storage-integrity failure. Never a statement about the candidate
    /// (invariant 3 in internal #13).
    InfrastructureFailed = 5,
    /// A required control or capability is unavailable on this host, so no
    /// verdict was reached.
    Unsupported = 6,
    /// Retained evidence no longer matches the current evaluator identity, so
    /// it cannot support a decision.
    Stale = 7,
}

impl ExitCode {
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The stable machine-readable name emitted in JSON output, so a consumer
    /// can branch on a string rather than hardcoding an integer.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Usage => "USAGE",
            Self::Rejected => "REJECTED",
            Self::ValidButNotPromoted => "VALID_BUT_NOT_PROMOTED",
            Self::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
            Self::Unsupported => "UNSUPPORTED",
            Self::Stale => "STALE",
        }
    }

    pub const fn from_promotion(status: PromotionStatus) -> Self {
        match status {
            PromotionStatus::Promoted => Self::Success,
            PromotionStatus::ValidButNotPromoted => Self::ValidButNotPromoted,
            PromotionStatus::Rejected => Self::Rejected,
            PromotionStatus::InfrastructureFailed => Self::InfrastructureFailed,
            PromotionStatus::Unsupported => Self::Unsupported,
            PromotionStatus::Stale => Self::Stale,
        }
    }

    /// An attempt's own status, used by `candidate run`, which reports whether
    /// one attempt completed — not whether a candidate is an improvement.
    ///
    /// `Completed` maps to `Success` because the attempt itself did complete;
    /// whether its receipt is *valid* is the `ReplayStatus` this same record
    /// carries, and `candidate run` surfaces that separately rather than
    /// conflating the two.
    pub const fn from_attempt(status: AttemptStatus) -> Self {
        match status {
            AttemptStatus::Completed => Self::Success,
            AttemptStatus::Rejected => Self::Rejected,
            AttemptStatus::InfrastructureFailed => Self::InfrastructureFailed,
            AttemptStatus::Unsupported => Self::Unsupported,
        }
    }

    pub const fn from_replay(status: ReplayStatus) -> Self {
        match status {
            ReplayStatus::Valid => Self::Success,
            ReplayStatus::Rejected => Self::Rejected,
            ReplayStatus::InfrastructureFailed => Self::InfrastructureFailed,
            ReplayStatus::Unsupported => Self::Unsupported,
            ReplayStatus::Stale => Self::Stale,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ExitCode; 7] = [
        ExitCode::Success,
        ExitCode::Usage,
        ExitCode::Rejected,
        ExitCode::ValidButNotPromoted,
        ExitCode::InfrastructureFailed,
        ExitCode::Unsupported,
        ExitCode::Stale,
    ];

    #[test]
    fn codes_are_pinned_and_pairwise_distinct() {
        // Pinned by value: a machine consumer branches on these integers, so
        // renumbering one is a breaking change that must fail here first.
        assert_eq!(ExitCode::Success.code(), 0);
        assert_eq!(ExitCode::Usage.code(), 2);
        assert_eq!(ExitCode::Rejected.code(), 3);
        assert_eq!(ExitCode::ValidButNotPromoted.code(), 4);
        assert_eq!(ExitCode::InfrastructureFailed.code(), 5);
        assert_eq!(ExitCode::Unsupported.code(), 6);
        assert_eq!(ExitCode::Stale.code(), 7);

        let mut codes: Vec<u8> = ALL.iter().map(|c| c.code()).collect();
        let count = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), count, "two exit codes share a numeric value");

        let mut names: Vec<&str> = ALL.iter().map(|c| c.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "two exit codes share a name");
    }

    #[test]
    fn codes_avoid_the_reserved_and_signal_ranges() {
        for code in ALL {
            assert!(
                code.code() < 64,
                "{} = {} collides with the sysexits.h (64+) or shell signal (128+) range",
                code.name(),
                code.code()
            );
        }
    }

    #[test]
    fn replay_statuses_map_exhaustively_without_collapsing_failures() {
        assert_eq!(
            ExitCode::from_replay(ReplayStatus::Valid),
            ExitCode::Success
        );
        assert_eq!(
            ExitCode::from_replay(ReplayStatus::Rejected),
            ExitCode::Rejected
        );
        assert_eq!(
            ExitCode::from_replay(ReplayStatus::InfrastructureFailed),
            ExitCode::InfrastructureFailed
        );
        assert_eq!(
            ExitCode::from_replay(ReplayStatus::Unsupported),
            ExitCode::Unsupported
        );
        assert_eq!(ExitCode::from_replay(ReplayStatus::Stale), ExitCode::Stale);
    }

    #[test]
    fn only_promoted_exits_zero() {
        // internal #13's Lane 2 requirement, stated as a test: no success exit for
        // REJECTED, INFRASTRUCTURE_FAILED, UNSUPPORTED, or STALE — and
        // VALID_BUT_NOT_PROMOTED is not a success exit either, since a
        // machine consumer polling for "did a promotion happen" must not
        // read a valid non-improvement as one.
        for status in [
            PromotionStatus::Promoted,
            PromotionStatus::ValidButNotPromoted,
            PromotionStatus::Rejected,
            PromotionStatus::InfrastructureFailed,
            PromotionStatus::Unsupported,
            PromotionStatus::Stale,
        ] {
            let exit = ExitCode::from_promotion(status);
            assert_eq!(
                exit.code() == ExitCode::Success.code(),
                status == PromotionStatus::Promoted,
                "{status:?} mapped to {} ({})",
                exit.name(),
                exit.code()
            );
        }
    }

    #[test]
    fn a_valid_non_promotion_is_distinct_from_a_rejection_and_from_success() {
        // The "explicit distinction between valid non-promotion and invalid
        // candidate" requirement. Three-way distinctness, not merely
        // non-zero: a consumer must be able to tell all three apart.
        let not_promoted = ExitCode::from_promotion(PromotionStatus::ValidButNotPromoted);
        let rejected = ExitCode::from_promotion(PromotionStatus::Rejected);
        let promoted = ExitCode::from_promotion(PromotionStatus::Promoted);
        assert_ne!(not_promoted.code(), rejected.code());
        assert_ne!(not_promoted.code(), promoted.code());
        assert_ne!(rejected.code(), promoted.code());
        assert_ne!(not_promoted.code(), ExitCode::Success.code());
    }

    #[test]
    fn an_attempt_that_completed_exits_zero_and_a_failed_one_never_does() {
        for status in [
            AttemptStatus::Rejected,
            AttemptStatus::InfrastructureFailed,
            AttemptStatus::Unsupported,
        ] {
            assert_ne!(
                ExitCode::from_attempt(status).code(),
                ExitCode::Success.code(),
                "{status:?}"
            );
        }
        assert_eq!(
            ExitCode::from_attempt(AttemptStatus::Completed).code(),
            ExitCode::Success.code()
        );
    }

    #[test]
    fn infrastructure_failure_is_never_reported_as_a_candidate_rejection() {
        // Invariant 3 (internal #13): a crash, timeout, panic, or evaluator defect is
        // INFRASTRUCTURE_FAILED, never REJECTED. At the exit-code boundary
        // that means these two must not share a code, in either direction,
        // for either status enum this module currently maps.
        assert_ne!(
            ExitCode::from_promotion(PromotionStatus::InfrastructureFailed).code(),
            ExitCode::from_promotion(PromotionStatus::Rejected).code()
        );
        assert_ne!(
            ExitCode::from_attempt(AttemptStatus::InfrastructureFailed).code(),
            ExitCode::from_attempt(AttemptStatus::Rejected).code()
        );
    }

    #[test]
    fn every_promotion_status_maps_to_one_of_the_closed_set_of_codes() {
        // Guards against a future schema adding a status that silently falls
        // into a catch-all arm: `from_promotion` matches exhaustively, so
        // this test failing to compile is the intended signal.
        for status in [
            PromotionStatus::Promoted,
            PromotionStatus::ValidButNotPromoted,
            PromotionStatus::Rejected,
            PromotionStatus::InfrastructureFailed,
            PromotionStatus::Unsupported,
            PromotionStatus::Stale,
        ] {
            let code = ExitCode::from_promotion(status);
            assert!(ALL.contains(&code), "{status:?}");
        }
    }
}

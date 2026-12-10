//! Verdict vocabulary.
//!
//! The distinction that matters here is between a candidate failing and the
//! evaluator failing. A panic anywhere in the verification path is the
//! evaluator's problem, so it classifies as `INFRASTRUCTURE_FAILED` and never as
//! `REJECTED`. Reporting an evaluator crash as a candidate rejection would
//! manufacture a finding out of a bug.

use core::fmt;

/// The statuses a run may carry. `PROMOTED`, `VALID_BUT_NOT_PROMOTED` and
/// `STALE` are decided by the promotion engine, not by this crate; they are
/// listed here so the vocabulary has one definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Promoted,
    ValidButNotPromoted,
    Rejected,
    InfrastructureFailed,
    Unsupported,
    Stale,
}

impl Status {
    pub const fn code(self) -> &'static str {
        match self {
            Status::Promoted => "PROMOTED",
            Status::ValidButNotPromoted => "VALID_BUT_NOT_PROMOTED",
            Status::Rejected => "REJECTED",
            Status::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
            Status::Unsupported => "UNSUPPORTED",
            Status::Stale => "STALE",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// What strict verification concluded. Deliberately narrower than [`Status`]:
/// this crate decides validity, never promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    /// The receipt is valid under this exact profile and statement. Whether it
    /// is *promoted* depends on measurement and replay, which live elsewhere.
    Accepted,
    /// The candidate is at fault, with a machine-readable reason.
    Rejected(super::error::RejectionReason),
    /// The evaluator is at fault. Never attribute this to the candidate.
    InfrastructureFailed(String),
    /// Out of model for this profile. Fails closed and is never coverage.
    Unsupported(String),
}

impl VerifyOutcome {
    pub fn status(&self) -> Status {
        match self {
            VerifyOutcome::Accepted => Status::ValidButNotPromoted,
            VerifyOutcome::Rejected(_) => Status::Rejected,
            VerifyOutcome::InfrastructureFailed(_) => Status::InfrastructureFailed,
            VerifyOutcome::Unsupported(_) => Status::Unsupported,
        }
    }

    pub fn is_accepted(&self) -> bool {
        matches!(self, VerifyOutcome::Accepted)
    }

    /// Stable machine-readable reason code, or `None` when accepted.
    pub fn reason_code(&self) -> Option<&'static str> {
        match self {
            VerifyOutcome::Accepted => None,
            VerifyOutcome::Rejected(r) => Some(r.code()),
            VerifyOutcome::InfrastructureFailed(_) => Some("infrastructure_failed"),
            VerifyOutcome::Unsupported(_) => Some("unsupported"),
        }
    }
}

impl fmt::Display for VerifyOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyOutcome::Accepted => write!(f, "ACCEPTED"),
            VerifyOutcome::Rejected(r) => write!(f, "REJECTED: {r}"),
            VerifyOutcome::InfrastructureFailed(d) => write!(f, "INFRASTRUCTURE_FAILED: {d}"),
            VerifyOutcome::Unsupported(d) => write!(f, "UNSUPPORTED: {d}"),
        }
    }
}

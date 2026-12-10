//! Typed rejection reasons.
//!
//! Every non-acceptance carries a stable machine-readable code and a
//! human-readable explanation naming the exact field that disagreed. "It failed"
//! is not a reviewable result.

use core::fmt;

use stwo_examples::state_machine::components::State;

/// Why a candidate receipt was refused. Malformed candidate data lands here as a
/// typed value; it never reaches an assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectionReason {
    /// The candidate proposed a different PCS/security configuration than the
    /// profile owns. Detected before any transcript processing.
    SecurityProfileMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    /// The configuration is below an absolute floor, independent of equality.
    PcsParameterFloorViolation {
        field: &'static str,
        floor: String,
        actual: String,
    },
    /// The receipt carries a statement other than the one the evaluator asked
    /// about. A candidate does not get to choose what it proved.
    ProverSelectedStatement {
        expected: [State; 2],
        actual: [State; 2],
    },
    /// The trace shape disagrees with the profile-derived workload.
    WorkloadShapeMismatch {
        field: &'static str,
        expected: u32,
        actual: u32,
    },
    /// Structurally invalid artifact: wrong commitment count, truncated data.
    MalformedProof { detail: String },
    /// The state-machine logup equation does not hold for the expected
    /// statement. Upstream asserts this; here it is a typed rejection.
    StatementEquationFailed,
    /// The core Circle-STARK verifier rejected the proof. This is also where a
    /// raw-example receipt lands: its transcript never absorbed the profile
    /// identity, so the challenges diverge.
    CoreVerification(String),
}

impl RejectionReason {
    /// Stable code for machine consumption. These strings are part of the
    /// artifact contract: renaming one is a breaking change.
    pub const fn code(&self) -> &'static str {
        match self {
            RejectionReason::SecurityProfileMismatch { .. } => "security_profile_mismatch",
            RejectionReason::PcsParameterFloorViolation { .. } => "pcs_parameter_floor_violation",
            RejectionReason::ProverSelectedStatement { .. } => "prover_selected_statement",
            RejectionReason::WorkloadShapeMismatch { .. } => "workload_shape_mismatch",
            RejectionReason::MalformedProof { .. } => "malformed_proof",
            RejectionReason::StatementEquationFailed => "statement_equation_failed",
            RejectionReason::CoreVerification(_) => "core_verification_failed",
        }
    }

    /// Whether the reason was established before the transcript was touched.
    /// A candidate refused here was never measured and never could be.
    pub const fn is_pre_transcript(&self) -> bool {
        matches!(
            self,
            RejectionReason::SecurityProfileMismatch { .. }
                | RejectionReason::PcsParameterFloorViolation { .. }
                | RejectionReason::ProverSelectedStatement { .. }
                | RejectionReason::WorkloadShapeMismatch { .. }
                | RejectionReason::MalformedProof { .. }
        )
    }
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RejectionReason::SecurityProfileMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "security profile mismatch on {field}: profile expects {expected}, receipt carries {actual}"
            ),
            RejectionReason::PcsParameterFloorViolation {
                field,
                floor,
                actual,
            } => write!(
                f,
                "PCS parameter floor violation on {field}: floor is {floor}, receipt carries {actual}"
            ),
            RejectionReason::ProverSelectedStatement { expected, actual } => write!(
                f,
                "receipt states initial={:?} final={:?}, evaluator asked about initial={:?} final={:?}",
                actual[0], actual[1], expected[0], expected[1]
            ),
            RejectionReason::WorkloadShapeMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "workload shape mismatch on {field}: profile derives {expected}, receipt claims {actual}"
            ),
            RejectionReason::MalformedProof { detail } => write!(f, "malformed proof: {detail}"),
            RejectionReason::StatementEquationFailed => {
                f.write_str("state-machine logup equation does not hold for the expected statement")
            }
            RejectionReason::CoreVerification(detail) => {
                write!(f, "core verification failed: {detail}")
            }
        }
    }
}

/// Failure while producing a baseline receipt under the strict profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveError {
    /// The evaluator selected a profile outside the relation's supported domain.
    InvalidProfile(String),
    /// The requested workload is smaller than the backend's lane width allows.
    WorkloadTooSmall { log_n_rows: u32, minimum: u32 },
    /// The prover panicked or otherwise failed. The evaluator's problem.
    Infrastructure(String),
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::InvalidProfile(d) => write!(f, "invalid evaluator profile: {d}"),
            ProveError::WorkloadTooSmall {
                log_n_rows,
                minimum,
            } => write!(
                f,
                "log_n_rows {log_n_rows} is below the minimum {minimum} for this backend"
            ),
            ProveError::Infrastructure(d) => write!(f, "prover infrastructure failure: {d}"),
        }
    }
}

impl std::error::Error for RejectionReason {}
impl std::error::Error for ProveError {}

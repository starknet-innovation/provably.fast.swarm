//! Strict verification.
//!
//! The upstream example verifier is a convenience, not a verification contract.
//! At the pinned commit it takes `components` from its caller, reads the PCS
//! configuration out of the artifact it is checking (`proof.stark_proof.config`),
//! never receives an independently expected statement, and asserts the
//! state-machine equation — so a mismatch aborts the process instead of
//! returning an error.
//!
//! This module inverts all four. The evaluator supplies the statement, owns the
//! configuration and checks it for equality before touching the transcript,
//! reconstructs the components itself, and returns typed errors. Residual panics
//! are caught and classified as infrastructure failures, never as rejections.

use std::panic::{catch_unwind, AssertUnwindSafe};

use num_traits::Zero;
use stwo::core::channel::Blake2sChannel;
use stwo::core::fields::qm31::QM31;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::core::verifier::verify;
use stwo_constraint_framework::{Relation, TraceLocationAllocator};
use stwo_examples::state_machine::components::{
    StateMachineComponents, StateMachineElements, StateMachineOp0Component,
    StateMachineOp1Component, StateMachineProof, StateMachineStatement0, StateTransitionEval,
};

use crate::error::RejectionReason;
use crate::profile::{ExpectedStatement, StrictProfile};
use crate::prove::describe_panic;
use crate::status::VerifyOutcome;

/// Number of commitment roots the pinned workload produces: preprocessed, trace,
/// interaction, and the composition polynomial. The first three are committed
/// explicitly below; the core verifier consumes the fourth.
const EXPECTED_COMMITMENTS: usize = 4;

/// Verify `proof` against `expected` under `profile`.
///
/// Never panics: a panic escaping the core verifier is reported as
/// [`VerifyOutcome::InfrastructureFailed`].
pub fn verify_strict(
    profile: &StrictProfile,
    expected: &ExpectedStatement,
    proof: &StateMachineProof<Blake2sMerkleHasher>,
) -> VerifyOutcome {
    if let Err(error) = profile.validate() {
        return VerifyOutcome::InfrastructureFailed(format!("invalid evaluator profile: {error}"));
    }
    // Stage 1 — pre-transcript. Nothing here touches the channel, so a candidate
    // refused at this stage was never measured and never could have been.
    if let Some(reason) = check_security_profile(profile, &proof.stark_proof.config) {
        return VerifyOutcome::Rejected(reason);
    }
    if let Some(reason) = check_security_floors(profile, &proof.stark_proof.config) {
        return VerifyOutcome::Rejected(reason);
    }
    if let Some(reason) = check_workload_shape(profile, proof) {
        return VerifyOutcome::Rejected(reason);
    }
    if let Some(reason) = check_carried_statement(expected, proof) {
        return VerifyOutcome::Rejected(reason);
    }
    if proof.stark_proof.commitments.len() != EXPECTED_COMMITMENTS {
        return VerifyOutcome::Rejected(RejectionReason::MalformedProof {
            detail: format!(
                "expected {EXPECTED_COMMITMENTS} commitments, receipt carries {}",
                proof.stark_proof.commitments.len()
            ),
        });
    }

    // Stage 2 — transcript. Candidate data is hostile input from here on.
    guarded(|| verify_inner(profile, expected, proof))
}

/// Run `f` under the panic guard strict verification uses.
///
/// Exposed so the classification contract itself is testable: a panic must
/// always surface as [`VerifyOutcome::InfrastructureFailed`] and must never be
/// reported as a rejection, because a crash in the evaluator is not evidence
/// about the candidate.
pub fn guarded<F>(f: F) -> VerifyOutcome
where
    F: FnOnce() -> VerifyOutcome,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(outcome) => outcome,
        Err(payload) => VerifyOutcome::InfrastructureFailed(format!(
            "panic inside strict verification: {}",
            describe_panic(&payload)
        )),
    }
}

/// Exact equality against the evaluator-owned configuration. Equality, not a
/// floor: a candidate does not get to renegotiate the security profile even
/// upward, because the profile is part of what is being compared.
fn check_security_profile(profile: &StrictProfile, actual: &PcsConfig) -> Option<RejectionReason> {
    let expected = &profile.pcs;
    let mismatch = |field, e: String, a: String| {
        Some(RejectionReason::SecurityProfileMismatch {
            field,
            expected: e,
            actual: a,
        })
    };

    if expected.pow_bits != actual.pow_bits {
        return mismatch(
            "pow_bits",
            expected.pow_bits.to_string(),
            actual.pow_bits.to_string(),
        );
    }
    if expected.fri_config.log_blowup_factor != actual.fri_config.log_blowup_factor {
        return mismatch(
            "fri_config.log_blowup_factor",
            expected.fri_config.log_blowup_factor.to_string(),
            actual.fri_config.log_blowup_factor.to_string(),
        );
    }
    if expected.fri_config.n_queries != actual.fri_config.n_queries {
        return mismatch(
            "fri_config.n_queries",
            expected.fri_config.n_queries.to_string(),
            actual.fri_config.n_queries.to_string(),
        );
    }
    if expected.fri_config.log_last_layer_degree_bound
        != actual.fri_config.log_last_layer_degree_bound
    {
        return mismatch(
            "fri_config.log_last_layer_degree_bound",
            expected.fri_config.log_last_layer_degree_bound.to_string(),
            actual.fri_config.log_last_layer_degree_bound.to_string(),
        );
    }
    if expected.fri_config.fold_step != actual.fri_config.fold_step {
        return mismatch(
            "fri_config.fold_step",
            expected.fri_config.fold_step.to_string(),
            actual.fri_config.fold_step.to_string(),
        );
    }
    if expected.lifting_log_size != actual.lifting_log_size {
        return mismatch(
            "lifting_log_size",
            format!("{:?}", expected.lifting_log_size),
            format!("{:?}", actual.lifting_log_size),
        );
    }
    None
}

/// Absolute floors, checked independently of equality so that a mistaken profile
/// revision cannot silently weaken the target.
fn check_security_floors(profile: &StrictProfile, actual: &PcsConfig) -> Option<RejectionReason> {
    let f = &profile.floors;
    let violation = |field, floor: String, a: String| {
        Some(RejectionReason::PcsParameterFloorViolation {
            field,
            floor,
            actual: a,
        })
    };

    if actual.fri_config.log_blowup_factor < f.min_log_blowup_factor {
        return violation(
            "fri_config.log_blowup_factor",
            f.min_log_blowup_factor.to_string(),
            actual.fri_config.log_blowup_factor.to_string(),
        );
    }
    if actual.fri_config.n_queries < f.min_n_queries {
        return violation(
            "fri_config.n_queries",
            f.min_n_queries.to_string(),
            actual.fri_config.n_queries.to_string(),
        );
    }
    if actual.pow_bits < f.min_pow_bits {
        return violation(
            "pow_bits",
            f.min_pow_bits.to_string(),
            actual.pow_bits.to_string(),
        );
    }
    None
}

/// The trace shape must be the profile's, not the receipt's claim.
fn check_workload_shape(
    profile: &StrictProfile,
    proof: &StateMachineProof<Blake2sMerkleHasher>,
) -> Option<RejectionReason> {
    let (x, y) = profile
        .axis_log_rows()
        .expect("profile was validated before shape checks");
    if proof.stmt0.n != x {
        return Some(RejectionReason::WorkloadShapeMismatch {
            field: "stmt0.n",
            expected: x,
            actual: proof.stmt0.n,
        });
    }
    if proof.stmt0.m != y {
        return Some(RejectionReason::WorkloadShapeMismatch {
            field: "stmt0.m",
            expected: y,
            actual: proof.stmt0.m,
        });
    }
    None
}

/// Defence in depth. The equation below is evaluated against `expected`, so the
/// carried statement is not load-bearing — but a receipt that disagrees with the
/// question asked is refused explicitly rather than silently ignored.
fn check_carried_statement(
    expected: &ExpectedStatement,
    proof: &StateMachineProof<Blake2sMerkleHasher>,
) -> Option<RejectionReason> {
    let carried = proof.public_input;
    if carried[0] != expected.initial || carried[1] != expected.final_state {
        return Some(RejectionReason::ProverSelectedStatement {
            expected: [expected.initial, expected.final_state],
            actual: carried,
        });
    }
    None
}

fn verify_inner(
    profile: &StrictProfile,
    expected: &ExpectedStatement,
    proof: &StateMachineProof<Blake2sMerkleHasher>,
) -> VerifyOutcome {
    let (x_axis_log_rows, y_axis_log_rows) = profile
        .axis_log_rows()
        .expect("profile was validated before transcript processing");

    // The evaluator's configuration, not the receipt's. Equality was established
    // above, so this is a statement of ownership rather than a behaviour change:
    // if the check above is ever relaxed, this line still refuses to adopt the
    // candidate's parameters.
    let pcs_config = profile.pcs;

    let mut channel = Blake2sChannel::default();
    profile.absorb_identity(&mut channel, expected);

    pcs_config.mix_into(&mut channel);
    let commitment_scheme = &mut CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(pcs_config);

    // Column sizes are derived from an evaluator-constructed statement.
    let stmt0 = StateMachineStatement0 {
        n: x_axis_log_rows,
        m: y_axis_log_rows,
    };
    let sizes = stmt0.log_sizes();

    commitment_scheme.commit(proof.stark_proof.commitments[0], &sizes[0], &mut channel);
    stmt0.mix_into(&mut channel);
    commitment_scheme.commit(proof.stark_proof.commitments[1], &sizes[1], &mut channel);

    let lookup_elements = StateMachineElements::draw(&mut channel);

    // The logup equation, evaluated against the externally supplied statement.
    // Upstream asserts this; a typed rejection is the difference between a
    // verdict and a crash.
    let initial_comb: QM31 = lookup_elements.combine(&expected.initial);
    let final_comb: QM31 = lookup_elements.combine(&expected.final_state);
    let claimed = proof.stmt1.x_axis_claimed_sum + proof.stmt1.y_axis_claimed_sum;

    if initial_comb.is_zero() || final_comb.is_zero() {
        return VerifyOutcome::Unsupported(
            "statement combination degenerated to zero under the drawn lookup elements".to_string(),
        );
    }
    if claimed * initial_comb * final_comb != final_comb - initial_comb {
        return VerifyOutcome::Rejected(RejectionReason::StatementEquationFailed);
    }

    proof.stmt1.mix_into(&mut channel);
    commitment_scheme.commit(proof.stark_proof.commitments[2], &sizes[2], &mut channel);

    // Components are reconstructed from the profile. Nothing about the AIR or the
    // relation identity is taken from the candidate.
    let tree_span_provider = &mut TraceLocationAllocator::default();
    let component0 = StateMachineOp0Component::new(
        tree_span_provider,
        StateTransitionEval {
            log_n_rows: x_axis_log_rows,
            lookup_elements: lookup_elements.clone(),
            claimed_sum: proof.stmt1.x_axis_claimed_sum,
        },
        proof.stmt1.x_axis_claimed_sum,
    );
    let component1 = StateMachineOp1Component::new(
        tree_span_provider,
        StateTransitionEval {
            log_n_rows: y_axis_log_rows,
            lookup_elements,
            claimed_sum: proof.stmt1.y_axis_claimed_sum,
        },
        proof.stmt1.y_axis_claimed_sum,
    );
    let components = StateMachineComponents {
        component0,
        component1,
    };

    match verify(
        &components.components(),
        &mut channel,
        commitment_scheme,
        proof.stark_proof.clone(),
    ) {
        Ok(()) => VerifyOutcome::Accepted,
        Err(e) => VerifyOutcome::Rejected(RejectionReason::CoreVerification(e.to_string())),
    }
}

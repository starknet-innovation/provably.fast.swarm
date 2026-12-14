//! Baseline proving under the strict profile.
//!
//! This deliberately does not call the upstream example prover. The example
//! absorbs no profile identity, so its receipts are not strict-profile receipts
//! and must not be promoted as such. The flow below mirrors the pinned example
//! step for step, with two differences: the profile identity and expected
//! statement are absorbed before any other channel operation, and the PCS
//! configuration comes from the evaluator rather than a caller argument.

use std::panic::{catch_unwind, AssertUnwindSafe};

use itertools::{chain, Itertools};
use stwo::core::channel::Blake2sChannel;
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{prove, CommitmentSchemeProver};
use stwo_constraint_framework::TraceLocationAllocator;
use stwo_examples::state_machine::components::{
    State, StateMachineComponents, StateMachineElements, StateMachineOp0Component,
    StateMachineOp1Component, StateMachineProof, StateMachineStatement0, StateMachineStatement1,
    StateTransitionEval,
};
use stwo_examples::state_machine::gen::{gen_interaction_trace, gen_trace};

use crate::error::ProveError;
use crate::profile::{ExpectedStatement, StrictProfile};

/// A receipt plus the statement the evaluator will later hand to the verifier
/// independently of the receipt itself.
pub struct StrictReceipt {
    pub expected: ExpectedStatement,
    pub proof: StateMachineProof<Blake2sMerkleHasher>,
}

/// Prove the pinned workload under `profile`.
///
/// The caller supplies only the initial state; the final state is derived from
/// the profile, so the statement is never prover-chosen even here.
pub fn prove_strict(
    profile: &StrictProfile,
    initial_state: State,
) -> Result<StrictReceipt, ProveError> {
    profile
        .validate()
        .map_err(|e| ProveError::InvalidProfile(e.to_string()))?;
    let minimum = LOG_N_LANES + 1;
    if profile.log_n_rows < minimum {
        return Err(ProveError::WorkloadTooSmall {
            log_n_rows: profile.log_n_rows,
            minimum,
        });
    }

    let expected = profile
        .expected_statement(initial_state)
        .map_err(|e| ProveError::InvalidProfile(e.to_string()))?;

    // The prover is evaluator-owned code, but it is still fallible; a panic here
    // is infrastructure, not a candidate verdict.
    let proof = catch_unwind(AssertUnwindSafe(|| {
        prove_inner(profile, initial_state, &expected)
    }))
    .map_err(|payload| ProveError::Infrastructure(describe_panic(&payload)))?;

    Ok(StrictReceipt { expected, proof })
}

fn prove_inner(
    profile: &StrictProfile,
    initial_state: State,
    expected: &ExpectedStatement,
) -> StateMachineProof<Blake2sMerkleHasher> {
    let (x_axis_log_rows, y_axis_log_rows) = profile
        .axis_log_rows()
        .expect("profile was validated before proving");
    let config: PcsConfig = profile.pcs;

    let mut channel = Blake2sChannel::default();

    // Identity first: every challenge drawn below depends on these bytes.
    profile.absorb_identity(&mut channel, expected);

    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(profile.log_n_rows + config.fri_config.log_blowup_factor + 1)
            .circle_domain()
            .half_coset,
    );

    config.mix_into(&mut channel);
    let mut commitment_scheme =
        CommitmentSchemeProver::<_, Blake2sMerkleChannel>::new(config, &twiddles);
    commitment_scheme.set_store_polynomials_coefficients();

    let mut intermediate_state = initial_state;
    let x_delta = 1u32
        .checked_shl(x_axis_log_rows)
        .expect("profile validation bounds the shift");
    intermediate_state[0] += stwo::core::fields::m31::M31::from_u32_unchecked(x_delta);

    let trace_op0 = gen_trace(x_axis_log_rows, initial_state, 0);
    let trace_op1 = gen_trace(y_axis_log_rows, intermediate_state, 1);

    // Preprocessed tree (empty for this workload).
    let tree_builder = commitment_scheme.tree_builder();
    tree_builder.commit(&mut channel);

    let stmt0 = StateMachineStatement0 {
        n: x_axis_log_rows,
        m: y_axis_log_rows,
    };
    stmt0.mix_into(&mut channel);

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(chain![trace_op0.clone(), trace_op1.clone()].collect_vec());
    tree_builder.commit(&mut channel);

    let lookup_elements = StateMachineElements::draw(&mut channel);

    let (interaction_trace_op0, claimed_sum_op0) =
        gen_interaction_trace(&trace_op0, 0, &lookup_elements);
    let (interaction_trace_op1, claimed_sum_op1) =
        gen_interaction_trace(&trace_op1, 1, &lookup_elements);

    let stmt1 = StateMachineStatement1 {
        x_axis_claimed_sum: claimed_sum_op0,
        y_axis_claimed_sum: claimed_sum_op1,
    };
    stmt1.mix_into(&mut channel);

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(chain![interaction_trace_op0, interaction_trace_op1].collect_vec());
    tree_builder.commit(&mut channel);

    let tree_span_provider = &mut TraceLocationAllocator::default();
    let component0 = StateMachineOp0Component::new(
        tree_span_provider,
        StateTransitionEval {
            log_n_rows: x_axis_log_rows,
            lookup_elements: lookup_elements.clone(),
            claimed_sum: claimed_sum_op0,
        },
        claimed_sum_op0,
    );
    let component1 = StateMachineOp1Component::new(
        tree_span_provider,
        StateTransitionEval {
            log_n_rows: y_axis_log_rows,
            lookup_elements,
            claimed_sum: claimed_sum_op1,
        },
        claimed_sum_op1,
    );
    let components = StateMachineComponents {
        component0,
        component1,
    };

    let stark_proof = prove(
        &components.component_provers(),
        &mut channel,
        commitment_scheme,
    )
    .expect("evaluator-owned baseline proving must succeed");

    StateMachineProof {
        public_input: [expected.initial, expected.final_state],
        stmt0,
        stmt1,
        stark_proof,
    }
}

pub(crate) fn describe_panic(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

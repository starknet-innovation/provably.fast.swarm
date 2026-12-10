//! Negative tests for `provably-fast-stwo-state-machine-v1`.
//!
//! Every vector listed under PR 4 in internal issue #1 has a test here. The
//! positive control comes first: a suite that only ever rejects proves nothing,
//! because a verifier that refuses everything passes every negative test.
//!
//! Proving is the expensive part, so the baseline receipt is produced once and
//! each vector mutates a rebuilt copy.

use provably_fast_artifacts::{
    digest, SourceIdentity, ToolchainIdentity, VerifierIdentity, WorkloadIdentity,
};
use std::sync::OnceLock;
use stwo::core::fields::m31::M31;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleHasher;
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo_examples::state_machine::components::{
    State, StateMachineProof, StateMachineStatement0, StateMachineStatement1,
};

use provably_fast_strict_profile::verify::guarded;
use provably_fast_strict_profile::{
    prove_strict, verify_strict, ExpectedStatement, ProfileArtifactInputs, RejectionReason, Status,
    StrictProfile, VerifyOutcome, MAX_LOG_N_ROWS, PCS_PARAMETER_SET_ID, PROFILE_ID, TOOLCHAIN_ID,
    TRANSCRIPT_ID, UPSTREAM_REVISION,
};

/// Smallest workload the SIMD backend accepts: the y-axis component is one
/// smaller than `log_n_rows`, and both must be at least `LOG_N_LANES`.
fn test_profile() -> StrictProfile {
    StrictProfile::v1(LOG_N_LANES + 1)
}

fn initial_state() -> State {
    [M31::from_u32_unchecked(0), M31::from_u32_unchecked(0)]
}

/// `StateMachineProof` is not `Clone`, and its fields are public, so vectors are
/// built by rebuilding the receipt and mutating one field.
fn rebuild(p: &StateMachineProof<Blake2sMerkleHasher>) -> StateMachineProof<Blake2sMerkleHasher> {
    StateMachineProof {
        public_input: p.public_input,
        stmt0: StateMachineStatement0 {
            n: p.stmt0.n,
            m: p.stmt0.m,
        },
        stmt1: StateMachineStatement1 {
            x_axis_claimed_sum: p.stmt1.x_axis_claimed_sum,
            y_axis_claimed_sum: p.stmt1.y_axis_claimed_sum,
        },
        stark_proof: p.stark_proof.clone(),
    }
}

fn baseline() -> (
    StrictProfile,
    ExpectedStatement,
    StateMachineProof<Blake2sMerkleHasher>,
) {
    static BASELINE: OnceLock<(
        StrictProfile,
        ExpectedStatement,
        StateMachineProof<Blake2sMerkleHasher>,
    )> = OnceLock::new();

    let (profile, expected, proof) = BASELINE.get_or_init(|| {
        let profile = test_profile();
        let receipt = prove_strict(&profile, initial_state()).expect("baseline must prove");
        (profile, receipt.expected, receipt.proof)
    });
    (*profile, *expected, rebuild(proof))
}

fn expect_rejected(outcome: &VerifyOutcome, code: &str) {
    match outcome {
        VerifyOutcome::Rejected(reason) => {
            assert_eq!(reason.code(), code, "wrong rejection reason: {outcome}")
        }
        other => panic!("expected rejection `{code}`, got {other}"),
    }
    assert_eq!(outcome.status(), Status::Rejected);
}

// ── positive control ─────────────────────────────────────────────────────────

#[test]
fn accepts_its_own_baseline() {
    let (profile, expected, proof) = baseline();
    let outcome = verify_strict(&profile, &expected, &proof);
    assert!(
        outcome.is_accepted(),
        "strict profile must accept its own baseline, got {outcome}"
    );
    // Acceptance is validity, never promotion.
    assert_eq!(outcome.status(), Status::ValidButNotPromoted);
    assert_eq!(outcome.reason_code(), None);
}

#[test]
fn profile_id_is_stable() {
    assert_eq!(PROFILE_ID, "provably-fast-stwo-state-machine-v1");
    assert_eq!(test_profile().profile_id, PROFILE_ID);
    assert_eq!(
        UPSTREAM_REVISION,
        "3e233e8fbb4cf2bedd33806960eb6980745f1b32"
    );
    assert_eq!(TOOLCHAIN_ID, "nightly-2026-01-15");
    assert_eq!(TRANSCRIPT_ID, "blake2s-strict-profile-v1");
    assert_eq!(PCS_PARAMETER_SET_ID, "pow20-blowup1-queries96-fold1-v1");
}

#[test]
fn profile_artifact_binds_all_evaluator_identities() {
    let hash = |value: char| core::iter::repeat_n(value, 64).collect::<String>();
    let inputs = ProfileArtifactInputs {
        source: SourceIdentity::sha256(hash('1')).unwrap(),
        toolchain: ToolchainIdentity::sha256(hash('2')).unwrap(),
        workload: WorkloadIdentity::sha256(hash('3')).unwrap(),
        verifier: VerifierIdentity::sha256(hash('4')).unwrap(),
    };
    let profile = test_profile();
    let artifact = profile.artifact(inputs);
    assert_eq!(artifact.profile_id, PROFILE_ID);
    assert_eq!(artifact.transcript_id, TRANSCRIPT_ID);
    assert_eq!(artifact.security_profile_id, PCS_PARAMETER_SET_ID);
    assert_eq!(digest(&artifact).unwrap().len(), 64);
}

#[test]
fn invalid_evaluator_profiles_fail_without_panicking() {
    let (mut profile, expected, proof) = baseline();

    profile.log_n_rows = 0;
    let outcome = verify_strict(&profile, &expected, &proof);
    assert!(matches!(outcome, VerifyOutcome::InfrastructureFailed(_)));
    assert!(profile.expected_statement(initial_state()).is_err());
    assert!(prove_strict(&profile, initial_state()).is_err());

    profile.log_n_rows = MAX_LOG_N_ROWS + 1;
    let outcome = verify_strict(&profile, &expected, &proof);
    assert!(matches!(outcome, VerifyOutcome::InfrastructureFailed(_)));
    assert!(profile.expected_statement(initial_state()).is_err());
    assert!(prove_strict(&profile, initial_state()).is_err());
}

#[test]
fn maximum_supported_statement_delta_is_representable() {
    let profile = StrictProfile::v1(MAX_LOG_N_ROWS);
    let expected = profile.expected_statement(initial_state()).unwrap();
    assert_eq!(expected.final_state[0].0, 1 << MAX_LOG_N_ROWS);
    assert_eq!(expected.final_state[1].0, 1 << (MAX_LOG_N_ROWS - 1));
}

// ── vector 1: wrong initial/final state ──────────────────────────────────────

#[test]
fn rejects_wrong_expected_final_state() {
    let (profile, expected, proof) = baseline();
    let wrong = ExpectedStatement {
        initial: expected.initial,
        final_state: [
            expected.final_state[0] + M31::from_u32_unchecked(1),
            expected.final_state[1],
        ],
    };
    expect_rejected(
        &verify_strict(&profile, &wrong, &proof),
        "prover_selected_statement",
    );
}

#[test]
fn rejects_wrong_expected_initial_state() {
    let (profile, expected, proof) = baseline();
    let wrong = ExpectedStatement {
        initial: [
            expected.initial[0] + M31::from_u32_unchecked(7),
            expected.initial[1],
        ],
        final_state: expected.final_state,
    };
    expect_rejected(
        &verify_strict(&profile, &wrong, &proof),
        "prover_selected_statement",
    );
}

// ── vector 2: prover-selected statement ──────────────────────────────────────

#[test]
fn rejects_prover_selected_statement() {
    let (profile, expected, proof) = baseline();
    let mut forged = rebuild(&proof);
    // The candidate rewrites what it claims to have proved.
    forged.public_input = [
        [M31::from_u32_unchecked(42), M31::from_u32_unchecked(42)],
        [M31::from_u32_unchecked(99), M31::from_u32_unchecked(99)],
    ];
    expect_rejected(
        &verify_strict(&profile, &expected, &forged),
        "prover_selected_statement",
    );
}

// ── vector 3: weak configuration ─────────────────────────────────────────────

#[test]
fn rejects_weakened_query_count() {
    let (profile, expected, proof) = baseline();
    let mut weak = rebuild(&proof);
    weak.stark_proof.0.config.fri_config.n_queries = 14;
    let outcome = verify_strict(&profile, &expected, &weak);
    expect_rejected(&outcome, "security_profile_mismatch");
    match outcome {
        VerifyOutcome::Rejected(RejectionReason::SecurityProfileMismatch { field, .. }) => {
            assert_eq!(field, "fri_config.n_queries");
        }
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn rejects_weakened_blowup_factor() {
    let (profile, expected, proof) = baseline();
    let mut weak = rebuild(&proof);
    weak.stark_proof.0.config.fri_config.log_blowup_factor = 0;
    expect_rejected(
        &verify_strict(&profile, &expected, &weak),
        "security_profile_mismatch",
    );
}

#[test]
fn rejects_weakened_grinding() {
    let (profile, expected, proof) = baseline();
    let mut weak = rebuild(&proof);
    weak.stark_proof.0.config.pow_bits = 0;
    expect_rejected(
        &verify_strict(&profile, &expected, &weak),
        "security_profile_mismatch",
    );
}

/// Equality alone is not enough: a profile revision that weakened the target
/// while still matching its own receipts must also be refused. Here the profile
/// and the receipt agree, and the absolute floor is what rejects.
#[test]
fn floors_reject_a_weakened_profile_even_when_config_matches() {
    let (mut profile, expected, proof) = baseline();
    let mut weak = rebuild(&proof);

    let weakened = PcsConfig {
        pow_bits: 0,
        fri_config: stwo::core::fri::FriConfig {
            log_blowup_factor: 1,
            log_last_layer_degree_bound: 0,
            n_queries: 4,
            fold_step: 1,
        },
        lifting_log_size: None,
    };
    profile.pcs = weakened;
    weak.stark_proof.0.config = weakened;

    let outcome = verify_strict(&profile, &expected, &weak);
    expect_rejected(&outcome, "pcs_parameter_floor_violation");
    assert!(
        matches!(
            outcome,
            VerifyOutcome::Rejected(RejectionReason::PcsParameterFloorViolation { .. })
        ),
        "equality passed, so the floor must be what refuses"
    );
}

// ── vector 4: component / workload-shape substitution ────────────────────────

#[test]
fn rejects_component_shape_substitution() {
    let (profile, expected, proof) = baseline();
    let mut swapped = rebuild(&proof);
    swapped.stmt0.n += 1;
    let outcome = verify_strict(&profile, &expected, &swapped);
    expect_rejected(&outcome, "workload_shape_mismatch");
    match outcome {
        VerifyOutcome::Rejected(RejectionReason::WorkloadShapeMismatch { field, .. }) => {
            assert_eq!(field, "stmt0.n");
        }
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn rejects_receipt_verified_against_a_different_workload_size() {
    let (_, expected, proof) = baseline();
    let bigger = StrictProfile::v1(LOG_N_LANES + 2);
    // The receipt is genuine, but not for this profile's workload.
    expect_rejected(
        &verify_strict(&bigger, &expected, &proof),
        "workload_shape_mismatch",
    );
}

// ── vector 5: transcript / profile mismatch ──────────────────────────────────

/// A receipt bound to one statement cannot be re-aimed at another, because the
/// statement is absorbed into the transcript rather than merely compared. The
/// carried-statement check is bypassed here on purpose, so that the transcript
/// binding is what does the work.
#[test]
fn transcript_binds_the_statement_not_just_the_comparison() {
    let (profile, _expected, proof) = baseline();

    let other_initial = [M31::from_u32_unchecked(5), M31::from_u32_unchecked(9)];
    let other = profile.expected_statement(other_initial).unwrap();

    let mut retargeted = rebuild(&proof);
    retargeted.public_input = [other.initial, other.final_state];

    let outcome = verify_strict(&profile, &other, &retargeted);
    assert!(
        !outcome.is_accepted(),
        "a receipt must not verify against a statement it was not bound to, got {outcome}"
    );
    assert_eq!(outcome.status(), Status::Rejected);
}

// ── vector 6: malformed shape ────────────────────────────────────────────────

#[test]
fn rejects_missing_commitments() {
    let (profile, expected, proof) = baseline();
    let mut malformed = rebuild(&proof);
    malformed.stark_proof.0.commitments.pop();
    expect_rejected(
        &verify_strict(&profile, &expected, &malformed),
        "malformed_proof",
    );
}

#[test]
fn rejects_extra_commitments() {
    let (profile, expected, proof) = baseline();
    let mut malformed = rebuild(&proof);
    let dup = malformed.stark_proof.0.commitments[0];
    malformed.stark_proof.0.commitments.push(dup);
    expect_rejected(
        &verify_strict(&profile, &expected, &malformed),
        "malformed_proof",
    );
}

#[test]
fn rejects_tampered_claimed_sums() {
    let (profile, expected, proof) = baseline();
    let mut tampered = rebuild(&proof);
    tampered.stmt1.x_axis_claimed_sum +=
        stwo::core::fields::qm31::QM31::from_u32_unchecked(1, 0, 0, 0);
    let outcome = verify_strict(&profile, &expected, &tampered);
    assert!(
        !outcome.is_accepted(),
        "tampered claimed sums must not verify, got {outcome}"
    );
    assert_eq!(outcome.status(), Status::Rejected);
}

// ── vector 7: panic path is infrastructure, never rejection ──────────────────

#[test]
fn a_panic_is_infrastructure_not_a_rejection() {
    let outcome = guarded(|| panic!("synthetic fault inside verification"));
    match &outcome {
        VerifyOutcome::InfrastructureFailed(detail) => {
            assert!(
                detail.contains("synthetic fault"),
                "panic detail must be preserved, got {detail}"
            );
        }
        other => panic!("a panic must classify as INFRASTRUCTURE_FAILED, got {other}"),
    }
    assert_eq!(outcome.status(), Status::InfrastructureFailed);
    // The property that matters: a crash is never attributed to the candidate.
    assert_ne!(outcome.status(), Status::Rejected);
    assert!(!outcome.is_accepted());
}

#[test]
fn guard_passes_through_normal_outcomes() {
    assert!(guarded(|| VerifyOutcome::Accepted).is_accepted());
}

// ── vector 8: raw-example receipt substitution ───────────────────────────────

/// The upstream example prover absorbs no profile identity, so its transcript
/// diverges from the strict one at the first draw. A raw-example receipt must
/// never be promotable as a strict-profile receipt.
#[test]
fn rejects_raw_example_receipt() {
    use stwo::core::channel::Blake2sChannel;
    use stwo_examples::state_machine::prove_state_machine;

    let profile = test_profile();
    let initial = initial_state();
    let expected = profile.expected_statement(initial).unwrap();

    let mut channel = Blake2sChannel::default();
    let (_components, raw_proof, _summary) = prove_state_machine(
        profile.log_n_rows,
        initial,
        profile.pcs,
        &mut channel,
        false,
    );

    // Same statement, same configuration, same workload — only the absorption
    // differs.
    assert_eq!(raw_proof.public_input[0], expected.initial);
    assert_eq!(raw_proof.public_input[1], expected.final_state);

    let outcome = verify_strict(&profile, &expected, &raw_proof);
    assert!(
        !outcome.is_accepted(),
        "a raw-example receipt must not verify under the strict profile, got {outcome}"
    );
    assert_eq!(outcome.status(), Status::Rejected);

    // Divergence surfaces at the first challenge-dependent check rather than in
    // FRI: absorbing the profile identity changes the channel state, so the
    // lookup elements drawn here differ from the ones the raw prover used, and
    // the logup equation fails before the core verifier is reached. Either code
    // is a correct expression of the same transcript divergence.
    let code = outcome.reason_code().expect("a rejection carries a code");
    assert!(
        code == "statement_equation_failed" || code == "core_verification_failed",
        "expected a transcript-divergence rejection, got {code}"
    );
}

// ── status vocabulary ────────────────────────────────────────────────────────

#[test]
fn status_codes_match_the_artifact_contract() {
    assert_eq!(Status::Promoted.code(), "PROMOTED");
    assert_eq!(Status::ValidButNotPromoted.code(), "VALID_BUT_NOT_PROMOTED");
    assert_eq!(Status::Rejected.code(), "REJECTED");
    assert_eq!(Status::InfrastructureFailed.code(), "INFRASTRUCTURE_FAILED");
    assert_eq!(Status::Unsupported.code(), "UNSUPPORTED");
    assert_eq!(Status::Stale.code(), "STALE");
}

#[test]
fn pre_transcript_rejections_are_marked_as_such() {
    // A candidate refused before the transcript was touched was never measured.
    let (profile, expected, proof) = baseline();
    let mut weak = rebuild(&proof);
    weak.stark_proof.0.config.fri_config.n_queries = 1;
    match verify_strict(&profile, &expected, &weak) {
        VerifyOutcome::Rejected(reason) => assert!(
            reason.is_pre_transcript(),
            "a configuration mismatch is established before transcript processing"
        ),
        other => panic!("unexpected {other}"),
    }
}

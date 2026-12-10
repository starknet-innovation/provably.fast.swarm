use provably_fast_artifacts::*;

fn hash(byte: char) -> String {
    core::iter::repeat_n(byte, 64).collect()
}

fn profile() -> EvaluatorProfile {
    EvaluatorProfile {
        schema_version: SCHEMA_VERSION,
        profile_id: "provably-fast-stwo-state-machine-v1".into(),
        source: SourceIdentity::sha256(hash('1')).unwrap(),
        toolchain: ToolchainIdentity::sha256(hash('2')).unwrap(),
        workload: WorkloadIdentity::sha256(hash('3')).unwrap(),
        verifier: VerifierIdentity::sha256(hash('4')).unwrap(),
        transcript_id: "strict-profile-v1".into(),
        security_profile_id: "stated-parameters-v1".into(),
    }
}

fn promotion() -> PromotionDecision {
    let attempts = |start: u8| {
        (start..start + 3)
            .map(|byte| AttemptIdentity::sha256(format!("{byte:02x}").repeat(32)).unwrap())
            .collect()
    };
    let results = |start: u8| {
        (start..start + 3)
            .map(|byte| ResultIdentity::sha256(format!("{byte:02x}").repeat(32)).unwrap())
            .collect()
    };
    PromotionDecision {
        schema_version: SCHEMA_VERSION,
        authorization: AuthorizationIdentity::sha256(hash('a')).unwrap(),
        baseline_attempts: attempts(16),
        candidate_attempts: attempts(32),
        baseline_replays: results(48),
        candidate_replays: results(64),
        baseline_attestations: results(80),
        candidate_attestations: results(96),
        promotion_policy: PromotionPolicyIdentity::sha256(hash('8')).unwrap(),
        measurement_boundary: MeasurementBoundaryIdentity::sha256(hash('9')).unwrap(),
        max_spread_bps: 200,
        minimum_speedup_bps: 12_500,
        status: PromotionStatus::Promoted,
        reason_code: "all_gates_passed".into(),
    }
}

fn submission_limits() -> SubmissionBuildLimits {
    SubmissionBuildLimits {
        wall_time_secs: 600,
        cpu_time_secs: 300,
        memory_bytes: 8 * 1024 * 1024 * 1024,
        pids: 256,
        writable_bytes: 8 * 1024 * 1024 * 1024,
        output_bytes: 512 * 1024 * 1024,
        stdout_bytes: 1024 * 1024,
        stderr_bytes: 1024 * 1024,
    }
}

fn submission_policy() -> SubmissionPolicy {
    SubmissionPolicy {
        schema_version: SCHEMA_VERSION,
        authorization: AuthorizationIdentity::sha256(hash('a')).unwrap(),
        policy_id: "local-stwo-prover-edits-v1".into(),
        base_source: SourceIdentity::sha256(hash('b')).unwrap(),
        maximum_edit_surface: vec![
            "candidate-prover/src/fri.rs".into(),
            "candidate-prover/src/quotients.rs".into(),
        ],
        toolchain: ToolchainIdentity::sha256(hash('c')).unwrap(),
        rootfs: ResultIdentity::sha256(hash('d')).unwrap(),
        dependency_snapshot: ResultIdentity::sha256(hash('e')).unwrap(),
        build_program: ResultIdentity::sha256(hash('f')).unwrap(),
        build_argv: vec!["build".into(), "--release".into(), "--locked".into()],
        build_environment: vec![
            ("CARGO_INCREMENTAL".into(), "0".into()),
            ("SOURCE_DATE_EPOCH".into(), "0".into()),
        ],
        target: "x86_64-unknown-linux-musl".into(),
        output_path: "target/worker".into(),
        limits: submission_limits(),
    }
}

fn candidate_submission() -> CandidateSubmission {
    let policy = submission_policy();
    CandidateSubmission {
        schema_version: SCHEMA_VERSION,
        policy: SubmissionPolicyIdentity::sha256(digest(&policy).unwrap()).unwrap(),
        base_source: policy.base_source,
        declared_edit_surface: vec!["candidate-prover/src/fri.rs".into()],
        files: vec![SubmissionFile {
            path: "candidate-prover/src/fri.rs".into(),
            contents: ResultIdentity::sha256(hash('1')).unwrap(),
            bytes: 128,
        }],
        agent: "local-agent-1".into(),
        model: "self-reported-model".into(),
    }
}

#[test]
fn submission_policy_and_candidate_round_trip_canonically() {
    let policy = submission_policy();
    let policy_bytes = encode(&policy).unwrap();
    assert_eq!(decode::<SubmissionPolicy>(&policy_bytes).unwrap(), policy);

    let submission = candidate_submission();
    let submission_bytes = encode(&submission).unwrap();
    assert_eq!(
        decode::<CandidateSubmission>(&submission_bytes).unwrap(),
        submission
    );
    assert!(matches!(
        decode::<SubmissionPolicy>(&submission_bytes),
        Err(ArtifactError::WrongType { .. })
    ));
}

#[test]
fn submission_paths_are_portable_sorted_and_exact() {
    for invalid in [
        "/absolute.rs",
        "../escape.rs",
        "a/../escape.rs",
        "a//b.rs",
        "a/./b.rs",
        "a\\b.rs",
        "candidato/á.rs",
        "C:/drive.rs",
    ] {
        let mut submission = candidate_submission();
        submission.declared_edit_surface[0] = invalid.into();
        submission.files[0].path = invalid.into();
        assert_eq!(
            encode(&submission),
            Err(ArtifactError::InvalidField("declared_edit_surface")),
            "accepted non-canonical path {invalid:?}"
        );
    }

    let mut duplicate = candidate_submission();
    duplicate
        .declared_edit_surface
        .push("candidate-prover/src/fri.rs".into());
    duplicate.files.push(duplicate.files[0].clone());
    assert!(encode(&duplicate).is_err());

    let mut mismatch = candidate_submission();
    mismatch.files[0].path = "candidate-prover/src/quotients.rs".into();
    assert_eq!(
        encode(&mismatch),
        Err(ArtifactError::InvalidField("declared_edit_surface"))
    );

    let mut unsorted_policy = submission_policy();
    unsorted_policy.maximum_edit_surface.reverse();
    assert_eq!(
        encode(&unsorted_policy),
        Err(ArtifactError::InvalidField("maximum_edit_surface"))
    );
}

#[test]
fn submission_sizes_labels_environment_and_limits_fail_closed() {
    let mut zero_file = candidate_submission();
    zero_file.files[0].bytes = 0;
    assert_eq!(
        encode(&zero_file),
        Err(ArtifactError::SizeLimit("submission_file"))
    );

    let mut oversized = candidate_submission();
    oversized.files[0].bytes = MAX_SUBMISSION_FILE_BYTES + 1;
    assert_eq!(
        encode(&oversized),
        Err(ArtifactError::SizeLimit("submission_file"))
    );

    let mut long_agent = candidate_submission();
    long_agent.agent = "a".repeat(MAX_SUBMISSION_LABEL_BYTES + 1);
    assert_eq!(
        encode(&long_agent),
        Err(ArtifactError::InvalidField("agent"))
    );

    let mut injected_label = candidate_submission();
    injected_label.model = "model\nforged-result".into();
    assert_eq!(
        encode(&injected_label),
        Err(ArtifactError::InvalidField("model"))
    );

    let mut no_argv = submission_policy();
    no_argv.build_argv.clear();
    assert_eq!(
        encode(&no_argv),
        Err(ArtifactError::InvalidField("build_argv"))
    );

    let mut duplicate_env = submission_policy();
    duplicate_env.build_environment = vec![
        ("RUSTFLAGS".into(), "-Copt-level=3".into()),
        ("RUSTFLAGS".into(), "-Copt-level=2".into()),
    ];
    assert_eq!(
        encode(&duplicate_env),
        Err(ArtifactError::InvalidField("build_environment"))
    );

    let mut zero_limit = submission_policy();
    zero_limit.limits.wall_time_secs = 0;
    assert_eq!(
        encode(&zero_limit),
        Err(ArtifactError::InvalidField("submission_limits"))
    );
}

#[test]
fn encoding_refuses_cumulative_artifact_growth_past_the_decoder_ceiling() {
    let mut policy = submission_policy();
    policy.maximum_edit_surface = (0..300)
        .map(|index| format!("candidate-prover/{index:04}/{}.rs", "a".repeat(60_000)))
        .collect();
    assert_eq!(encode(&policy), Err(ArtifactError::SizeLimit("bytes")));
}

#[test]
fn display_metadata_is_digest_bound_data() {
    let mut submission = candidate_submission();
    let original = digest(&submission).unwrap();
    submission.agent = "$(touch_should_never_run)".into();
    submission.model = "model; rm_not_a_command".into();
    let bytes = encode(&submission).unwrap();
    assert_eq!(decode::<CandidateSubmission>(&bytes).unwrap(), submission);
    assert_ne!(digest(&submission).unwrap(), original);
}

#[test]
fn policy_and_base_substitutions_change_submission_identity() {
    let mut substituted_policy = candidate_submission();
    substituted_policy.policy = SubmissionPolicyIdentity::sha256(hash('9')).unwrap();
    assert_ne!(
        digest(&substituted_policy).unwrap(),
        digest(&candidate_submission()).unwrap()
    );

    let mut substituted_base = candidate_submission();
    substituted_base.base_source = SourceIdentity::sha256(hash('8')).unwrap();
    assert_ne!(
        digest(&substituted_base).unwrap(),
        digest(&candidate_submission()).unwrap()
    );
}

#[test]
fn canonical_round_trip_and_digest_are_deterministic() {
    let artifact = profile();
    let bytes = encode(&artifact).unwrap();
    assert_eq!(decode::<EvaluatorProfile>(&bytes).unwrap(), artifact);
    assert_eq!(digest(&artifact).unwrap(), digest(&artifact).unwrap());
}

#[test]
fn reservation_and_terminal_artifacts_round_trip_and_are_type_separated() {
    let authorization = AuthorizationIdentity::sha256(hash('a')).unwrap();
    let reservation = AttemptReservation {
        schema_version: SCHEMA_VERSION,
        authorization: authorization.clone(),
        side: CampaignSide::Candidate,
        ordinal: 7,
        nonce: [0x42; 32],
    };
    let reservation_bytes = encode(&reservation).unwrap();
    assert_eq!(
        decode::<AttemptReservation>(&reservation_bytes).unwrap(),
        reservation
    );
    assert!(matches!(
        decode::<ReservationFailure>(&reservation_bytes),
        Err(ArtifactError::WrongType { .. })
    ));

    let terminal = ReservationFailure {
        schema_version: SCHEMA_VERSION,
        reservation: ResultIdentity::sha256(hash('b')).unwrap(),
        authorization,
        side: CampaignSide::Candidate,
        ordinal: 7,
        status: ReservationFailureStatus::InfrastructureFailed,
        reason_code: "worker_lost".into(),
    };
    let terminal_bytes = encode(&terminal).unwrap();
    assert_eq!(
        decode::<ReservationFailure>(&terminal_bytes).unwrap(),
        terminal
    );
    assert!(matches!(
        decode::<AttemptReservation>(&terminal_bytes),
        Err(ArtifactError::WrongType { .. })
    ));
}

#[test]
fn reservation_artifacts_reject_zero_ordinals_and_empty_tokens() {
    let mut reservation = AttemptReservation {
        schema_version: SCHEMA_VERSION,
        authorization: AuthorizationIdentity::sha256(hash('a')).unwrap(),
        side: CampaignSide::Baseline,
        ordinal: 1,
        nonce: [0x24; 32],
    };
    reservation.ordinal = 0;
    assert_eq!(
        encode(&reservation),
        Err(ArtifactError::InvalidField("ordinal"))
    );
    reservation.ordinal = 1;
    reservation.nonce = [0; 32];
    assert_eq!(
        encode(&reservation),
        Err(ArtifactError::InvalidField("reservation_nonce"))
    );
}

#[test]
fn rejects_deleted_or_truncated_field() {
    let mut bytes = encode(&profile()).unwrap();
    bytes.truncate(bytes.len() - 3);
    assert_eq!(
        decode::<EvaluatorProfile>(&bytes),
        Err(ArtifactError::Truncated)
    );
}

#[test]
fn field_reordering_changes_the_expected_digest() {
    let artifact = profile();
    let expected = digest(&artifact).unwrap();
    let mut reordered = artifact;
    let source = reordered.source.hex();
    let verifier = reordered.verifier.hex();
    reordered.source = SourceIdentity::sha256(verifier).unwrap();
    reordered.verifier = VerifierIdentity::sha256(source).unwrap();
    let bytes = encode(&reordered).unwrap();
    assert_eq!(
        decode_expected::<EvaluatorProfile>(&bytes, &expected),
        Err(ArtifactError::InvalidField("expected_digest"))
    );
}

#[test]
fn rejects_unknown_or_duplicate_trailing_fields() {
    let mut unknown = encode(&profile()).unwrap();
    unknown.extend_from_slice(b"extra-field");
    assert_eq!(
        decode::<EvaluatorProfile>(&unknown),
        Err(ArtifactError::TrailingBytes)
    );

    let mut duplicate = encode(&profile()).unwrap();
    let profile_id = b"provably-fast-stwo-state-machine-v1";
    duplicate.extend_from_slice(&(profile_id.len() as u32).to_be_bytes());
    duplicate.extend_from_slice(profile_id);
    assert_eq!(
        decode::<EvaluatorProfile>(&duplicate),
        Err(ArtifactError::TrailingBytes)
    );
}

#[test]
fn rejects_unknown_type_and_schema_version() {
    let mut wrong_type = encode(&profile()).unwrap();
    wrong_type[4] = 255;
    assert_eq!(
        decode::<EvaluatorProfile>(&wrong_type),
        Err(ArtifactError::WrongType {
            expected: 1,
            actual: 255
        })
    );

    let mut wrong = profile();
    wrong.schema_version = SCHEMA_VERSION + 1;
    assert_eq!(
        encode(&wrong),
        Err(ArtifactError::UnsupportedSchema(SCHEMA_VERSION + 1))
    );
}

#[test]
fn rejects_unknown_profile_and_profile_substitution() {
    let mut unknown = profile();
    unknown.profile_id.clear();
    assert_eq!(
        encode(&unknown),
        Err(ArtifactError::InvalidField("profile_id"))
    );

    let baseline = profile();
    let expected = digest(&baseline).unwrap();
    let mut substituted = baseline;
    substituted.profile_id = "different-profile".into();
    let bytes = encode(&substituted).unwrap();
    assert_eq!(
        decode_expected::<EvaluatorProfile>(&bytes, &expected),
        Err(ArtifactError::InvalidField("expected_digest"))
    );
}

#[test]
fn rejects_stale_verifier_and_workload_digests() {
    let original = profile();
    let expected = digest(&original).unwrap();
    let mut stale_verifier = original.clone();
    stale_verifier.verifier = VerifierIdentity::sha256(hash('5')).unwrap();
    assert!(verify_digest(&stale_verifier, &expected).is_err());
    let mut stale_workload = original;
    stale_workload.workload = WorkloadIdentity::sha256(hash('6')).unwrap();
    assert!(verify_digest(&stale_workload, &expected).is_err());
}

#[test]
fn verifier_to_profile_linkage_is_constructible_and_acyclic() {
    let verifier = VerifierManifest {
        schema_version: SCHEMA_VERSION,
        verifier_id: "strict-verifier-v1".into(),
        source: SourceIdentity::sha256(hash('7')).unwrap(),
    };
    let verifier_id = VerifierIdentity::sha256(digest(&verifier).unwrap()).unwrap();

    let mut linked = profile();
    linked.verifier = verifier_id;
    let encoded = encode(&linked).unwrap();
    assert_eq!(decode::<EvaluatorProfile>(&encoded).unwrap(), linked);
}

#[test]
fn rejects_cross_run_substitution_and_corruption() {
    let attempt_a = AttemptIdentity::sha256(hash('a')).unwrap();
    let attempt_b = AttemptIdentity::sha256(hash('b')).unwrap();
    let replay = ReplayResult {
        schema_version: SCHEMA_VERSION,
        attempt: attempt_a,
        profile: ProfileIdentity::sha256(hash('d')).unwrap(),
        verifier: VerifierIdentity::sha256(hash('e')).unwrap(),
        receipt: ResultIdentity::sha256(hash('f')).unwrap(),
        status: ReplayStatus::Valid,
        reason_code: None,
    };
    let expected = digest(&replay).unwrap();
    let mut substituted = replay;
    substituted.attempt = attempt_b;
    assert!(verify_digest(&substituted, &expected).is_err());
    let mut corrupted = encode(&substituted).unwrap();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(decode::<ReplayResult>(&corrupted).is_err());
}

#[test]
fn sha256_identity_rejects_uppercase_and_wrong_length() {
    assert!(SourceIdentity::sha256("A".repeat(64)).is_err());
    assert!(SourceIdentity::sha256("a".repeat(63)).is_err());
}

#[test]
fn promotion_round_trip_binds_every_repetition_and_policy() {
    let decision = promotion();
    let bytes = encode(&decision).unwrap();
    assert_eq!(decode::<PromotionDecision>(&bytes).unwrap(), decision);

    let expected = digest(&decision).unwrap();
    let mut reordered = decision.clone();
    reordered.baseline_attempts.swap(0, 1);
    assert_eq!(
        decode_expected::<PromotionDecision>(&encode(&reordered).unwrap(), &expected),
        Err(ArtifactError::InvalidField("expected_digest"))
    );

    let mut changed_policy = decision;
    changed_policy.minimum_speedup_bps += 1;
    assert!(verify_digest(&changed_policy, &expected).is_err());
}

#[test]
fn promotion_rejects_missing_mismatched_duplicate_and_cross_side_runs() {
    let mut too_short = promotion();
    too_short.baseline_attempts.pop();
    assert_eq!(
        encode(&too_short),
        Err(ArtifactError::InvalidField("promotion_repetitions"))
    );

    let mut duplicate = promotion();
    duplicate.baseline_attempts[1] = duplicate.baseline_attempts[0].clone();
    assert_eq!(
        encode(&duplicate),
        Err(ArtifactError::InvalidField("promotion_duplicates"))
    );

    let mut cross_side = promotion();
    cross_side.candidate_replays[0] = cross_side.baseline_replays[0].clone();
    assert_eq!(
        encode(&cross_side),
        Err(ArtifactError::InvalidField("promotion_duplicates"))
    );
}

#[test]
fn promotion_rejects_invalid_thresholds() {
    let mut zero_spread = promotion();
    zero_spread.max_spread_bps = 0;
    assert_eq!(
        encode(&zero_spread),
        Err(ArtifactError::InvalidField("max_spread_bps"))
    );

    let mut slowdown = promotion();
    slowdown.minimum_speedup_bps = 9_999;
    assert_eq!(
        encode(&slowdown),
        Err(ArtifactError::InvalidField("minimum_speedup_bps"))
    );
}

fn run_attempt() -> RunAttempt {
    RunAttempt {
        schema_version: SCHEMA_VERSION,
        authorization_id: "campaign".into(),
        ordinal: 1,
        profile: ProfileIdentity::sha256(hash('1')).unwrap(),
        candidate: CandidateIdentity::sha256(hash('2')).unwrap(),
        workload: WorkloadIdentity::sha256(hash('3')).unwrap(),
        verifier: VerifierIdentity::sha256(hash('4')).unwrap(),
        receipt: ResultIdentity::sha256(hash('5')).unwrap(),
        stdout: ResultIdentity::sha256(hash('6')).unwrap(),
        stderr: ResultIdentity::sha256(hash('7')).unwrap(),
        executable: ResultIdentity::sha256(hash('8')).unwrap(),
        host_facts: ResultIdentity::sha256(hash('9')).unwrap(),
        command: "honest-baseline-v1 deadbeef /out".into(),
        measurement_boundary: "checked-in-worker-v1".into(),
        elapsed_ns: 1,
        status: AttemptStatus::Completed,
    }
}

#[test]
fn run_attempt_rejects_oversized_strings() {
    // decode()'s Reader::string() already refuses any string over
    // MAX_STRING_BYTES; a directly-constructed RunAttempt - never having
    // round-tripped through decode, exactly the shape of a caller
    // reconstructing a record from stored artifacts - has no such guarantee
    // unless validate() (called first inside encode()) enforces it too.
    // Without this, encode() would fully serialize an arbitrarily large
    // string before any caller could reject the record on other grounds.
    // MAX_STRING_BYTES is a deliberately private implementation detail of
    // the codec, not part of the public contract - mirrored here as a
    // literal rather than widening that boundary for a test.
    const MAX_STRING_BYTES: usize = 64 * 1024;
    let oversized = "x".repeat(MAX_STRING_BYTES + 1);

    let mut bad_authorization_id = run_attempt();
    bad_authorization_id.authorization_id = oversized.clone();
    assert_eq!(
        encode(&bad_authorization_id),
        Err(ArtifactError::SizeLimit("string"))
    );

    let mut bad_command = run_attempt();
    bad_command.command = oversized.clone();
    assert_eq!(
        encode(&bad_command),
        Err(ArtifactError::SizeLimit("string"))
    );

    let mut bad_measurement_boundary = run_attempt();
    bad_measurement_boundary.measurement_boundary = oversized;
    assert_eq!(
        encode(&bad_measurement_boundary),
        Err(ArtifactError::SizeLimit("string"))
    );

    // A string exactly at the ceiling must still be accepted.
    let mut at_the_ceiling = run_attempt();
    at_the_ceiling.command = "x".repeat(MAX_STRING_BYTES);
    assert!(encode(&at_the_ceiling).is_ok());
}

fn replay_result() -> ReplayResult {
    ReplayResult {
        schema_version: SCHEMA_VERSION,
        attempt: AttemptIdentity::sha256(hash('1')).unwrap(),
        profile: ProfileIdentity::sha256(hash('2')).unwrap(),
        verifier: VerifierIdentity::sha256(hash('3')).unwrap(),
        receipt: ResultIdentity::sha256(hash('4')).unwrap(),
        status: ReplayStatus::Rejected,
        reason_code: Some("not_valid".into()),
    }
}

#[test]
fn replay_result_rejects_an_oversized_reason_code() {
    let mut oversized = replay_result();
    const MAX_STRING_BYTES: usize = 64 * 1024;
    oversized.reason_code = Some("x".repeat(MAX_STRING_BYTES + 1));
    assert_eq!(encode(&oversized), Err(ArtifactError::SizeLimit("string")));

    // Exactly at the ceiling must still be accepted, and None must never be
    // flagged regardless of the ceiling.
    let mut at_the_ceiling = replay_result();
    at_the_ceiling.reason_code = Some("x".repeat(MAX_STRING_BYTES));
    assert!(encode(&at_the_ceiling).is_ok());

    let mut none = replay_result();
    none.reason_code = None;
    assert!(encode(&none).is_ok());
}

#[test]
fn promotion_decision_binds_the_authorization_that_justified_it() {
    // Before authorization was a field here, two decisions produced under
    // completely different campaign keys - but sharing a RunAttempt.
    // authorization_id string, which is free-form and never itself
    // cryptographically bound - would have been byte-identical. Content-
    // addressed traversal starting from a PromotionDecision could not tell
    // which authorization justified it, and swapping the entire
    // authorization/attestation set for another key using the same ID would
    // have left this artifact's bytes and digest unchanged.
    let original = promotion();
    let mut different_authorization = original.clone();
    different_authorization.authorization = AuthorizationIdentity::sha256(hash('b')).unwrap();
    assert_ne!(
        encode(&original).unwrap(),
        encode(&different_authorization).unwrap()
    );
    assert_ne!(
        digest(&original).unwrap(),
        digest(&different_authorization).unwrap()
    );
}

#[test]
fn promotion_decision_binds_each_attempt_to_its_own_attestation() {
    // authorization alone names which key signed every attempt, but gives no
    // content-addressed path from an attempt to the specific signature that
    // authenticated it: a verifier could already fetch RunAttempt/
    // ReplayResult by their listed digests, but had no equally direct way to
    // fetch the matching AttemptAttestation without an external, undeclared
    // attempt-to-attestation index.
    let original = promotion();
    let mut different_attestations = original.clone();
    different_attestations.baseline_attestations = (0..original.baseline_attestations.len())
        .map(|i| ResultIdentity::sha256(format!("{:02x}", 0xc0 + i).repeat(32)).unwrap())
        .collect();
    assert_ne!(
        encode(&original).unwrap(),
        encode(&different_attestations).unwrap()
    );
    assert_ne!(
        digest(&original).unwrap(),
        digest(&different_attestations).unwrap()
    );
}

#[test]
fn promotion_decision_requires_one_attestation_per_attempt() {
    // The attestation lists must be exactly as long as, and disjoint the
    // same way as, the attempt/replay lists they parallel - a short list
    // would silently leave some attempts without a content-addressed
    // pointer to their attestation at all.
    let mut too_few = promotion();
    too_few.baseline_attestations.pop();
    assert_eq!(
        encode(&too_few),
        Err(ArtifactError::InvalidField("promotion_repetitions"))
    );

    let mut shared_across_sides = promotion();
    shared_across_sides.candidate_attestations = shared_across_sides.baseline_attestations.clone();
    assert_eq!(
        encode(&shared_across_sides),
        Err(ArtifactError::InvalidField("promotion_duplicates"))
    );
}

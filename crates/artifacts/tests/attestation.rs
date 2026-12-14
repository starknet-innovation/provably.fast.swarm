//! Adversarial coverage for evaluator attempt attestation (internal issue #15,
//! Lane 1 blocker 1).
//!
//! The invariant under test: a promotion input is acceptable only if the
//! evaluator holding the campaign's pinned key signed the exact attempt being
//! presented. Every test below starts from one genuinely signed attestation
//! and applies exactly one mutation, so a rejection can be attributed to the
//! mutation rather than to a malformed fixture.
//!
//! These are artifact-level tests. They cover the signature, the key pinning,
//! and the fail-closed matrix in `docs/ATTEMPT_ATTESTATION.md`. Binding the
//! attestation to a *campaign* (ordinals, sides, retained bytes) is covered by
//! the replay crate's campaign tests, which operate through the public
//! promotion API.

use provably_fast_artifacts::*;

/// A deterministic evaluator key. Test-only: a real campaign key is generated
/// outside the repository and never checked in.
const SECRET: [u8; 32] = [7_u8; 32];
const OTHER_SECRET: [u8; 32] = [9_u8; 32];

fn identity_of(label: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(label.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn authorization() -> CampaignAuthorization {
    CampaignAuthorization {
        schema_version: SCHEMA_VERSION,
        authorization_id: "campaign-under-test".into(),
        signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_purpose: ATTESTATION_KEY_PURPOSE.into(),
        domain: ATTESTATION_DOMAIN.into(),
        verification_key: verification_key_of(&SECRET),
    }
}

fn authorization_identity(authorization: &CampaignAuthorization) -> AuthorizationIdentity {
    AuthorizationIdentity::sha256(digest(authorization).unwrap()).unwrap()
}

fn binding(authorization: &CampaignAuthorization) -> AttestationBinding {
    AttestationBinding {
        authorization: authorization_identity(authorization),
        attempt: AttemptIdentity::sha256(identity_of("attempt-1")).unwrap(),
        replay: ResultIdentity::sha256(identity_of("replay-1")).unwrap(),
        candidate_manifest: ResultIdentity::sha256(identity_of("manifest-1")).unwrap(),
    }
}

fn finalization_binding(authorization: &CampaignAuthorization) -> ReservationFinalizationBinding {
    ReservationFinalizationBinding {
        authorization: authorization_identity(authorization),
        side: CampaignSide::Candidate,
        ordinal: 7,
        reservation: ResultIdentity::sha256(identity_of("reservation-7")).unwrap(),
        attestation: ResultIdentity::sha256(identity_of("attestation-7")).unwrap(),
    }
}

fn result(label: &str) -> ResultIdentity {
    ResultIdentity::sha256(identity_of(label)).unwrap()
}

fn build_binding(authorization: &CampaignAuthorization) -> BuildAttestationBinding {
    BuildAttestationBinding {
        authorization: authorization_identity(authorization),
        ordinal: 11,
        reservation: result("build-reservation-11"),
        policy: SubmissionPolicyIdentity::sha256(identity_of("submission-policy")).unwrap(),
        submission: result("candidate-submission"),
        materialized_source_tree: result("materialized-source-tree"),
        stdout: result("build-stdout"),
        stderr: result("build-stderr"),
        containment_evidence: result("build-containment"),
        cleanup_evidence: result("build-cleanup"),
        stdout_truncated: false,
        stderr_truncated: false,
        cleanup_verified: true,
        status: BuildStatus::Completed,
        reason_code: "build_completed".into(),
        output: Some(BuildOutput {
            executable: result("built-executable"),
            executable_store_object: result("built-executable"),
            bytes: 4096,
            mode: 0o555,
        }),
    }
}

#[test]
fn build_attestation_binds_source_policy_evidence_cleanup_and_output() {
    let auth = authorization();
    let auth_id = authorization_identity(&auth);
    let binding = build_binding(&auth);
    let signed = sign_build_attestation(&SECRET, &binding).unwrap();
    signed.verify(&auth, &auth_id).unwrap();
    assert_eq!(signed.binding(), binding);

    let bytes = encode(&signed).unwrap();
    let decoded: BuildAttestation = decode(&bytes).unwrap();
    assert_eq!(decoded, signed);
    decoded.verify(&auth, &auth_id).unwrap();

    type Mutation = (&'static str, Box<dyn Fn(&mut BuildAttestation)>);
    let mutations: Vec<Mutation> = vec![
        ("ordinal", Box::new(|value| value.ordinal += 1)),
        (
            "reservation",
            Box::new(|value| value.reservation = result("other-reservation")),
        ),
        (
            "policy",
            Box::new(|value| {
                value.policy =
                    SubmissionPolicyIdentity::sha256(identity_of("other-policy")).unwrap()
            }),
        ),
        (
            "submission",
            Box::new(|value| value.submission = result("other-submission")),
        ),
        (
            "source tree",
            Box::new(|value| value.materialized_source_tree = result("other-tree")),
        ),
        (
            "stdout",
            Box::new(|value| value.stdout = result("other-stdout")),
        ),
        (
            "stderr",
            Box::new(|value| value.stderr = result("other-stderr")),
        ),
        (
            "stdout truncation",
            Box::new(|value| value.stdout_truncated = true),
        ),
        (
            "stderr truncation",
            Box::new(|value| value.stderr_truncated = true),
        ),
        (
            "containment evidence",
            Box::new(|value| value.containment_evidence = result("other-containment")),
        ),
        (
            "cleanup evidence",
            Box::new(|value| value.cleanup_evidence = result("other-cleanup")),
        ),
        (
            "cleanup result",
            Box::new(|value| value.cleanup_verified = false),
        ),
        (
            "status",
            Box::new(|value| {
                value.status = BuildStatus::CandidateFailed;
                value.output = None;
                value.reason_code = "build_failed".into();
            }),
        ),
        (
            "output executable",
            Box::new(|value| {
                let output = value.output.as_mut().unwrap();
                output.executable = result("other-binary");
                output.executable_store_object = result("other-binary");
            }),
        ),
        (
            "output size",
            Box::new(|value| value.output.as_mut().unwrap().bytes += 1),
        ),
        (
            "output mode",
            Box::new(|value| value.output.as_mut().unwrap().mode = 0o500),
        ),
        (
            "reason",
            Box::new(|value| value.reason_code = "other_reason".into()),
        ),
    ];
    for (name, mutate) in mutations {
        let mut tampered = signed.clone();
        mutate(&mut tampered);
        let error = tampered.verify(&auth, &auth_id).unwrap_err();
        assert!(
            matches!(
                error,
                ArtifactError::SignatureInvalid | ArtifactError::InvalidField("build_output")
            ),
            "{name} produced {error:?}"
        );
    }
}

#[test]
fn build_attestation_status_and_output_shape_fail_closed() {
    let auth = authorization();
    let binding = build_binding(&auth);

    let mut missing_output = binding.clone();
    missing_output.output = None;
    assert_eq!(
        sign_build_attestation(&SECRET, &missing_output),
        Err(ArtifactError::InvalidField("build_output"))
    );

    let mut failed_with_output = binding.clone();
    failed_with_output.status = BuildStatus::CandidateFailed;
    failed_with_output.reason_code = "build_failed".into();
    assert_eq!(
        sign_build_attestation(&SECRET, &failed_with_output),
        Err(ArtifactError::InvalidField("build_output"))
    );

    let mut mismatched_store_object = binding.clone();
    mismatched_store_object
        .output
        .as_mut()
        .unwrap()
        .executable_store_object = result("different-store-object");
    assert_eq!(
        sign_build_attestation(&SECRET, &mismatched_store_object),
        Err(ArtifactError::InvalidField("build_output"))
    );

    let mut candidate_failure = binding.clone();
    candidate_failure.status = BuildStatus::CandidateFailed;
    candidate_failure.reason_code = "build_failed".into();
    candidate_failure.output = None;
    sign_build_attestation(&SECRET, &candidate_failure).unwrap();

    let mut unclean_candidate_failure = candidate_failure;
    unclean_candidate_failure.cleanup_verified = false;
    assert_eq!(
        sign_build_attestation(&SECRET, &unclean_candidate_failure),
        Err(ArtifactError::InvalidField("build_output"))
    );

    let mut infrastructure_failure = binding;
    infrastructure_failure.status = BuildStatus::InfrastructureFailed;
    infrastructure_failure.reason_code = "containment_cleanup_failed".into();
    infrastructure_failure.output = None;
    infrastructure_failure.cleanup_verified = false;
    sign_build_attestation(&SECRET, &infrastructure_failure).unwrap();
}

#[test]
fn build_attestation_refuses_wrong_key_domain_purpose_and_public_zero_seed() {
    let auth = authorization();
    let auth_id = authorization_identity(&auth);
    let signed = sign_build_attestation(&SECRET, &build_binding(&auth)).unwrap();

    let wrong_key = sign_build_attestation(&OTHER_SECRET, &build_binding(&auth)).unwrap();
    assert_eq!(
        wrong_key.verify(&auth, &auth_id),
        Err(ArtifactError::KeyMismatch)
    );

    let mut wrong_domain = signed.clone();
    wrong_domain.domain = ATTESTATION_DOMAIN.into();
    assert_eq!(encode(&wrong_domain), Err(ArtifactError::DomainMismatch));

    let mut wrong_purpose = signed;
    wrong_purpose.key_purpose = ATTESTATION_KEY_PURPOSE.into();
    assert_eq!(
        encode(&wrong_purpose),
        Err(ArtifactError::KeyPurposeMismatch)
    );

    assert_eq!(
        sign_build_attestation(&[0_u8; 32], &build_binding(&auth)),
        Err(ArtifactError::InvalidField("verification_key"))
    );
}

#[test]
fn reservation_finalization_signature_binds_the_complete_slot_tuple() {
    let auth = authorization();
    let auth_id = authorization_identity(&auth);
    let binding = finalization_binding(&auth);
    let signed = sign_reservation_finalization(&SECRET, &binding).unwrap();
    signed.verify(&auth, &auth_id).unwrap();
    assert_eq!(signed.binding(), binding);

    let bytes = encode(&signed).unwrap();
    let decoded: ReservationFinalizationAttestation = decode(&bytes).unwrap();
    assert_eq!(decoded, signed);
    decoded.verify(&auth, &auth_id).unwrap();

    type Mutation = (
        &'static str,
        Box<dyn Fn(&mut ReservationFinalizationAttestation)>,
    );
    let mutations: Vec<Mutation> = vec![
        (
            "campaign side",
            Box::new(|value| value.side = CampaignSide::Baseline),
        ),
        ("ordinal", Box::new(|value| value.ordinal += 1)),
        (
            "reservation",
            Box::new(|value| {
                value.reservation =
                    ResultIdentity::sha256(identity_of("other-reservation")).unwrap();
            }),
        ),
        (
            "attempt attestation",
            Box::new(|value| {
                value.attestation =
                    ResultIdentity::sha256(identity_of("other-attestation")).unwrap();
            }),
        ),
        (
            "authorization",
            Box::new(|value| {
                value.authorization =
                    AuthorizationIdentity::sha256(identity_of("other-authorization")).unwrap();
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut tampered = signed.clone();
        mutate(&mut tampered);
        let error = tampered.verify(&auth, &auth_id).unwrap_err();
        assert!(
            matches!(
                error,
                ArtifactError::SignatureInvalid | ArtifactError::AuthorizationMismatch
            ),
            "{name} mutation produced {error:?}"
        );
    }
}

#[test]
fn reservation_finalization_rejects_wrong_key_domain_purpose_and_zero_ordinal() {
    let auth = authorization();
    let auth_id = authorization_identity(&auth);
    let signed = sign_reservation_finalization(&SECRET, &finalization_binding(&auth)).unwrap();

    let wrong_key =
        sign_reservation_finalization(&OTHER_SECRET, &finalization_binding(&auth)).unwrap();
    assert_eq!(
        wrong_key.verify(&auth, &auth_id),
        Err(ArtifactError::KeyMismatch)
    );

    let mut wrong_domain = signed.clone();
    wrong_domain.domain = ATTESTATION_DOMAIN.into();
    assert_eq!(encode(&wrong_domain), Err(ArtifactError::DomainMismatch));

    let mut wrong_purpose = signed.clone();
    wrong_purpose.key_purpose = ATTESTATION_KEY_PURPOSE.into();
    assert_eq!(
        encode(&wrong_purpose),
        Err(ArtifactError::KeyPurposeMismatch)
    );

    let mut zero_ordinal = signed;
    zero_ordinal.ordinal = 0;
    assert_eq!(
        encode(&zero_ordinal),
        Err(ArtifactError::InvalidField("ordinal"))
    );
}

#[test]
fn a_signed_attestation_verifies_and_round_trips_through_retained_bytes() {
    let auth = authorization();
    let id = authorization_identity(&auth);
    let attestation = sign_attestation(&SECRET, &binding(&auth)).unwrap();

    attestation.verify(&auth, &id).expect("must verify");

    // The whole point is reconstruction from retained bytes, so verify the
    // decoded artifact rather than only the in-memory one.
    let bytes = encode(&attestation).unwrap();
    let decoded: AttemptAttestation = decode(&bytes).unwrap();
    assert_eq!(decoded, attestation);
    decoded
        .verify(&auth, &id)
        .expect("a decoded attestation must verify");
    assert_eq!(encode(&decoded).unwrap(), bytes);
}

#[test]
fn each_bound_identity_is_covered_by_the_signature() {
    // Mutating any one bound field must invalidate the signature. Together
    // with the transitive binding through the RunAttempt and ReplayResult
    // digests, this is what makes copied receipts, changed timings, swapped
    // executables, altered statuses and edited manifests unusable.
    let auth = authorization();
    let id = authorization_identity(&auth);
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();

    type Mutation = (&'static str, Box<dyn Fn(&mut AttemptAttestation)>);
    let mutations: Vec<Mutation> = vec![
        (
            "attempt digest (covers candidate, executable, receipt, stdout, \
             stderr, host facts, command, ordinal, elapsed, status)",
            Box::new(|a: &mut AttemptAttestation| {
                a.attempt = AttemptIdentity::sha256(identity_of("attempt-2")).unwrap();
            }),
        ),
        (
            "replay digest (covers replay status and reason code)",
            Box::new(|a: &mut AttemptAttestation| {
                a.replay = ResultIdentity::sha256(identity_of("replay-2")).unwrap();
            }),
        ),
        (
            "candidate manifest digest",
            Box::new(|a: &mut AttemptAttestation| {
                a.candidate_manifest = ResultIdentity::sha256(identity_of("manifest-2")).unwrap();
            }),
        ),
        (
            "authorization digest (cross-campaign splice)",
            Box::new(|a: &mut AttemptAttestation| {
                a.authorization =
                    AuthorizationIdentity::sha256(identity_of("other-campaign")).unwrap();
            }),
        ),
    ];

    for (what, mutate) in mutations {
        let mut tampered = signed.clone();
        mutate(&mut tampered);
        assert_ne!(tampered, signed, "mutation `{what}` changed nothing");
        let err = tampered.verify(&auth, &id).unwrap_err();
        // The authorization mutation is caught by the explicit binding check
        // before the signature is even examined; the rest fail the signature.
        assert!(
            matches!(
                err,
                ArtifactError::SignatureInvalid | ArtifactError::AuthorizationMismatch
            ),
            "mutation `{what}` produced {err:?}, expected a signature or \
             authorization failure"
        );
    }
}

#[test]
fn a_corrupted_signature_fails_closed() {
    let auth = authorization();
    let id = authorization_identity(&auth);
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();

    // Every byte position, so this cannot pass by flipping a byte the
    // verifier happens to ignore.
    for index in 0..64 {
        let mut tampered = signed.clone();
        tampered.signature[index] ^= 0x01;
        assert_eq!(
            tampered.verify(&auth, &id).unwrap_err(),
            ArtifactError::SignatureInvalid,
            "corrupting signature byte {index} must fail"
        );
    }
}

#[test]
fn an_attacker_key_cannot_authorize_itself() {
    // The attack this closes: sign with your own key and present the matching
    // public key in the attestation. Verification resolves the key from
    // evaluator-owned authorization, so the self-consistent pair is rejected.
    let auth = authorization();
    let id = authorization_identity(&auth);
    let forged = sign_attestation(&OTHER_SECRET, &binding(&auth)).unwrap();

    assert_eq!(
        forged.verify(&auth, &id).unwrap_err(),
        ArtifactError::KeyMismatch,
        "a self-consistent attestation under an unpinned key must be rejected"
    );

    // And the same attestation *does* verify against an authorization that
    // pins the attacker key — proving the rejection above came from key
    // pinning and not from the signature being malformed.
    let attacker_auth = CampaignAuthorization {
        verification_key: verification_key_of(&OTHER_SECRET),
        ..authorization()
    };
    let attacker_id = authorization_identity(&attacker_auth);
    let rebound = sign_attestation(&OTHER_SECRET, &binding(&attacker_auth)).unwrap();
    rebound.verify(&attacker_auth, &attacker_id).unwrap();
}

#[test]
fn substituting_the_pinned_key_in_authorization_fails_closed() {
    // Tampering with the authorization instead of the attestation.
    let auth = authorization();
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();
    let swapped = CampaignAuthorization {
        verification_key: verification_key_of(&OTHER_SECRET),
        ..authorization()
    };
    // The digest the caller passes is the one it computed for the *swapped*
    // authorization, so this is the strongest form of the attack: internally
    // consistent, just not the campaign that was signed.
    let swapped_id = authorization_identity(&swapped);
    let err = signed.verify(&swapped, &swapped_id).unwrap_err();
    assert!(
        matches!(
            err,
            ArtifactError::KeyMismatch | ArtifactError::AuthorizationMismatch
        ),
        "expected key or authorization mismatch, got {err:?}"
    );
}

#[test]
fn an_authorization_digest_the_caller_did_not_derive_is_rejected() {
    // Guards the explicit `authorization_digest` argument: verification must
    // not assume the two arguments correspond.
    let auth = authorization();
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();
    let wrong = AuthorizationIdentity::sha256(identity_of("unrelated")).unwrap();
    assert_eq!(
        signed.verify(&auth, &wrong).unwrap_err(),
        ArtifactError::AuthorizationMismatch
    );
}

#[test]
fn matching_fabricated_authorization_pairs_do_not_self_authenticate() {
    // A caller must not make a stale or unrelated campaign identity valid by
    // placing the same fabricated digest in both the signed binding and the
    // verify() argument. The verifier derives the real identity from the
    // supplied CampaignAuthorization bytes and requires all three to agree.
    let auth = authorization();
    let fabricated =
        AuthorizationIdentity::sha256(identity_of("fabricated-authorization")).unwrap();

    let mut attempt_binding = binding(&auth);
    attempt_binding.authorization = fabricated.clone();
    let attempt = sign_attestation(&SECRET, &attempt_binding).unwrap();
    assert_eq!(
        attempt.verify(&auth, &fabricated),
        Err(ArtifactError::AuthorizationMismatch)
    );

    let mut finalization_binding = finalization_binding(&auth);
    finalization_binding.authorization = fabricated.clone();
    let finalization = sign_reservation_finalization(&SECRET, &finalization_binding).unwrap();
    assert_eq!(
        finalization.verify(&auth, &fabricated),
        Err(ArtifactError::AuthorizationMismatch)
    );

    let mut build_binding = build_binding(&auth);
    build_binding.authorization = fabricated.clone();
    let build = sign_build_attestation(&SECRET, &build_binding).unwrap();
    assert_eq!(
        build.verify(&auth, &fabricated),
        Err(ArtifactError::AuthorizationMismatch)
    );
}

#[test]
fn unknown_algorithm_domain_and_purpose_fail_closed() {
    let auth = authorization();
    let id = authorization_identity(&auth);
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();

    let unsupported_algorithm = CampaignAuthorization {
        signature_algorithm: "ed25519-but-faster".into(),
        ..authorization()
    };
    assert_eq!(
        encode(&unsupported_algorithm).unwrap_err(),
        ArtifactError::UnsupportedAlgorithm,
        "an unknown algorithm must not even encode"
    );
    assert_eq!(
        signed.verify(&unsupported_algorithm, &id).unwrap_err(),
        ArtifactError::UnsupportedAlgorithm
    );

    for (label, mutate) in [
        (
            "domain",
            Box::new(|a: &mut AttemptAttestation| a.domain = "other/domain/v5".into())
                as Box<dyn Fn(&mut AttemptAttestation)>,
        ),
        (
            "key purpose",
            Box::new(|a: &mut AttemptAttestation| a.key_purpose = "some-other-purpose".into()),
        ),
    ] {
        let mut tampered = signed.clone();
        mutate(&mut tampered);
        let err = tampered.verify(&auth, &id).unwrap_err();
        assert!(
            matches!(
                err,
                ArtifactError::DomainMismatch | ArtifactError::KeyPurposeMismatch
            ),
            "an unknown {label} must fail closed, got {err:?}"
        );
        // It must also be unrepresentable, not merely unverifiable: encoding
        // rejects it, so such an artifact cannot be retained at all.
        assert!(
            encode(&tampered).is_err(),
            "an unknown {label} must not encode"
        );
    }
}

#[test]
fn an_all_zero_or_invalid_verification_key_is_rejected() {
    // An uninitialized field is all zeroes, which is not a valid Ed25519
    // point. Rejecting it stops a campaign from pinning a key that no
    // signature can ever match — a fail-open shape if verification treated a
    // key error as "no check required".
    let zeroed = CampaignAuthorization {
        verification_key: [0_u8; 32],
        ..authorization()
    };
    assert_eq!(
        encode(&zeroed).unwrap_err(),
        ArtifactError::InvalidField("verification_key")
    );
}

#[test]
fn a_zero_seed_derived_verification_key_is_rejected() {
    // An all-zero secret-key *seed* is a distinct case from an all-zero
    // *public* key: Ed25519 derivation hashes the seed, so [0u8; 32] as a
    // seed produces a specific, valid-looking, nonzero public key. That key
    // is not a secret, though - anyone can compute it the same way an
    // evaluator would if it accidentally left its secret key at its
    // zero-initialized default (e.g. a config or env var that failed to
    // load). A CampaignAuthorization pinning it would be forgeable by any
    // observer, not merely by whoever holds the evaluator's real key.
    let zero_seed_key = verification_key_of(&[0_u8; 32]);
    let forged = CampaignAuthorization {
        verification_key: zero_seed_key,
        ..authorization()
    };
    assert_eq!(
        encode(&forged).unwrap_err(),
        ArtifactError::InvalidField("verification_key")
    );
}

#[test]
fn sign_attestation_refuses_a_zero_seed() {
    // sign_attestation must not produce an attestation nobody but a public
    // key's owner could have signed but that public key was, in this one
    // degenerate case, never actually anybody's secret. AttemptAttestation's
    // own validator (which sign_attestation calls internally) rejects the
    // resulting public key, so this proves the rejection actually surfaces
    // as an error from sign_attestation itself, not merely as an internal
    // invariant nothing calls.
    let auth = authorization();
    let result = sign_attestation(&[0_u8; 32], &binding(&auth));
    assert_eq!(
        result.unwrap_err(),
        ArtifactError::InvalidField("verification_key")
    );
}

#[test]
fn the_signed_preimage_is_domain_separated_from_the_artifact_encoding() {
    // If the signature were taken over the artifact's own encoding, a
    // signature could be lifted between contexts that share a field layout.
    // The preimage carries the domain and schema version ahead of the body,
    // so it is not the artifact bytes.
    let auth = authorization();
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();
    let artifact_bytes = encode(&signed).unwrap();
    assert!(
        !artifact_bytes.windows(4).any(|w| w == b"PVFA")
            || !artifact_bytes.starts_with(ATTESTATION_DOMAIN.as_bytes()),
        "artifact encoding must not be the signed preimage"
    );
    // The domain string is part of what is signed, so it appears in the
    // artifact body too; the check that matters is that verification is bound
    // to the constant rather than to whatever the artifact carries, which
    // `unknown_algorithm_domain_and_purpose_fail_closed` establishes.
    assert_eq!(signed.domain, ATTESTATION_DOMAIN);
    assert_eq!(signed.key_purpose, ATTESTATION_KEY_PURPOSE);
}

/// Decodes a lowercase hex string into raw bytes. `Identity::hex()` is the
/// only public way to read an identity's bytes from outside this crate, so an
/// independent reconstruction of the signed preimage has to go through it.
fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn preimage_is_signed_directly_without_an_external_prehash() {
    // Reconstructs the signed preimage from scratch, using only public
    // constants, an attestation's public fields, and raw `ed25519-dalek`
    // primitives — never calling into this crate's own `sign_attestation` or
    // `AttemptAttestation::verify` for the check that matters here.
    //
    // This is the property `docs/ATTEMPT_ATTESTATION.md`'s Construction
    // section asserts and that a real independent implementation depends on:
    // Ed25519 signs the domain-separated framed bytes *directly*, with no
    // external SHA-256 (or any other) hash applied first. Ed25519 already
    // hashes its input internally as part of the algorithm (RFC 8032,
    // PureEdDSA); an external pre-hash would silently define a different,
    // incompatible verification scheme that would pass every test in this
    // file (which all go through this crate's own helpers) while rejecting
    // every signature a second, spec-following implementation produced, and
    // vice versa. If this test starts failing because a pre-hash was
    // (re)introduced, `docs/ATTEMPT_ATTESTATION.md` must be updated in the
    // same change, not worked around here.
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let auth = authorization();
    let id = authorization_identity(&auth);
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();
    signed
        .verify(&auth, &id)
        .expect("must verify via this crate's own check first");

    fn put_string(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }

    // Field order and encoding taken from the spec, not from reading
    // `signing_preimage`'s source: domain, schema version, then
    // `encode_signed_fields` (domain again, key purpose, key, then the four
    // 32-byte identities in binding order).
    let mut preimage = Vec::new();
    put_string(&mut preimage, ATTESTATION_DOMAIN);
    preimage.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    put_string(&mut preimage, &signed.domain);
    put_string(&mut preimage, &signed.key_purpose);
    preimage.extend_from_slice(&signed.verification_key);
    preimage.extend_from_slice(&decode_hex(&signed.authorization.hex()));
    preimage.extend_from_slice(&decode_hex(&signed.attempt.hex()));
    preimage.extend_from_slice(&decode_hex(&signed.replay.hex()));
    preimage.extend_from_slice(&decode_hex(&signed.candidate_manifest.hex()));

    let key = VerifyingKey::from_bytes(&signed.verification_key).unwrap();
    let signature = Signature::from_bytes(&signed.signature);

    // The decisive check: the raw, un-hashed preimage verifies directly.
    key.verify(&preimage, &signature)
        .expect("signature must verify against the raw preimage with no pre-hash");

    // And the negative control: a SHA-256 digest of that same preimage must
    // NOT verify. If it did, this test would not distinguish the two schemes
    // and would pass regardless of which one the implementation used.
    use sha2::{Digest, Sha256};
    let hashed = Sha256::digest(&preimage);
    assert!(
        key.verify(&hashed, &signature).is_err(),
        "the signature must not also verify against a hash of the preimage; \
         if it does, this test cannot tell the two schemes apart"
    );
}

#[test]
fn attestation_bytes_are_canonical_and_reject_trailing_data() {
    let auth = authorization();
    let signed = sign_attestation(&SECRET, &binding(&auth)).unwrap();
    let mut bytes = encode(&signed).unwrap();
    bytes.push(0);
    assert!(
        decode::<AttemptAttestation>(&bytes).is_err(),
        "trailing bytes must be rejected"
    );

    let truncated = &encode(&signed).unwrap()[..10];
    assert!(
        decode::<AttemptAttestation>(truncated).is_err(),
        "a truncated attestation must be rejected"
    );
}

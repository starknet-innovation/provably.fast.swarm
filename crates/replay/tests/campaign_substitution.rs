//! Campaign-substitution adversarial coverage for `decide_promotion`
//! (internal issue #15), using only `provably-fast-replay`'s public API.
//!
//! Every test starts from one well-formed, self-consistent, promotable
//! campaign built by [`valid_campaign`], then applies exactly one targeted
//! mutation before calling [`decide_promotion`]. This proves the invariant
//! under test is what actually blocks promotion, not an incidental
//! side-effect of a malformed fixture — the same discipline the historical
//! prototype's own inline tests already used, extended here to the full
//! matrix internal issue #15 requires and exercised strictly through the public
//! contract external orchestration code (a future CLI) would actually call.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use provably_fast_artifacts::{
    encode, sign_attestation, verification_key_of, AttemptIdentity, AttemptStatus,
    AttestationBinding, AuthorizationIdentity, CampaignAuthorization, CandidateIdentity,
    MeasurementBoundaryIdentity, ProfileIdentity, PromotionPolicyIdentity, PromotionStatus,
    ReplayResult, ReplayStatus, ResultIdentity, RunAttempt, SourceIdentity, VerifierIdentity,
    WorkloadIdentity, ATTESTATION_DOMAIN, ATTESTATION_KEY_PURPOSE, SCHEMA_VERSION,
    SIGNATURE_ALGORITHM_ED25519,
};
use provably_fast_candidates::{CandidateKind, CandidateVerdict};
use provably_fast_replay::{
    decide_promotion, verify_retained_record, EvaluationRecord, ExecutableStore, PromotionContext,
    RecordVerification, COMMAND_GRAMMAR, MAX_CANDIDATE_OUTPUT_BYTES, MAX_EXECUTABLE_BYTES,
    MEASUREMENT_BOUNDARY,
};
use sha2::{Digest, Sha256};

static NEXT_UNIQUE: AtomicU64 = AtomicU64::new(0);

/// One genuinely verifiable receipt, proved once and shared by every fixture
/// in this file.
///
/// These fixtures previously carried `receipt-{ordinal}` placeholder bytes,
/// which is precisely how the missing promotion-time verification went
/// unnoticed: a placeholder hashes to a consistent digest, so every linkage
/// check passed and `valid_campaign_promotes` reported `PROMOTED` for a
/// campaign in which no proof existed at all. A fixture claiming `VALID` must
/// therefore carry a receipt that really verifies under the evaluator's
/// strict profile, or these tests cannot distinguish a working promotion gate
/// from an absent one.
///
/// Proving once costs roughly 0.45s in release and 9.3s in debug, and is
/// shared across the whole binary; the alternative of a committed proof blob
/// would be faster but could silently drift from the profile it is meant to
/// satisfy.
/// One real candidate run of a given kind, produced once per kind and shared
/// by every fixture that needs it.
///
/// It supplies four things the promotion path now re-derives rather than
/// trusts: a receipt that genuinely verifies, the candidate manifest bytes
/// those were produced under, the candidate identity that manifest itself
/// derives to, and the trusted base source both are bound to. Fabricating
/// any of them would make these fixtures unrepresentative of what
/// `run_candidate` can actually produce.
///
/// Named generically rather than `HonestRun` because this file now needs
/// two of these — [`honest_run`] and [`optimized_run`] — to exercise
/// `record_is_self_consistent`'s manifest-identity binding at all: that
/// check has nothing to compare against two attempts of the same kind
/// declaring the same identity, and `decide_promotion` already refuses that
/// shape on its own (`same_candidate_on_both_sides_cannot_promote`).
struct RealCandidateRun {
    base: SourceIdentity,
    manifest_bytes: Vec<u8>,
    receipt: Vec<u8>,
    candidate: CandidateIdentity,
}

/// The one base source identity every fixture in this file shares, so
/// [`honest_run`] and [`optimized_run`] are directly comparable as two sides
/// of the same campaign.
fn fixture_base() -> SourceIdentity {
    SourceIdentity::sha256("11".repeat(32)).expect("fixture base identity")
}

fn real_run(kind: CandidateKind) -> RealCandidateRun {
    let base = fixture_base();
    let output = provably_fast_candidates::run(kind, &base).expect("candidate must produce output");
    let candidate = provably_fast_candidates::expected_candidate_identity(kind, &base)
        .expect("evaluator-derived candidate identity");
    RealCandidateRun {
        manifest_bytes: encode(&output.manifest).expect("canonical manifest"),
        receipt: output.receipt,
        base,
        candidate,
    }
}

/// A real candidate run against a base other than [`fixture_base`] —
/// internally self-consistent on its own terms (its manifest's own derived
/// identity matches what a caller would attest it under, and its receipt
/// genuinely verifies), used only by
/// `a_manifest_naming_a_different_trusted_base_refuses_a_decision` to build
/// a record that passes every check except the one comparing a manifest's
/// declared base against the campaign's actual trusted base.
fn real_run_with_fabricated_base() -> RealCandidateRun {
    let base = SourceIdentity::sha256("22".repeat(32)).expect("fabricated base identity");
    let output = provably_fast_candidates::run(CandidateKind::Optimized, &base)
        .expect("candidate must produce output");
    let candidate =
        provably_fast_candidates::expected_candidate_identity(CandidateKind::Optimized, &base)
            .expect("evaluator-derived candidate identity");
    RealCandidateRun {
        manifest_bytes: encode(&output.manifest).expect("canonical manifest"),
        receipt: output.receipt,
        base,
        candidate,
    }
}

fn honest_run() -> &'static RealCandidateRun {
    static RUN: OnceLock<RealCandidateRun> = OnceLock::new();
    RUN.get_or_init(|| real_run(CandidateKind::Honest))
}

/// The second, genuinely distinct verifying candidate identity internal issue #15
/// blocker 3 added ([`CandidateKind::Optimized`]) — what makes it possible
/// for `valid_campaign` below to present two sides that are each real,
/// self-consistent evidence, rather than one real candidate reused under an
/// invented second label.
fn optimized_run() -> &'static RealCandidateRun {
    static RUN: OnceLock<RealCandidateRun> = OnceLock::new();
    RUN.get_or_init(|| real_run(CandidateKind::Optimized))
}

fn relation_drift_run() -> &'static RealCandidateRun {
    static RUN: OnceLock<RealCandidateRun> = OnceLock::new();
    RUN.get_or_init(|| real_run(CandidateKind::RelationDrift))
}

/// A deterministic evaluator signing key. A real campaign key is generated
/// outside the repository and never checked in.
const TEST_SECRET_KEY: [u8; 32] = [23_u8; 32];
const ATTACKER_SECRET_KEY: [u8; 32] = [24_u8; 32];

fn authorization_for(id: &str, secret: &[u8; 32]) -> CampaignAuthorization {
    CampaignAuthorization {
        schema_version: SCHEMA_VERSION,
        authorization_id: id.into(),
        signature_algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_purpose: ATTESTATION_KEY_PURPOSE.into(),
        domain: ATTESTATION_DOMAIN.into(),
        verification_key: verification_key_of(secret),
    }
}

fn campaign_authorization() -> CampaignAuthorization {
    authorization_for("campaign-auth", &TEST_SECRET_KEY)
}

fn authorization_identity(authorization: &CampaignAuthorization) -> AuthorizationIdentity {
    AuthorizationIdentity::sha256(provably_fast_artifacts::digest(authorization).unwrap()).unwrap()
}

/// Re-signs a record after a test has mutated it, so a test can distinguish
/// "this mutation breaks the signature" from "this mutation breaks a linkage
/// rule the signature does not cover". Without this, every mutation would be
/// caught by the signature and the older linkage invariants would stop being
/// exercised at all.
fn reattest(
    record: &mut EvaluationRecord,
    authorization: &CampaignAuthorization,
    secret: &[u8; 32],
) {
    record.attempt_bytes = encode(&record.attempt).unwrap();
    record.replay.attempt = attempt_id(&record.attempt_bytes);
    record.replay_bytes = encode(&record.replay).unwrap();
    record.attestation = sign_attestation(
        secret,
        &AttestationBinding {
            authorization: authorization_identity(authorization),
            attempt: attempt_id(&record.attempt_bytes),
            replay: result_id(&record.replay_bytes),
            candidate_manifest: result_id(&record.candidate_manifest),
        },
    )
    .unwrap();
    record.attestation_bytes = encode(&record.attestation).unwrap();
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn result_id(bytes: &[u8]) -> ResultIdentity {
    ResultIdentity::sha256(sha256_hex(bytes)).unwrap()
}

fn attempt_id(bytes: &[u8]) -> AttemptIdentity {
    AttemptIdentity::sha256(sha256_hex(bytes)).unwrap()
}

fn labeled_identity<T>(
    f: fn(String) -> Result<T, provably_fast_artifacts::ArtifactError>,
    label: &str,
) -> T {
    f(sha256_hex(label.as_bytes())).unwrap()
}

fn unique_dir(label: &str) -> PathBuf {
    let serial = NEXT_UNIQUE.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "pvfast-replay-campaign-test-{label}-{}-{}-{serial}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn fresh_store() -> ExecutableStore {
    ExecutableStore::open(&unique_dir("store").join("store")).unwrap()
}

fn staged_executable(store: &ExecutableStore, content_label: &str) -> ResultIdentity {
    let path = unique_dir("worker").join("worker");
    fs::write(&path, format!("fixture-worker-{content_label}").as_bytes()).unwrap();
    store
        .stage(&path, provably_fast_replay::MAX_EXECUTABLE_BYTES)
        .unwrap()
        .identity()
        .clone()
}

/// Builds one well-formed, mutually self-consistent [`EvaluationRecord`],
/// matching exactly what `record_is_self_consistent` checks: every claimed
/// digest is derived from the bytes actually carried, the replay's `attempt`
/// identity is the real digest of the encoded attempt, and the executable
/// identity resolves against `store`.
#[allow(clippy::too_many_arguments)]
fn record(
    store: &ExecutableStore,
    authorization: &CampaignAuthorization,
    ordinal: u32,
    profile: ProfileIdentity,
    workload: WorkloadIdentity,
    verifier: VerifierIdentity,
    run: &RealCandidateRun,
    executable: ResultIdentity,
    elapsed_ns: u64,
    status: ReplayStatus,
) -> EvaluationRecord {
    // Catches a test-authoring mistake, not a product invariant: every
    // fixture built by this helper must reference an executable identity
    // that was actually staged in the same store the resulting campaign will
    // be decided against.
    debug_assert!(
        store.verify(&executable, MAX_EXECUTABLE_BYTES).is_ok(),
        "test fixture references an executable identity never staged in this store"
    );
    let candidate = run.candidate.clone();
    let receipt = run.receipt.clone();
    let candidate_manifest = run.manifest_bytes.clone();
    let stdout = format!("stdout-{ordinal}").into_bytes();
    let stderr = format!("stderr-{ordinal}").into_bytes();
    let host_facts = b"os=test\narch=test\n".to_vec();
    let attempt = RunAttempt {
        schema_version: SCHEMA_VERSION,
        authorization_id: authorization.authorization_id.clone(),
        ordinal,
        profile: profile.clone(),
        candidate,
        workload,
        verifier: verifier.clone(),
        receipt: result_id(&receipt),
        stdout: result_id(&stdout),
        stderr: result_id(&stderr),
        executable,
        host_facts: result_id(&host_facts),
        command: COMMAND_GRAMMAR.into(),
        measurement_boundary: MEASUREMENT_BOUNDARY.into(),
        elapsed_ns,
        status: if status == ReplayStatus::Valid {
            AttemptStatus::Completed
        } else {
            AttemptStatus::Rejected
        },
    };
    let attempt_bytes = encode(&attempt).unwrap();
    let replay = ReplayResult {
        schema_version: SCHEMA_VERSION,
        attempt: attempt_id(&attempt_bytes),
        profile,
        verifier,
        receipt: attempt.receipt.clone(),
        status,
        reason_code: (status != ReplayStatus::Valid).then(|| "not_valid".into()),
    };
    let replay_bytes = encode(&replay).unwrap();
    let _ = (
        MeasurementBoundaryIdentity::sha256(sha256_hex(b"")),
        PromotionPolicyIdentity::sha256(sha256_hex(b"")),
    ); // keep these identity constructors linked for readability of imports
    let attestation = sign_attestation(
        &TEST_SECRET_KEY,
        &AttestationBinding {
            authorization: authorization_identity(authorization),
            attempt: attempt_id(&attempt_bytes),
            replay: result_id(&replay_bytes),
            candidate_manifest: result_id(&candidate_manifest),
        },
    )
    .unwrap();
    let attestation_bytes = encode(&attestation).unwrap();
    EvaluationRecord {
        attempt,
        attempt_bytes,
        replay,
        replay_bytes,
        stdout,
        stderr,
        receipt,
        candidate_manifest,
        host_facts,
        attestation,
        attestation_bytes,
    }
}

struct Campaign {
    store: ExecutableStore,
    authorization: CampaignAuthorization,
    baseline: Vec<EvaluationRecord>,
    candidate: Vec<EvaluationRecord>,
}

impl Campaign {
    fn context(&self) -> PromotionContext<'_> {
        PromotionContext {
            store: &self.store,
            authorization: &self.authorization,
            base_source: &honest_run().base,
        }
    }

    fn decide(
        &self,
    ) -> Result<provably_fast_artifacts::PromotionDecision, provably_fast_replay::ReplayError> {
        decide_promotion(
            &self.baseline,
            &self.candidate,
            500,
            12_500,
            &self.context(),
        )
    }
}

/// A minimal, fully valid, promotable three-repetition-per-side campaign: the
/// candidate side is ten times faster than the baseline side, comfortably
/// clearing the default 1.25x-style thresholds used by the tests below.
/// One campaign that satisfies every check `decide_promotion` performs.
///
/// Until internal issue #15 blocker 3 landed (`CandidateKind::Optimized`), this
/// fixture had to invent a second candidate identity out of thin air: the
/// corpus contained exactly one candidate that verified
/// (`CandidateKind::Honest`), and a real campaign could not present two
/// distinct *valid* candidate identities, which is what promotion requires.
/// It no longer does — `baseline` genuinely runs [`honest_run`] and
/// `candidate` genuinely runs [`optimized_run`], so this is a shape a real
/// campaign can now actually produce, verified end to end (against a real
/// `runc` container, not this file's hand-assembled records) by
/// `crates/replay/tests/reachable_candidate_promotion.rs`.
///
/// One property of this fixture is still not a property any real run could
/// have, and remains a load-bearing limitation rather than a convenience:
/// **it shares one receipt across every record, on both sides.** That is
/// accepted because the receipt check proves only that the bytes are a valid
/// proof of the pinned statement, which is identical for every attempt — so
/// all honest receipts are interchangeable and none is bound to the attempt
/// that recorded it. This fixture is therefore also a demonstration of that
/// gap: it is what an unauthenticated caller assembling a promotion from one
/// honest proof would look like.
///
/// Recorded as a non-claim in `crates/replay/README.md` and tracked on issue
/// internal #15. It does not weaken the substitution tests built on this fixture —
/// those assert that a *single* mutation flips promotion to a refusal, and
/// that implication holds regardless of this one.
fn valid_campaign() -> Campaign {
    let store = fresh_store();
    let authorization = campaign_authorization();
    let profile = labeled_identity(ProfileIdentity::sha256, "profile");
    let workload = labeled_identity(WorkloadIdentity::sha256, "workload");
    let verifier = labeled_identity(VerifierIdentity::sha256, "verifier");
    let baseline_exe = staged_executable(&store, "baseline");
    let candidate_exe = staged_executable(&store, "candidate");

    let baseline = (1..=3)
        .map(|ordinal| {
            record(
                &store,
                &campaign_authorization(),
                ordinal,
                profile.clone(),
                workload.clone(),
                verifier.clone(),
                honest_run(),
                baseline_exe.clone(),
                1_000_000 + u64::from(ordinal),
                ReplayStatus::Valid,
            )
        })
        .collect();
    let candidate = (4..=6)
        .map(|ordinal| {
            record(
                &store,
                &campaign_authorization(),
                ordinal,
                profile.clone(),
                workload.clone(),
                verifier.clone(),
                optimized_run(),
                candidate_exe.clone(),
                100_000 + u64::from(ordinal),
                ReplayStatus::Valid,
            )
        })
        .collect();
    Campaign {
        store,
        authorization,
        baseline,
        candidate,
    }
}

#[test]
fn valid_campaign_promotes() {
    let c = valid_campaign();
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Promoted);
}

#[test]
fn executable_change_within_baseline_repetitions_is_stale() {
    let mut c = valid_campaign();
    let other_exe = staged_executable(&c.store, "baseline-swapped-midway");
    // Rebuild the last baseline attempt with a different executable identity,
    // keeping every other field self-consistent so only this one property
    // changes.
    let swapped = record(
        &c.store,
        &c.authorization,
        c.baseline[2].attempt.ordinal,
        c.baseline[2].attempt.profile.clone(),
        c.baseline[2].attempt.workload.clone(),
        c.baseline[2].attempt.verifier.clone(),
        honest_run(),
        other_exe,
        c.baseline[2].attempt.elapsed_ns,
        ReplayStatus::Valid,
    );
    c.baseline[2] = swapped;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn executable_change_within_candidate_repetitions_is_stale() {
    let mut c = valid_campaign();
    let other_exe = staged_executable(&c.store, "candidate-swapped-midway");
    let swapped = record(
        &c.store,
        &c.authorization,
        c.candidate[1].attempt.ordinal,
        c.candidate[1].attempt.profile.clone(),
        c.candidate[1].attempt.workload.clone(),
        c.candidate[1].attempt.verifier.clone(),
        optimized_run(),
        other_exe,
        c.candidate[1].attempt.elapsed_ns,
        ReplayStatus::Valid,
    );
    c.candidate[1] = swapped;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn baseline_and_candidate_executables_may_differ_when_each_side_is_internally_constant() {
    // valid_campaign() already stages a different executable per side; the
    // fact that it promotes (see valid_campaign_promotes) already proves
    // this, but assert it explicitly as its own named property.
    let c = valid_campaign();
    assert_ne!(
        c.baseline[0].attempt.executable,
        c.candidate[0].attempt.executable
    );
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Promoted);
}

#[test]
fn corrupted_attempt_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].attempt_bytes.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_replay_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].replay_bytes.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_attestation_bytes_fail_linkage() {
    // The parsed `attestation` struct is untouched and still verifies; only
    // the retained `attestation_bytes` is corrupted. Without a canonical
    // re-encode check on this field specifically, this record would pass
    // every other check unchanged and promote, leaving a retained artifact
    // that cannot be replayed from the bytes actually stored.
    let mut c = valid_campaign();
    c.baseline[0].attestation_bytes.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_receipt_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].receipt.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_stdout_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].stdout.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_stderr_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].stderr.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn corrupted_host_facts_bytes_fail_linkage() {
    let mut c = valid_campaign();
    c.baseline[0].host_facts.push(0xff);
    assert!(c.decide().is_err());
}

#[test]
fn an_oversized_candidate_manifest_cannot_promote() {
    // A genuinely signed attestation's signature covers only
    // candidate_manifest's fixed-size digest, never its length or bytes -
    // it cannot stop a record-reconstructing caller from pairing that valid
    // signature with an arbitrarily large buffer. This is the end-to-end
    // correctness half of that: decide_promotion must still refuse it.
    // has_an_oversized_buffer's own unit test in crates/replay/src/lib.rs
    // covers the complementary property this black-box test cannot: that
    // rejection happens by length, before any hashing, not merely that it
    // eventually happens by some means - a genuine manifest is always well
    // under MAX_CANDIDATE_OUTPUT_BYTES, so at this modest a size over the
    // ceiling, hashing anyway would still be fast enough to reject
    // correctly, making wall-clock time an unreliable signal here.
    let mut c = valid_campaign();
    c.baseline[0].candidate_manifest = vec![0_u8; MAX_CANDIDATE_OUTPUT_BYTES + 1];
    assert!(c.decide().is_err());
}

#[test]
fn duplicate_ordinals_fail() {
    let mut c = valid_campaign();
    let duplicate_ordinal = c.baseline[0].attempt.ordinal;
    // Rebuild attempt[1] with attempt[0]'s ordinal, keeping everything else
    // (including attempt_bytes/replay linkage) internally self-consistent.
    let mutated = record(
        &c.store,
        &c.authorization,
        duplicate_ordinal,
        c.baseline[1].attempt.profile.clone(),
        c.baseline[1].attempt.workload.clone(),
        c.baseline[1].attempt.verifier.clone(),
        honest_run(),
        c.baseline[1].attempt.executable.clone(),
        c.baseline[1].attempt.elapsed_ns,
        ReplayStatus::Valid,
    );
    c.baseline[1] = mutated;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn out_of_order_ordinals_fail() {
    let mut c = valid_campaign();
    c.baseline.swap(0, 2);
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

/// Rebuilds `baseline[index]` with one field replaced, otherwise identical
/// and self-consistent, and asserts the campaign becomes `Stale`.
#[allow(clippy::too_many_arguments)]
/// For mutations that make a record unauthenticated in this campaign, which
/// must refuse to produce a decision rather than grade one.
fn assert_mismatch_refuses_a_decision(mutate: impl FnOnce(&Campaign) -> EvaluationRecord) {
    let mut c = valid_campaign();
    let mutated = mutate(&c);
    c.baseline[0] = mutated;
    assert!(
        c.decide().is_err(),
        "an unauthenticated record must refuse a decision, not be graded"
    );
}

fn assert_mismatch_is_stale(mutate: impl FnOnce(&Campaign) -> EvaluationRecord) {
    let mut c = valid_campaign();
    let mutated = mutate(&c);
    c.baseline[0] = mutated;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn mixed_authorization_fails() {
    // Strengthened by attestation. A record from another campaign used to be
    // caught by comparing `authorization_id` across the campaign, producing a
    // STALE decision. It is now caught earlier and harder: the record's
    // attestation is bound to the other campaign's authorization, so it fails
    // provenance and no decision is produced at all. Cross-campaign splicing
    // is an authentication failure, not a value disagreement.
    assert_mismatch_refuses_a_decision(|c| {
        record(
            &c.store,
            &authorization_for("different-auth", &TEST_SECRET_KEY),
            c.baseline[0].attempt.ordinal,
            c.baseline[0].attempt.profile.clone(),
            c.baseline[0].attempt.workload.clone(),
            c.baseline[0].attempt.verifier.clone(),
            honest_run(),
            c.baseline[0].attempt.executable.clone(),
            c.baseline[0].attempt.elapsed_ns,
            ReplayStatus::Valid,
        )
    });
}

#[test]
fn mixed_profile_fails() {
    assert_mismatch_is_stale(|c| {
        record(
            &c.store,
            &campaign_authorization(),
            c.baseline[0].attempt.ordinal,
            labeled_identity(ProfileIdentity::sha256, "a-different-profile"),
            c.baseline[0].attempt.workload.clone(),
            c.baseline[0].attempt.verifier.clone(),
            honest_run(),
            c.baseline[0].attempt.executable.clone(),
            c.baseline[0].attempt.elapsed_ns,
            ReplayStatus::Valid,
        )
    });
}

#[test]
fn mixed_workload_fails() {
    assert_mismatch_is_stale(|c| {
        record(
            &c.store,
            &campaign_authorization(),
            c.baseline[0].attempt.ordinal,
            c.baseline[0].attempt.profile.clone(),
            labeled_identity(WorkloadIdentity::sha256, "a-different-workload"),
            c.baseline[0].attempt.verifier.clone(),
            honest_run(),
            c.baseline[0].attempt.executable.clone(),
            c.baseline[0].attempt.elapsed_ns,
            ReplayStatus::Valid,
        )
    });
}

#[test]
fn mixed_verifier_fails() {
    assert_mismatch_is_stale(|c| {
        record(
            &c.store,
            &campaign_authorization(),
            c.baseline[0].attempt.ordinal,
            c.baseline[0].attempt.profile.clone(),
            c.baseline[0].attempt.workload.clone(),
            labeled_identity(VerifierIdentity::sha256, "a-different-verifier"),
            honest_run(),
            c.baseline[0].attempt.executable.clone(),
            c.baseline[0].attempt.elapsed_ns,
            ReplayStatus::Valid,
        )
    });
}

#[test]
fn mixed_host_facts_fails() {
    let mut c = valid_campaign();
    let mut mutated = c.baseline[0].clone();
    mutated.host_facts = b"os=different-host\n".to_vec();
    let attempt = RunAttempt {
        host_facts: result_id(&mutated.host_facts),
        ..mutated.attempt.clone()
    };
    mutated.attempt_bytes = encode(&attempt).unwrap();
    mutated.replay.attempt = attempt_id(&mutated.attempt_bytes);
    mutated.attempt = attempt;
    mutated.replay_bytes = encode(&mutated.replay).unwrap();
    // Re-sign: the mutation must be rejected by the campaign-consistency rule
    // under test, not merely because the signature went stale. This is the
    // stronger claim — even an evaluator that genuinely signed a record
    // disagreeing with the rest of its campaign cannot promote it.
    reattest(&mut mutated, &c.authorization, &TEST_SECRET_KEY);
    c.baseline[0] = mutated;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn mixed_command_grammar_fails() {
    let mut c = valid_campaign();
    let mut mutated = c.baseline[0].clone();
    let attempt = RunAttempt {
        command: "a-different-command-grammar".into(),
        ..mutated.attempt.clone()
    };
    mutated.attempt_bytes = encode(&attempt).unwrap();
    mutated.replay.attempt = attempt_id(&mutated.attempt_bytes);
    mutated.attempt = attempt;
    mutated.replay_bytes = encode(&mutated.replay).unwrap();
    // Re-sign: the mutation must be rejected by the campaign-consistency rule
    // under test, not merely because the signature went stale. This is the
    // stronger claim — even an evaluator that genuinely signed a record
    // disagreeing with the rest of its campaign cannot promote it.
    reattest(&mut mutated, &c.authorization, &TEST_SECRET_KEY);
    c.baseline[0] = mutated;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn mixed_measurement_boundary_fails() {
    let mut c = valid_campaign();
    let mut mutated = c.baseline[0].clone();
    let attempt = RunAttempt {
        measurement_boundary: "a-different-measurement-boundary".into(),
        ..mutated.attempt.clone()
    };
    mutated.attempt_bytes = encode(&attempt).unwrap();
    mutated.replay.attempt = attempt_id(&mutated.attempt_bytes);
    mutated.attempt = attempt;
    mutated.replay_bytes = encode(&mutated.replay).unwrap();
    // Re-sign: the mutation must be rejected by the campaign-consistency rule
    // under test, not merely because the signature went stale. This is the
    // stronger claim — even an evaluator that genuinely signed a record
    // disagreeing with the rest of its campaign cannot promote it.
    reattest(&mut mutated, &c.authorization, &TEST_SECRET_KEY);
    c.baseline[0] = mutated;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Stale);
    assert_eq!(decision.reason_code, "identity_mismatch");
}

#[test]
fn mixed_candidate_within_one_side_fails() {
    // A source-identity ("candidate") change within one side's own
    // repetitions is the same class of within-side constancy violation as an
    // executable-identity change, and is already covered by
    // `candidate_ids_match` in decide_promotion.
    assert_mismatch_is_stale(|c| {
        record(
            &c.store,
            &campaign_authorization(),
            c.baseline[0].attempt.ordinal,
            c.baseline[0].attempt.profile.clone(),
            c.baseline[0].attempt.workload.clone(),
            c.baseline[0].attempt.verifier.clone(),
            optimized_run(),
            c.baseline[0].attempt.executable.clone(),
            c.baseline[0].attempt.elapsed_ns,
            ReplayStatus::Valid,
        )
    });
}

#[test]
fn same_candidate_on_both_sides_cannot_promote() {
    let mut c = valid_campaign();
    // Both sides now genuinely run honest_run(): the point of this test is
    // that decide_promotion refuses two sides declaring the *same* real
    // candidate identity, not merely two sides sharing a label.
    c.candidate = (4..=6)
        .map(|ordinal| {
            record(
                &c.store,
                &c.authorization,
                ordinal,
                c.baseline[0].attempt.profile.clone(),
                c.baseline[0].attempt.workload.clone(),
                c.baseline[0].attempt.verifier.clone(),
                honest_run(),
                staged_executable(&c.store, "same-candidate-run"),
                100_000 + u64::from(ordinal),
                ReplayStatus::Valid,
            )
        })
        .collect();
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::ValidButNotPromoted);
    assert_eq!(decision.reason_code, "identical_candidate");
}

#[test]
fn incomplete_repetitions_cannot_promote() {
    let c = valid_campaign();
    let short_baseline = &c.baseline[..2];
    let result = decide_promotion(short_baseline, &c.candidate, 500, 12_500, &c.context());
    assert!(result.is_err());
}

#[test]
fn mismatched_repetition_counts_cannot_promote() {
    let c = valid_campaign();
    let short_candidate = &c.candidate[..2];
    let result = decide_promotion(&c.baseline, short_candidate, 500, 12_500, &c.context());
    assert!(result.is_err());
}

#[test]
fn unstable_repetitions_cannot_promote() {
    let mut c = valid_campaign();
    // Spread the candidate side's timings far past the 500 bps bound.
    for (i, r) in c.candidate.iter_mut().enumerate() {
        let elapsed = [10_000_u64, 200_000, 900_000][i];
        *r = record(
            &c.store,
            &c.authorization,
            r.attempt.ordinal,
            r.attempt.profile.clone(),
            r.attempt.workload.clone(),
            r.attempt.verifier.clone(),
            optimized_run(),
            r.attempt.executable.clone(),
            elapsed,
            ReplayStatus::Valid,
        );
    }
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::ValidButNotPromoted);
    assert_eq!(decision.reason_code, "unstable_measurement");
}

#[test]
fn infrastructure_failure_never_becomes_rejection_or_promotion() {
    let mut c = valid_campaign();
    let infra_failed = record(
        &c.store,
        &c.authorization,
        c.candidate[0].attempt.ordinal,
        c.candidate[0].attempt.profile.clone(),
        c.candidate[0].attempt.workload.clone(),
        c.candidate[0].attempt.verifier.clone(),
        optimized_run(),
        c.candidate[0].attempt.executable.clone(),
        c.candidate[0].attempt.elapsed_ns,
        ReplayStatus::InfrastructureFailed,
    );
    c.candidate[0] = infra_failed;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::InfrastructureFailed);
    assert_ne!(decision.status, PromotionStatus::Rejected);
    assert_ne!(decision.status, PromotionStatus::Promoted);
}

#[test]
fn a_rejected_repetition_is_rejected_not_promoted_or_infrastructure_failed() {
    let mut c = valid_campaign();
    let rejected = record(
        &c.store,
        &c.authorization,
        c.candidate[0].attempt.ordinal,
        c.candidate[0].attempt.profile.clone(),
        c.candidate[0].attempt.workload.clone(),
        c.candidate[0].attempt.verifier.clone(),
        optimized_run(),
        c.candidate[0].attempt.executable.clone(),
        c.candidate[0].attempt.elapsed_ns,
        ReplayStatus::Rejected,
    );
    c.candidate[0] = rejected;
    let decision = c.decide().unwrap();
    assert_eq!(decision.status, PromotionStatus::Rejected);
}

#[test]
fn a_signed_relation_drift_rejection_is_genuine_retained_evidence() {
    let store = fresh_store();
    let authorization = campaign_authorization();
    let executable = staged_executable(&store, "relation-drift-rejection");
    let mut rejected = record(
        &store,
        &authorization,
        1,
        labeled_identity(ProfileIdentity::sha256, "profile"),
        labeled_identity(WorkloadIdentity::sha256, "workload"),
        labeled_identity(VerifierIdentity::sha256, "verifier"),
        relation_drift_run(),
        executable,
        1_000_000,
        ReplayStatus::Rejected,
    );
    rejected.replay.reason_code = Some("edit_surface_violation".into());
    reattest(&mut rejected, &authorization, &TEST_SECRET_KEY);
    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &relation_drift_run().base,
    };

    assert_eq!(
        verify_retained_record(&context, &rejected).unwrap(),
        RecordVerification::Verified,
        "an evaluator-signed rejection bound to the trusted base is evidence, not a valid candidate"
    );
}

/// Rewrites `record`'s receipt to `bytes` and repairs **every** digest that
/// references it, so the resulting record is flawlessly self-consistent:
/// `attempt.receipt` is the true digest of the new bytes, `replay.receipt`
/// agrees with it, `replay.attempt` is the true digest of the re-encoded
/// attempt, and both encoded byte strings match their structs. Nothing about
/// linkage, ordering, identity, or stability is disturbed.
///
/// Every hash-linkage check therefore passes. The only thing that can reject
/// this record is actually decoding the receipt and verifying the proof.
fn substitute_receipt_with_consistent_linkage(record: &mut EvaluationRecord, bytes: Vec<u8>) {
    let digest = result_id(&bytes);
    record.receipt = bytes;
    record.attempt.receipt = digest.clone();
    record.attempt_bytes = encode(&record.attempt).unwrap();
    record.replay.receipt = digest;
    record.replay.attempt = attempt_id(&record.attempt_bytes);
    record.replay_bytes = encode(&record.replay).unwrap();
    // Re-attest for the same reason as above: these tests are about the
    // retained-receipt rule, so the record must be properly signed or the
    // signature would reject it first and prove nothing about receipts.
    reattest(record, &campaign_authorization(), &TEST_SECRET_KEY);
}

#[test]
fn a_campaign_claiming_valid_with_unverifiable_receipts_cannot_promote() {
    // The finding that reopened internal issue #15. Before promotion re-verified
    // proofs, `decide_promotion` accepted `ReplayStatus::Valid` on the
    // caller's word: nothing decoded the receipt, so hash-consistent
    // placeholder bytes promoted exactly like a real proof. This is the
    // executable-binding gap this issue exists to close, in its receipt form
    // — a digest proves which bytes were recorded, never that those bytes
    // are a valid proof.
    let mut c = valid_campaign();
    for (i, r) in c
        .baseline
        .iter_mut()
        .chain(c.candidate.iter_mut())
        .enumerate()
    {
        substitute_receipt_with_consistent_linkage(r, format!("receipt-{i}").into_bytes());
    }

    // Guard against a vacuous pass: the fixture must still satisfy every
    // linkage rule, so a failure here can only come from verification.
    for r in c.baseline.iter().chain(c.candidate.iter()) {
        assert_eq!(r.attempt.receipt, result_id(&r.receipt));
        assert_eq!(r.replay.receipt, r.attempt.receipt);
        assert_eq!(r.attempt_bytes, encode(&r.attempt).unwrap());
        assert_eq!(r.replay.attempt, attempt_id(&r.attempt_bytes));
        assert_eq!(r.replay_bytes, encode(&r.replay).unwrap());
        assert_eq!(r.replay.status, ReplayStatus::Valid);
        assert!(!matches!(
            provably_fast_candidates::verify_retained_receipt(&r.receipt),
            CandidateVerdict::Valid
        ));
    }

    let outcome = c.decide();
    match outcome {
        Err(_) => {}
        Ok(decision) => assert_ne!(
            decision.status,
            PromotionStatus::Promoted,
            "a campaign whose receipts do not verify must never promote"
        ),
    }
}

#[test]
fn one_unverifiable_receipt_among_valid_ones_blocks_promotion() {
    // Fail-closed must not require every receipt to be bad: a single
    // substituted repetition is enough to make the campaign unpromotable.
    let mut c = valid_campaign();
    substitute_receipt_with_consistent_linkage(&mut c.candidate[1], b"not-a-proof".to_vec());

    let outcome = c.decide();
    match outcome {
        Err(_) => {}
        Ok(decision) => assert_ne!(
            decision.status,
            PromotionStatus::Promoted,
            "one unverifiable repetition must block the whole campaign"
        ),
    }
}

#[test]
fn a_rejected_repetition_is_not_required_to_carry_a_verifiable_receipt() {
    // The complement of the two tests above: verification is demanded only
    // where a record claims VALID. A legitimately rejected repetition carries
    // no usable receipt, and requiring a valid proof from it would fail
    // closed on honest evidence rather than on substitution.
    let mut c = valid_campaign();
    let original = &c.candidate[0];
    let mut rejected = record(
        &c.store,
        &c.authorization,
        original.attempt.ordinal,
        original.attempt.profile.clone(),
        original.attempt.workload.clone(),
        original.attempt.verifier.clone(),
        optimized_run(),
        original.attempt.executable.clone(),
        original.attempt.elapsed_ns,
        ReplayStatus::Rejected,
    );
    substitute_receipt_with_consistent_linkage(&mut rejected, Vec::new());
    assert_eq!(rejected.replay.status, ReplayStatus::Rejected);

    // An empty receipt on a rejected record must not be read as a linkage or
    // verification failure: this must reach a decision, and that decision
    // must not be a promotion.
    c.candidate[0] = rejected;
    let decision = c
        .decide()
        .expect("rejected receipt must reach the campaign decision path");
    assert_eq!(decision.status, PromotionStatus::Rejected);
    assert_eq!(decision.reason_code, "strict_replay_failed");
}

// ---------------------------------------------------------------------------
// Attestation provenance (internal issue #15, Lane 1 blocker 1)
//
// The tests above establish that a campaign must be internally consistent.
// These establish something the older checks could not: that the evaluator
// holding this campaign's pinned key actually observed each attempt. Every one
// of them starts from a fully valid, fully attested campaign and breaks only
// the provenance, so a refusal is attributable to provenance alone.
//
// A refusal here is an `Err`, not a graded decision. An unauthenticated record
// is not a candidate that behaved badly; it is evidence the evaluator cannot
// vouch for, so no decision may be built from it at all.
// ---------------------------------------------------------------------------

#[test]
fn an_attestation_signed_by_an_unpinned_key_refuses_a_decision() {
    // The core forgery attempt: a caller with its own key produces perfectly
    // self-consistent records. Everything hashes correctly, the receipt really
    // verifies, and the signature is valid — under the wrong key.
    let mut c = valid_campaign();
    let mut forged = c.candidate[0].clone();
    reattest(&mut forged, &c.authorization, &ATTACKER_SECRET_KEY);
    c.candidate[0] = forged;
    assert!(
        c.decide().is_err(),
        "a record signed by an unpinned key must refuse a decision"
    );
}

#[test]
fn a_corrupted_attestation_signature_refuses_a_decision() {
    let mut c = valid_campaign();
    c.candidate[0].attestation.signature[0] ^= 0x01;
    c.candidate[0].attestation_bytes = encode(&c.candidate[0].attestation).unwrap();
    assert!(c.decide().is_err());
}

#[test]
fn an_attestation_reused_from_another_attempt_refuses_a_decision() {
    // Replaying a genuine signature onto a different attempt. The signature
    // itself is valid and made by the right key; it simply attests something
    // else, which the per-record binding check catches.
    let mut c = valid_campaign();
    let borrowed = c.candidate[1].attestation.clone();
    c.candidate[0].attestation = borrowed;
    c.candidate[0].attestation_bytes = encode(&c.candidate[0].attestation).unwrap();
    assert!(
        c.decide().is_err(),
        "an attestation for a different attempt must not satisfy this one"
    );
}

#[test]
fn fabricated_timings_cannot_survive_attestation() {
    // The attack that made blocker 1 concrete: invent a favourable elapsed_ns.
    // Rebuilding the linkage is not enough, because elapsed_ns lives inside the
    // signed RunAttempt digest.
    let mut c = valid_campaign();
    let mut faster = c.candidate[0].clone();
    faster.attempt.elapsed_ns = 1;
    faster.attempt_bytes = encode(&faster.attempt).unwrap();
    faster.replay.attempt = attempt_id(&faster.attempt_bytes);
    faster.replay_bytes = encode(&faster.replay).unwrap();
    c.candidate[0] = faster;
    assert!(
        c.decide().is_err(),
        "a re-linked but unattested timing change must refuse a decision"
    );
}

#[test]
fn edited_manifest_bytes_cannot_survive_attestation() {
    // Manifest bytes are retained *and* signed, so editing them after the fact
    // is detectable even though nothing else in the record references them.
    let mut c = valid_campaign();
    c.candidate[0].candidate_manifest.push(0x00);
    assert!(
        c.decide().is_err(),
        "retained manifest bytes are covered by the attestation"
    );
}

#[test]
fn an_attestation_from_another_campaign_refuses_a_decision() {
    // Splicing a properly signed attempt out of one campaign and into another.
    // Both campaigns use the same evaluator key, so only the authorization
    // binding distinguishes them.
    let mut c = valid_campaign();
    let other = authorization_for("other-campaign", &TEST_SECRET_KEY);
    let mut spliced = c.candidate[0].clone();
    reattest(&mut spliced, &other, &TEST_SECRET_KEY);
    c.candidate[0] = spliced;
    assert!(
        c.decide().is_err(),
        "an attempt attested for another campaign must not be usable here"
    );
}

#[test]
fn a_fully_attested_campaign_is_decidable_and_promotes() {
    // The positive control. Without it, every test above could pass because the
    // fixture is broken rather than because provenance works.
    let c = valid_campaign();
    let decision = c.decide().expect("a fully attested campaign must decide");
    assert_eq!(decision.status, PromotionStatus::Promoted);
}

#[test]
fn the_retained_manifest_derives_the_honest_candidate_identity() {
    // The retained manifest genuinely re-derives an evaluator-owned
    // candidate identity - the property `manifest_identity_matches`
    // (`record_is_self_consistent`, crates/replay/src/lib.rs) now enforces
    // on every record, via `candidate_identity_from_manifest`. This test
    // predates that enforcement, from when it was only groundwork: with a
    // single verifying candidate, both sides of a promotable campaign had
    // to declare the same identity, and `same_candidate_on_both_sides_
    // cannot_promote` correctly forbade that, so the check could not yet be
    // exercised by a real two-sided campaign. Internal issue #15 blocker 3
    // (`CandidateKind::Optimized`) closed that gap; see
    // `a_manifest_disagreeing_with_its_own_attested_identity_refuses_a_decision`
    // below for the check itself, exercised directly.
    let manifest: provably_fast_artifacts::CandidateManifest =
        provably_fast_artifacts::decode(&honest_run().manifest_bytes).unwrap();
    assert!(matches!(
        provably_fast_candidates::verify_retained_manifest(&manifest, &honest_run().base),
        provably_fast_candidates::CandidateVerdict::Valid
    ));
    let derived = provably_fast_candidates::expected_candidate_identity(
        CandidateKind::Honest,
        &honest_run().base,
    )
    .unwrap();
    assert_eq!(
        derived,
        honest_run().candidate,
        "the retained manifest must re-derive the evaluator-owned identity"
    );
}

#[test]
fn a_manifest_disagreeing_with_its_own_attested_identity_refuses_a_decision() {
    // The exact gap `candidate_identity_from_manifest` exists to close: a
    // worker invoked (and attested) as one candidate kind that instead
    // retains another kind's self-consistent manifest and a receipt that
    // genuinely verifies. Every other check in `record_is_self_consistent`
    // passes this record on its own terms: the receipt verifies (receipts
    // are interchangeable by construction, per `RealCandidateRun`'s own doc
    // comment), the manifest decodes and is internally well-formed, and
    // every hash-linkage field matches what was actually (re-)signed. Only
    // comparing the manifest's own derived identity against
    // `RunAttempt.candidate` catches it - without that comparison, this
    // record would promote as `optimized_run()`'s evidence while actually
    // carrying `honest_run()`'s.
    let mut c = valid_campaign();
    let mut mismatched = c.candidate[0].clone();
    // candidate[0] already carries optimized_run()'s manifest and receipt,
    // and attempt.candidate = optimized_run().candidate. Splice in
    // honest_run()'s manifest and receipt while leaving attempt.candidate
    // exactly as attested - that mismatch is the entire point - then repair
    // every other digest and re-attest, matching
    // `substitute_receipt_with_consistent_linkage`'s established pattern
    // for "swap one thing, keep everything else self-consistent."
    mismatched.candidate_manifest = honest_run().manifest_bytes.clone();
    mismatched.receipt = honest_run().receipt.clone();
    mismatched.attempt.receipt = result_id(&mismatched.receipt);
    mismatched.attempt_bytes = encode(&mismatched.attempt).unwrap();
    mismatched.replay.receipt = mismatched.attempt.receipt.clone();
    mismatched.replay.attempt = attempt_id(&mismatched.attempt_bytes);
    mismatched.replay_bytes = encode(&mismatched.replay).unwrap();
    reattest(&mut mismatched, &c.authorization, &TEST_SECRET_KEY);

    // Guard against a vacuous pass: confirm the spliced-in manifest and
    // receipt are genuinely, independently valid on their own terms, so the
    // refusal below can only come from the identity-binding check, not from
    // an incidentally malformed fixture.
    let manifest: provably_fast_artifacts::CandidateManifest =
        provably_fast_artifacts::decode(&mismatched.candidate_manifest).unwrap();
    assert!(matches!(
        provably_fast_candidates::verify_retained_manifest(&manifest, &honest_run().base),
        provably_fast_candidates::CandidateVerdict::Valid
    ));
    assert!(matches!(
        provably_fast_candidates::verify_retained_receipt(&mismatched.receipt),
        CandidateVerdict::Valid
    ));
    assert_ne!(
        mismatched.attempt.candidate,
        provably_fast_candidates::candidate_identity_from_manifest(&manifest).unwrap(),
        "the fixture must actually disagree with itself, or this test proves nothing"
    );

    c.candidate[0] = mismatched;
    assert!(
        c.decide().is_err(),
        "a record whose retained manifest derives a different candidate \
         identity than the one it was attested under must refuse a decision"
    );
}

#[test]
fn a_manifest_naming_a_different_trusted_base_refuses_a_decision() {
    // A second, distinct gap `verify_retained_manifest` exists to close but
    // that nothing in `decide_promotion` called before this check: unlike
    // the test above, this fixture's manifest genuinely, correctly derives
    // the candidate identity it is attested under — `manifest_identity_matches`
    // has nothing to say about it — because it names a different *base*, not
    // a different candidate. `expected_candidate_identity`/
    // `candidate_identity_from_manifest` hash the base into the identity
    // they derive, so a manifest built against a fabricated base still
    // consistently derives *some* identity; the only way to catch it is to
    // compare the manifest's declared base against the campaign's actual
    // trusted base, which is exactly what a caller who decoded `base_source`
    // from a submitted manifest instead of an independent evaluator-owned
    // value could never do.
    let mut c = valid_campaign();
    let fabricated = real_run_with_fabricated_base();
    let executable = c.candidate[0].attempt.executable.clone();
    let profile = c.candidate[0].attempt.profile.clone();
    let workload = c.candidate[0].attempt.workload.clone();
    let verifier = c.candidate[0].attempt.verifier.clone();

    // Rebuilds the whole candidate side, not just one record: reusing the
    // fabricated run for all three keeps every cross-record check
    // (`candidate_ids_match`, `candidate_executable_constant`) satisfied, so
    // only the new check has anything to refuse. Splicing it into a single
    // record instead (as the test above does) would make the campaign's
    // candidate side internally disagree about its own identity first,
    // proving nothing about the check this test targets.
    c.candidate = (4..=6)
        .map(|ordinal| {
            record(
                &c.store,
                &c.authorization,
                ordinal,
                profile.clone(),
                workload.clone(),
                verifier.clone(),
                &fabricated,
                executable.clone(),
                100_000 + u64::from(ordinal),
                ReplayStatus::Valid,
            )
        })
        .collect();

    // Guard against a vacuous pass: confirm the fabricated manifest and
    // receipt are genuinely, independently valid, and that the manifest
    // really does derive the identity it is attested under, so the refusal
    // below can only come from the base-source check, not an incidentally
    // malformed fixture or a different check firing instead.
    let manifest: provably_fast_artifacts::CandidateManifest =
        provably_fast_artifacts::decode(&c.candidate[0].candidate_manifest).unwrap();
    assert!(matches!(
        provably_fast_candidates::verify_retained_receipt(&c.candidate[0].receipt),
        CandidateVerdict::Valid
    ));
    assert_eq!(
        c.candidate[0].attempt.candidate,
        provably_fast_candidates::candidate_identity_from_manifest(&manifest).unwrap(),
        "the manifest must genuinely match what was attested, or \
         manifest_identity_matches would refuse this record for an unrelated reason"
    );
    assert_ne!(
        manifest.base_source,
        honest_run().base,
        "the fixture must actually name a different base than the campaign's \
         trusted one, or this test proves nothing"
    );

    assert!(
        c.decide().is_err(),
        "a record whose retained manifest names a base the campaign's context \
         never pinned must refuse a decision, even when every other check passes"
    );
}

#[test]
fn verify_retained_record_accepts_every_record_of_a_promotable_campaign() {
    // The positive half of the boundary-parity invariant: every record a
    // promotable campaign is built from must individually verify. If this
    // ever fails while `valid_campaign_promotes` still passes, the public
    // single-record boundary has drifted *stricter* than `decide_promotion`'s
    // per-record boundary — exactly the divergence the delegation exists to
    // make impossible.
    let c = valid_campaign();
    let context = c.context();
    for record in c.baseline.iter().chain(c.candidate.iter()) {
        assert_eq!(
            verify_retained_record(&context, record).unwrap(),
            RecordVerification::Verified,
            "ordinal {} failed single-record verification despite belonging \
             to a campaign decide_promotion promotes",
            record.attempt.ordinal
        );
    }
}

#[test]
fn verify_retained_record_refutes_a_corrupted_receipt() {
    // Refutation is `Ok(false)` — a verdict about the evidence — never an
    // `Err`, which means "no verdict was reached." A caller mapping these to
    // exit codes must be able to tell a refuted record from a broken check.
    let mut c = valid_campaign();
    c.baseline[0].receipt.push(0xff);
    let context = c.context();
    assert_eq!(
        verify_retained_record(&context, &c.baseline[0]).unwrap(),
        RecordVerification::Refuted
    );
}

#[test]
fn verify_retained_record_refutes_a_corrupted_attestation_signature() {
    // Same corruption as `a_corrupted_attestation_signature_refuses_a_decision`,
    // observed through the single-record boundary: the re-encoded
    // `attestation_bytes` keep the byte-equality checks satisfied, so the
    // only check with anything to refuse is signature verification itself.
    let mut c = valid_campaign();
    c.candidate[0].attestation.signature[0] ^= 0x01;
    c.candidate[0].attestation_bytes = encode(&c.candidate[0].attestation).unwrap();
    let context = c.context();
    assert_eq!(
        verify_retained_record(&context, &c.candidate[0]).unwrap(),
        RecordVerification::Refuted
    );
}

#[test]
fn verify_retained_record_refutes_a_manifest_from_a_fabricated_base() {
    // The single-record form of
    // `a_manifest_naming_a_different_trusted_base_refuses_a_decision` — and
    // the reason it is worth testing separately: this is the exact trap a
    // CLI `replay` command falls into if it ever derives `base_source` from
    // the record's own manifest instead of `load_baseline_source`. A record
    // built against a fabricated base is *internally* perfect — receipt
    // genuinely valid, manifest genuinely deriving its attested identity —
    // and only comparison against an independently-owned base refutes it.
    // Unlike the campaign-level test, no side rebuilding is needed here:
    // there are no cross-record checks in the single-record boundary.
    let c = valid_campaign();
    let fabricated = real_run_with_fabricated_base();
    let tampered = record(
        &c.store,
        &c.authorization,
        4,
        c.candidate[0].attempt.profile.clone(),
        c.candidate[0].attempt.workload.clone(),
        c.candidate[0].attempt.verifier.clone(),
        &fabricated,
        c.candidate[0].attempt.executable.clone(),
        100_000,
        ReplayStatus::Valid,
    );

    // Guard against a vacuous pass, same discipline as the campaign-level
    // test: the refusal below must come from the base-source check alone.
    let manifest: provably_fast_artifacts::CandidateManifest =
        provably_fast_artifacts::decode(&tampered.candidate_manifest).unwrap();
    assert!(matches!(
        provably_fast_candidates::verify_retained_receipt(&tampered.receipt),
        CandidateVerdict::Valid
    ));
    assert_eq!(
        tampered.attempt.candidate,
        provably_fast_candidates::candidate_identity_from_manifest(&manifest).unwrap(),
        "the manifest must genuinely match what was attested, or \
         manifest_identity_matches would refuse this record for an unrelated reason"
    );
    assert_ne!(manifest.base_source, honest_run().base);

    let context = c.context();
    assert_eq!(
        verify_retained_record(&context, &tampered).unwrap(),
        RecordVerification::Refuted
    );
}

#[test]
fn verify_retained_record_reports_an_unencodable_record_as_an_error_not_a_refutation() {
    // The third outcome, pinned as a test so the distinction cannot rot: a
    // record whose artifacts cannot even be canonically re-encoded (here, an
    // empty `authorization_id`, which the codec's own validator refuses)
    // yields `Err`, never `Ok(false)`. A caller must be able to distinguish
    // "this evidence is refuted" from "this check could not run" — the same
    // rejection-vs-infrastructure separation every other boundary in this
    // crate maintains.
    let mut c = valid_campaign();
    c.baseline[0].attempt.authorization_id = String::new();
    let context = c.context();
    assert!(verify_retained_record(&context, &c.baseline[0]).is_err());
}

#[test]
fn verify_retained_record_boundary_agrees_with_decide_promotion() {
    // The negative half of the boundary-parity invariant (the positive half
    // is `verify_retained_record_accepts_every_record_of_a_promotable_
    // campaign`): a single tampered record must flip BOTH boundaries — the
    // single-record verification to `Ok(false)` and the campaign decision to
    // a refusal — on the same evidence. Together the two tests pin that the
    // public function and `decide_promotion` share one acceptance boundary
    // rather than drifting into "verifies alone but refuses in a campaign"
    // or the (worse) reverse.
    let mut c = valid_campaign();
    c.candidate[1].receipt.push(0xff);
    let context = c.context();
    assert_eq!(
        verify_retained_record(&context, &c.candidate[1]).unwrap(),
        RecordVerification::Refuted
    );
    assert!(c.decide().is_err());
}

#[test]
fn verify_retained_record_reports_an_unreachable_store_as_an_error_not_a_refutation() {
    // The store-side half of the three-outcome contract, and the case an
    // `is_ok()`-shaped resolution check silently gets wrong: an executable
    // store that cannot be *read at all* is not evidence of anything — the
    // check never ran — yet collapsing every `ExecutableStoreError` to
    // "refuted" would report exactly that. Sabotage here replaces the
    // store's `sha256` blob directory with a regular file, so opening
    // `<root>/sha256/<digest>` fails with `ENOTDIR` — an I/O error the
    // kernel raises during path traversal, chosen deliberately over a
    // permission-bits trick (`chmod 000`) because the repository's Linux VM
    // gate runs its tests as root, and root bypasses permission checks but
    // not `ENOTDIR`.
    let dir = unique_dir("store-unreachable");
    let store_root = dir.join("store");
    let store = ExecutableStore::open(&store_root).unwrap();
    let executable = staged_executable(&store, "store-unreachable");
    let authorization = campaign_authorization();
    let profile = labeled_identity(ProfileIdentity::sha256, "profile");
    let workload = labeled_identity(WorkloadIdentity::sha256, "workload");
    let verifier = labeled_identity(VerifierIdentity::sha256, "verifier");
    let rec = record(
        &store,
        &authorization,
        1,
        profile,
        workload,
        verifier,
        honest_run(),
        executable,
        1_000_000,
        ReplayStatus::Valid,
    );

    fs::remove_dir_all(store_root.join("sha256")).unwrap();
    fs::write(
        store_root.join("sha256"),
        b"a file where a directory must be",
    )
    .unwrap();

    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &honest_run().base,
    };
    let outcome = verify_retained_record(&context, &rec);
    assert!(
        outcome.is_err(),
        "an unreachable store must be Err (no verdict), never a verdict; got {outcome:?}"
    );
    assert!(
        matches!(
            outcome,
            Err(provably_fast_replay::ReplayError::ExecutableStore(_))
        ),
        "the error must carry the store failure, not be reshaped into something else"
    );
}

#[test]
fn a_missing_executable_object_still_refutes_rather_than_erroring() {
    // The counterpart boundary to the test above, pinning where the line
    // sits: a store that is perfectly readable but simply does not retain
    // the object this record's identity names is a statement *about the
    // evidence* — the record claims an executable nothing retained — so it
    // must stay `Refuted`, exactly as it was before store errors were split
    // into refutation and infrastructure classes.
    let dir = unique_dir("store-missing-object");
    let store_root = dir.join("store");
    let store = ExecutableStore::open(&store_root).unwrap();
    let executable = staged_executable(&store, "store-missing-object");
    let authorization = campaign_authorization();
    let profile = labeled_identity(ProfileIdentity::sha256, "profile");
    let workload = labeled_identity(WorkloadIdentity::sha256, "workload");
    let verifier = labeled_identity(VerifierIdentity::sha256, "verifier");
    let rec = record(
        &store,
        &authorization,
        1,
        profile,
        workload,
        verifier,
        honest_run(),
        executable.clone(),
        1_000_000,
        ReplayStatus::Valid,
    );

    fs::remove_file(store_root.join("sha256").join(executable.hex())).unwrap();

    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &honest_run().base,
    };
    assert_eq!(
        verify_retained_record(&context, &rec).unwrap(),
        RecordVerification::Refuted
    );
}

#[test]
fn a_vanished_blob_directory_is_an_error_not_a_missing_object_refutation() {
    // The sharper sibling of the `ENOTDIR` test above, closing the case it
    // does not cover: removing the store's `sha256` directory *entirely*
    // makes opening any blob path fail with plain `ENOENT` — the exact errno
    // a genuinely missing leaf object produces — so without the store
    // disambiguating the two, this would surface as `BlobMissing` and be
    // classified as refutation. A record must never be reported as refuted
    // because the evaluator's store vanished out from under the check:
    // `ExecutableStore::verify` re-checks the blob directory itself on a
    // missing leaf, and a directory that is gone propagates as `Io`
    // (infrastructure), which record verification passes through as `Err`.
    // Like the `ENOTDIR` case, `ENOENT` is not bypassed by root, so this
    // holds under the Linux VM gate's root execution too.
    let dir = unique_dir("store-vanished-dir");
    let store_root = dir.join("store");
    let store = ExecutableStore::open(&store_root).unwrap();
    let executable = staged_executable(&store, "store-vanished-dir");
    let authorization = campaign_authorization();
    let profile = labeled_identity(ProfileIdentity::sha256, "profile");
    let workload = labeled_identity(WorkloadIdentity::sha256, "workload");
    let verifier = labeled_identity(VerifierIdentity::sha256, "verifier");
    let rec = record(
        &store,
        &authorization,
        1,
        profile,
        workload,
        verifier,
        honest_run(),
        executable,
        1_000_000,
        ReplayStatus::Valid,
    );

    fs::remove_dir_all(store_root.join("sha256")).unwrap();

    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &honest_run().base,
    };
    let outcome = verify_retained_record(&context, &rec);
    assert!(
        matches!(
            outcome,
            Err(provably_fast_replay::ReplayError::ExecutableStore(_))
        ),
        "a vanished blob directory must be Err (no verdict), never Refuted; got {outcome:?}"
    );
}

#[test]
fn a_symlinked_blob_directory_is_an_error_not_a_missing_object_refutation() {
    // The third store-boundary case, closing what the vanished-directory
    // test cannot see: `O_NOFOLLOW` on the blob open guards only the final
    // path component, so a symlink planted *at the blob directory itself*
    // silently redirects the whole lookup during traversal — a leaf absent
    // from the redirect target, or a dangling link, produces the exact
    // `ENOENT` a genuinely missing object does. Both shapes are tampered or
    // unavailable evaluator state, not a verdict about the record, and both
    // must surface as `Err`, never `Refuted`. Symlink checks are not
    // permission-based, so this holds under the VM gate's root execution.
    let dir = unique_dir("store-symlinked-dir");
    let store_root = dir.join("store");
    let store = ExecutableStore::open(&store_root).unwrap();
    let executable = staged_executable(&store, "store-symlinked-dir");
    let authorization = campaign_authorization();
    let profile = labeled_identity(ProfileIdentity::sha256, "profile");
    let workload = labeled_identity(WorkloadIdentity::sha256, "workload");
    let verifier = labeled_identity(VerifierIdentity::sha256, "verifier");
    let rec = record(
        &store,
        &authorization,
        1,
        profile,
        workload,
        verifier,
        honest_run(),
        executable,
        1_000_000,
        ReplayStatus::Valid,
    );
    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &honest_run().base,
    };

    // Redirection: `sha256` becomes a symlink to a real, empty directory —
    // every object this store retained is "missing" through it.
    let elsewhere = dir.join("elsewhere-empty");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_dir_all(store_root.join("sha256")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, store_root.join("sha256")).unwrap();
    let outcome = verify_retained_record(&context, &rec);
    assert!(
        matches!(
            outcome,
            Err(provably_fast_replay::ReplayError::ExecutableStore(_))
        ),
        "a redirected blob directory must be Err (no verdict), never Refuted; got {outcome:?}"
    );

    // Dangling: the same symlink pointing at nothing at all.
    fs::remove_file(store_root.join("sha256")).unwrap();
    std::os::unix::fs::symlink(dir.join("does-not-exist"), store_root.join("sha256")).unwrap();
    let outcome = verify_retained_record(&context, &rec);
    assert!(
        matches!(
            outcome,
            Err(provably_fast_replay::ReplayError::ExecutableStore(_))
        ),
        "a dangling blob-directory symlink must be Err (no verdict), never Refuted; got {outcome:?}"
    );
}

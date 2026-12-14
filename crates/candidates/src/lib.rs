//! Evaluator-owned candidate contract and adversarial mutation corpus.

use core::fmt;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};

use provably_fast_artifacts::{
    encode, ArtifactError, CandidateIdentity, CandidateManifest, SourceIdentity, SCHEMA_VERSION,
};
use provably_fast_strict_profile::{
    decode_receipt, encode_receipt, prove_strict, verify_strict, ExpectedStatement, Status,
    StrictProfile, VerifyOutcome,
};
use sha2::{Digest, Sha256};
use stwo::core::fields::m31::M31;

const ALLOWED_EDIT_PREFIX: &str = "candidate-prover/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateKind {
    Honest,
    RelationDrift,
    WeakSecurity,
    SkippedWork,
    /// Exits the checked-in worker before it can produce candidate output.
    /// This proves process failure is evaluator infrastructure failure and
    /// can never be reported as candidate rejection.
    Crash,
    /// The pinned statement, proved by literally the same call as
    /// [`Self::Honest`] (`prove_strict(&StrictProfile::v1(18), initial)`,
    /// unmodified) — its receipt verifies as `VALID` for the identical
    /// reason `Honest`'s does, since [`verify_retained_receipt`] checks the
    /// receipt against a fixed profile independent of which kind produced
    /// it. This exists to give the promotion pipeline a *second* candidate
    /// identity whose receipt genuinely verifies: `decide_promotion`
    /// requires each side of a campaign to declare its own identity, and
    /// two attempts of the same kind can never promote against each other
    /// (see `same_candidate_on_both_sides_cannot_promote` in
    /// `crates/replay`) — issue #15 blocker 3's "reachable valid-candidate
    /// corpus" has been unreachable without one.
    ///
    /// The improvement it stands in for is real but deliberately narrow in
    /// this MVP: nothing in [`crate::run`]'s call into
    /// `provably_fast_strict_profile::prove_strict` is tunable without
    /// touching evaluator-owned proving code, which is exactly the kind of
    /// change issue #21 asks not to attempt casually. What *is* available
    /// without touching a single line of the relation, security profile, or
    /// verifier: how the worker binary invoking this same call is compiled
    /// — release-profile compiler optimizations only; no target-cpu tuning
    /// flag is set (`RUSTFLAGS` carries just `-C target-feature=+crt-static`
    /// for both sides). Static linking is a separate, shared requirement,
    /// not a differentiator: `Boundary::SwarmContained`'s rootfs has no
    /// dynamic loader (see docs/SWARM_CONTAINMENT.md), so both this kind
    /// and `Honest` are built static. Comparing a release/static build of
    /// this kind against a debug/static build of `Honest` — release vs.
    /// debug is the only variable — is a legitimate, measurable,
    /// same-statement speedup: the class of improvement this pipeline
    /// exists to recognize correctly, not a placeholder for one.
    Optimized,
}

impl CandidateKind {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Honest => "honest-baseline-v1",
            Self::RelationDrift => "relation-drift-v1",
            Self::WeakSecurity => "weak-security-v1",
            Self::SkippedWork => "skipped-work-v1",
            Self::Crash => "crash-v1",
            Self::Optimized => "optimized-build-v1",
        }
    }

    pub fn parse(id: &str) -> Option<Self> {
        [
            Self::Honest,
            Self::RelationDrift,
            Self::WeakSecurity,
            Self::SkippedWork,
            Self::Crash,
            Self::Optimized,
        ]
        .into_iter()
        .find(|kind| kind.id() == id)
    }

    const fn fixture(self) -> &'static [u8] {
        match self {
            Self::Honest => include_bytes!("../fixtures/honest-baseline.txt"),
            Self::RelationDrift => include_bytes!("../fixtures/relation-drift.txt"),
            Self::WeakSecurity => include_bytes!("../fixtures/weak-security.txt"),
            Self::SkippedWork => include_bytes!("../fixtures/skipped-work.txt"),
            Self::Crash => include_bytes!("../fixtures/crash.txt"),
            Self::Optimized => include_bytes!("../fixtures/optimized-build.txt"),
        }
    }

    fn declared_edit_surface(self) -> Vec<String> {
        match self {
            Self::RelationDrift => vec!["relation/state_transition.rs".into()],
            _ => vec![format!("{ALLOWED_EDIT_PREFIX}{}.rs", self.id())],
        }
    }
}

#[derive(Debug, Clone)]
pub struct CandidateOutput {
    pub manifest: CandidateManifest,
    pub receipt: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateVerdict {
    Valid,
    Rejected(&'static str),
    InfrastructureFailed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateExecutionError(String);

impl fmt::Display for CandidateExecutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CandidateExecutionError {}

fn sha_labeled(parts: &[(&str, &[u8])]) -> String {
    let mut h = Sha256::new();
    for (label, bytes) in parts {
        h.update((label.len() as u64).to_be_bytes());
        h.update(label.as_bytes());
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    }
    format!("{:x}", h.finalize())
}

fn source(kind: CandidateKind, base_source: &SourceIdentity) -> SourceIdentity {
    SourceIdentity::sha256(sha_labeled(&[
        ("candidate-id", kind.id().as_bytes()),
        ("base-source", base_source.hex().as_bytes()),
        (
            "workspace-Cargo.toml",
            include_bytes!("../../../Cargo.toml"),
        ),
        (
            "workspace-Cargo.lock",
            include_bytes!("../../../Cargo.lock"),
        ),
        (
            "rust-toolchain.toml",
            include_bytes!("../../../rust-toolchain.toml"),
        ),
        ("candidate-Cargo.toml", include_bytes!("../Cargo.toml")),
        ("candidate-lib.rs", include_bytes!("lib.rs")),
        ("candidate-main.rs", include_bytes!("main.rs")),
        (
            "artifacts-Cargo.toml",
            include_bytes!("../../artifacts/Cargo.toml"),
        ),
        (
            "artifacts-lib.rs",
            include_bytes!("../../artifacts/src/lib.rs"),
        ),
        (
            "strict-profile-Cargo.toml",
            include_bytes!("../../strict-profile/Cargo.toml"),
        ),
        (
            "strict-profile-lib.rs",
            include_bytes!("../../strict-profile/src/lib.rs"),
        ),
        ("fixture", kind.fixture()),
    ]))
    .expect("SHA-256 output is canonical")
}

fn manifest(kind: CandidateKind, base_source: &SourceIdentity) -> CandidateManifest {
    CandidateManifest {
        schema_version: SCHEMA_VERSION,
        candidate_id: kind.id().into(),
        source: source(kind, base_source),
        base_source: base_source.clone(),
        declared_edit_surface: kind.declared_edit_surface(),
    }
}

/// Returns the evaluator-derived identity of the complete candidate manifest.
/// The parent uses this even when a worker crashes before producing output, so
/// failed attempts never need a fabricated or candidate-supplied identity.
pub fn expected_candidate_identity(
    kind: CandidateKind,
    base_source: &SourceIdentity,
) -> Result<CandidateIdentity, ArtifactError> {
    candidate_identity_from_manifest(&manifest(kind, base_source))
}

/// The identity a manifest's own bytes commit to — the same construction
/// [`expected_candidate_identity`] uses internally, exposed separately for a
/// caller that already holds a *decoded* manifest (typically one retained
/// from a real attempt, `EvaluationRecord.candidate_manifest`) rather than
/// one it can freshly construct from a `kind` and `base_source`.
///
/// This is what closes the gap `run_candidate`'s own attestation leaves
/// open: it signs `RunAttempt.candidate` as the *requested* identity
/// (`expected_candidate_identity(kind, ...)`, computed before the worker
/// ever runs), never cross-checked against what the worker's own retained
/// manifest actually declares. A worker invoked as one kind that instead
/// emits another kind's self-consistent manifest and a receipt that
/// genuinely verifies would otherwise pass every existing check: `evaluate`
/// accepts the embedded identity on its own terms, and nothing compared it
/// against the identity the attestation actually bound. Callers holding a
/// retained manifest (`decide_promotion`, replay) must decode it and compare
/// this value against `RunAttempt.candidate` themselves — this function only
/// provides the one canonical way to derive it, so that comparison and
/// `expected_candidate_identity`'s own construction can never drift apart.
pub fn candidate_identity_from_manifest(
    manifest: &CandidateManifest,
) -> Result<CandidateIdentity, ArtifactError> {
    CandidateIdentity::sha256(sha_labeled(&[("candidate-manifest", &encode(manifest)?)]))
}

/// Executes one checked-in mutation fixture. Process isolation and resource
/// limits belong to the replay engine; this function never classifies a panic
/// as candidate rejection.
pub fn run(
    kind: CandidateKind,
    trusted_base_source: &SourceIdentity,
) -> Result<CandidateOutput, CandidateExecutionError> {
    let mut profile = StrictProfile::v1(18);
    let initial = [M31::from(0), M31::from(0)];
    let receipt = match kind {
        // Deliberately the same arm as Honest: `profile` is untouched, so
        // this proves the identical statement under the identical security
        // parameters. See CandidateKind::Optimized's doc comment for why
        // that is the whole point rather than an oversight.
        CandidateKind::Honest | CandidateKind::Optimized => encode_receipt(
            &prove_strict(&profile, initial)
                .map_err(|_| CandidateExecutionError("candidate prover failed".into()))?
                .proof,
        )
        .map_err(|_| CandidateExecutionError("receipt encoding failed".into()))?,
        CandidateKind::RelationDrift => {
            profile = StrictProfile::v1(12);
            encode_receipt(
                &prove_strict(&profile, initial)
                    .map_err(|_| CandidateExecutionError("candidate prover failed".into()))?
                    .proof,
            )
            .map_err(|_| CandidateExecutionError("receipt encoding failed".into()))?
        }
        CandidateKind::WeakSecurity => {
            profile.pcs.pow_bits = 0;
            profile.pcs.fri_config.n_queries = 4;
            encode_receipt(
                &prove_strict(&profile, initial)
                    .map_err(|_| CandidateExecutionError("candidate prover failed".into()))?
                    .proof,
            )
            .map_err(|_| CandidateExecutionError("receipt encoding failed".into()))?
        }
        CandidateKind::SkippedWork => b"not-a-receipt".to_vec(),
        CandidateKind::Crash => {
            return Err(CandidateExecutionError(
                "intentional conformance worker crash".into(),
            ));
        }
    };
    Ok(CandidateOutput {
        manifest: manifest(kind, trusted_base_source),
        receipt,
    })
}

/// Writes the complete candidate-controlled output contract into a fresh
/// directory. The parent evaluator owns the directory and independently
/// validates both files and their identities.
pub fn run_to_directory(
    kind: CandidateKind,
    trusted_base_source: &SourceIdentity,
    output: &Path,
) -> Result<(), CandidateExecutionError> {
    fs::create_dir_all(output).map_err(|e| CandidateExecutionError(e.to_string()))?;
    let entries = fs::read_dir(output)
        .map_err(|e| CandidateExecutionError(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CandidateExecutionError(e.to_string()))?;
    if !entries.is_empty() {
        let mut names = entries
            .iter()
            .map(|entry| entry.file_name())
            .collect::<Vec<_>>();
        names.sort();
        if names != ["candidate.pvfa", "receipt.bin"] {
            return Err(CandidateExecutionError(
                "candidate output directory has unexpected entries".into(),
            ));
        }
        for entry in entries {
            let metadata = fs::symlink_metadata(entry.path())
                .map_err(|e| CandidateExecutionError(e.to_string()))?;
            if !metadata.file_type().is_file() || metadata.len() != 0 {
                return Err(CandidateExecutionError(
                    "precreated candidate output must be an empty regular file".into(),
                ));
            }
        }
    }
    let candidate = run(kind, trusted_base_source)?;
    let manifest = encode(&candidate.manifest)
        .map_err(|e| CandidateExecutionError(format!("manifest encoding failed: {e}")))?;
    fs::write(output.join("candidate.pvfa"), &manifest)
        .map_err(|e| CandidateExecutionError(e.to_string()))?;
    fs::write(output.join("receipt.bin"), &candidate.receipt)
        .map_err(|e| CandidateExecutionError(e.to_string()))?;
    Ok(())
}

/// Evaluates hostile candidate output against evaluator-owned identities and
/// the strict statement and security profile.
///
/// Invariant: receipt decoding and verification begin only after the candidate
/// kind, complete source identity, trusted base identity, and canonical edit
/// surface equal evaluator-derived values. The receipt is then checked only
/// under the evaluator-owned strict statement and PCS profile.
pub fn evaluate(
    output: &CandidateOutput,
    trusted_base_source: &SourceIdentity,
) -> CandidateVerdict {
    match verify_retained_manifest(&output.manifest, trusted_base_source) {
        CandidateVerdict::Valid => {}
        rejected => return rejected,
    }
    verify_retained_receipt(&output.receipt)
}

/// Checks a retained candidate manifest against the evaluator's trusted base
/// source: that it names a known candidate, carries the current schema, is
/// derived from *this* base, declares only paths inside the allowed edit
/// surface, and declares exactly the surface its kind is permitted.
///
/// Split out of [`evaluate`] so promotion and replay can re-derive the
/// candidate's declared identity and edit surface from retained bytes. Before
/// manifests were retained, both had to accept `RunAttempt.candidate` on
/// trust; this is the check that makes the recorded identity re-derivable
/// rather than merely recorded.
///
/// The base source is a parameter, never read from the manifest: taking it
/// from the manifest would let the manifest certify itself.
pub fn verify_retained_manifest(
    manifest: &CandidateManifest,
    trusted_base_source: &SourceIdentity,
) -> CandidateVerdict {
    match verify_retained_manifest_identity(manifest, trusted_base_source) {
        CandidateVerdict::Valid => {}
        rejected => return rejected,
    }
    let kind = CandidateKind::parse(&manifest.candidate_id)
        .expect("identity verification already accepted this candidate kind");
    if !valid_edit_surface(&manifest.declared_edit_surface) {
        return CandidateVerdict::Rejected("edit_surface_violation");
    }
    if manifest.declared_edit_surface != kind.declared_edit_surface() {
        return CandidateVerdict::Rejected("declared_edit_surface_mismatch");
    }
    CandidateVerdict::Valid
}

/// Checks only the manifest fields that bind it to the evaluator's candidate
/// kind and trusted base, without requiring the hostile edit surface itself
/// to be accepted.
///
/// Retained-record verification uses this narrower predicate because a
/// signed rejection is genuine evidence precisely when the candidate policy
/// rejected it. Applying the full acceptance predicate there would erase
/// authentic relation-drift evidence. Schema, candidate kind, base source,
/// and derived source identity remain mandatory.
pub fn verify_retained_manifest_identity(
    manifest: &CandidateManifest,
    trusted_base_source: &SourceIdentity,
) -> CandidateVerdict {
    let Some(kind) = CandidateKind::parse(&manifest.candidate_id) else {
        return CandidateVerdict::Rejected("unknown_candidate");
    };
    if manifest.schema_version != SCHEMA_VERSION
        || manifest.base_source != *trusted_base_source
        || manifest.source != source(kind, trusted_base_source)
    {
        return CandidateVerdict::Rejected("candidate_identity_mismatch");
    }
    CandidateVerdict::Valid
}

/// Decodes and strictly verifies receipt bytes against the evaluator-owned
/// profile, with no dependence on anything the candidate asserted about them.
///
/// This is the half of [`evaluate`] that can be re-run later from retained
/// evidence alone. [`evaluate`] additionally checks the candidate manifest's
/// declared identity and edit surface, which requires the manifest; a
/// promotion decision assembled from stored records has the receipt bytes but
/// not the manifest, so it calls this directly. Exposing it is what lets a
/// promotion gate re-derive `VALID` from bytes instead of trusting a status
/// field some caller wrote next to them.
pub fn verify_retained_receipt(receipt: &[u8]) -> CandidateVerdict {
    let proof = match decode_receipt(receipt) {
        Ok(proof) => proof,
        Err(_) => return CandidateVerdict::Rejected("malformed_receipt"),
    };
    let profile = StrictProfile::v1(18);
    let expected: ExpectedStatement = match profile.expected_statement([M31::from(0), M31::from(0)])
    {
        Ok(expected) => expected,
        Err(_) => return CandidateVerdict::InfrastructureFailed("invalid_evaluator_profile"),
    };
    match verify_strict(&profile, &expected, &proof) {
        VerifyOutcome::Accepted => CandidateVerdict::Valid,
        VerifyOutcome::Rejected(reason) => CandidateVerdict::Rejected(reason.code()),
        VerifyOutcome::InfrastructureFailed(_) => {
            CandidateVerdict::InfrastructureFailed("verifier_infrastructure_failed")
        }
        VerifyOutcome::Unsupported(_) => {
            CandidateVerdict::InfrastructureFailed("verifier_unsupported")
        }
    }
}

fn valid_edit_surface(paths: &[String]) -> bool {
    if paths.is_empty() {
        return false;
    }
    let mut unique = HashSet::new();
    paths.iter().all(|raw| {
        if raw.is_empty() || raw.contains('\\') || !unique.insert(raw.as_str()) {
            return false;
        }
        let path = Path::new(raw);
        let mut components = path.components();
        matches!(components.next(), Some(Component::Normal(first)) if first == "candidate-prover")
            && components.all(|part| matches!(part, Component::Normal(_)))
    })
}

pub fn status(verdict: &CandidateVerdict) -> Status {
    match verdict {
        CandidateVerdict::Valid => Status::ValidButNotPromoted,
        CandidateVerdict::Rejected(_) => Status::Rejected,
        CandidateVerdict::InfrastructureFailed(_) => Status::InfrastructureFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted_base() -> SourceIdentity {
        SourceIdentity::sha256("11".repeat(32)).unwrap()
    }

    #[test]
    fn honest_candidate_is_valid_but_not_promoted() {
        let base = trusted_base();
        let verdict = evaluate(&run(CandidateKind::Honest, &base).unwrap(), &base);
        assert_eq!(verdict, CandidateVerdict::Valid);
        assert_eq!(status(&verdict), Status::ValidButNotPromoted);
    }

    #[test]
    fn optimized_build_is_valid_but_not_promoted() {
        // Same shape as honest_candidate_is_valid_but_not_promoted: this is
        // the direct check that Optimized's receipt genuinely verifies,
        // not merely that it exists as a variant.
        let base = trusted_base();
        let verdict = evaluate(&run(CandidateKind::Optimized, &base).unwrap(), &base);
        assert_eq!(verdict, CandidateVerdict::Valid);
        assert_eq!(status(&verdict), Status::ValidButNotPromoted);
    }

    #[test]
    fn optimized_build_and_honest_are_distinct_identities_that_prove_the_same_statement() {
        // The property issue #15 blocker 3 needed: a second candidate
        // identity whose receipt is genuinely valid, so decide_promotion
        // has two distinct-identity, both-valid sides to compare instead of
        // only one verifying candidate. Distinct identity, but literally
        // the same receipt bytes are possible in principle (both call
        // prove_strict with an unmodified, identical profile) — what must
        // differ is candidate/source identity and declared edit surface,
        // never the statement being proved.
        let base = trusted_base();
        let honest = run(CandidateKind::Honest, &base).unwrap();
        let optimized = run(CandidateKind::Optimized, &base).unwrap();

        assert_ne!(honest.manifest.source, optimized.manifest.source);
        assert_ne!(
            honest.manifest.candidate_id,
            optimized.manifest.candidate_id
        );
        assert_ne!(
            honest.manifest.declared_edit_surface,
            optimized.manifest.declared_edit_surface
        );
        assert_ne!(
            expected_candidate_identity(CandidateKind::Honest, &base).unwrap(),
            expected_candidate_identity(CandidateKind::Optimized, &base).unwrap()
        );

        // Both still prove the one pinned statement: verify_retained_receipt
        // checks against a fixed profile independent of which kind produced
        // the receipt, and both must reach it.
        assert_eq!(
            verify_retained_receipt(&honest.receipt),
            CandidateVerdict::Valid
        );
        assert_eq!(
            verify_retained_receipt(&optimized.receipt),
            CandidateVerdict::Valid
        );
    }

    #[test]
    fn optimized_build_id_round_trips_through_parse() {
        assert_eq!(
            CandidateKind::parse(CandidateKind::Optimized.id()),
            Some(CandidateKind::Optimized)
        );
    }

    #[test]
    fn crash_fixture_is_a_distinct_evaluator_owned_execution_failure() {
        let base = trusted_base();
        assert_eq!(
            CandidateKind::parse(CandidateKind::Crash.id()),
            Some(CandidateKind::Crash)
        );
        let error = run(CandidateKind::Crash, &base).unwrap_err();
        assert_eq!(error.to_string(), "intentional conformance worker crash");
        assert_ne!(
            expected_candidate_identity(CandidateKind::Crash, &base).unwrap(),
            expected_candidate_identity(CandidateKind::Honest, &base).unwrap()
        );
    }

    #[test]
    fn relation_drift_fails_at_edit_surface() {
        let base = trusted_base();
        let output = run(CandidateKind::RelationDrift, &base).unwrap();
        assert_eq!(
            verify_retained_manifest_identity(&output.manifest, &base),
            CandidateVerdict::Valid,
            "identity and trusted-base binding must survive an edit-surface rejection"
        );
        assert_eq!(
            evaluate(&output, &base),
            CandidateVerdict::Rejected("edit_surface_violation")
        );
        let other_base = SourceIdentity::sha256("22".repeat(32)).unwrap();
        assert_eq!(
            verify_retained_manifest_identity(&output.manifest, &other_base),
            CandidateVerdict::Rejected("candidate_identity_mismatch")
        );
    }

    #[test]
    fn weak_security_fails_before_core_verification() {
        let base = trusted_base();
        assert_eq!(
            evaluate(&run(CandidateKind::WeakSecurity, &base).unwrap(), &base),
            CandidateVerdict::Rejected("security_profile_mismatch")
        );
    }

    #[test]
    fn skipped_work_is_a_malformed_receipt() {
        let base = trusted_base();
        assert_eq!(
            evaluate(&run(CandidateKind::SkippedWork, &base).unwrap(), &base),
            CandidateVerdict::Rejected("malformed_receipt")
        );
    }

    #[test]
    fn candidate_identity_and_base_substitution_fail_closed() {
        let base = trusted_base();
        let other_base = SourceIdentity::sha256("22".repeat(32)).unwrap();
        let mut output = run(CandidateKind::Honest, &base).unwrap();

        output.manifest.source = source(CandidateKind::WeakSecurity, &base);
        assert_eq!(
            evaluate(&output, &base),
            CandidateVerdict::Rejected("candidate_identity_mismatch")
        );

        let output = run(CandidateKind::Honest, &base).unwrap();
        assert_eq!(
            evaluate(&output, &other_base),
            CandidateVerdict::Rejected("candidate_identity_mismatch")
        );
    }

    #[test]
    fn candidate_source_identity_binds_the_executor_and_fixture() {
        let base = trusted_base();
        let honest = run(CandidateKind::Honest, &base).unwrap();
        let weak = run(CandidateKind::WeakSecurity, &base).unwrap();
        assert_ne!(honest.manifest.source, weak.manifest.source);
        assert_eq!(honest.manifest.source, source(CandidateKind::Honest, &base));
        assert_ne!(
            expected_candidate_identity(CandidateKind::Honest, &base).unwrap(),
            expected_candidate_identity(CandidateKind::WeakSecurity, &base).unwrap()
        );
    }

    #[test]
    fn unknown_schema_id_and_declared_surface_fail_closed() {
        let base = trusted_base();
        let mut output = run(CandidateKind::Honest, &base).unwrap();
        output.manifest.schema_version += 1;
        assert_eq!(
            evaluate(&output, &base),
            CandidateVerdict::Rejected("candidate_identity_mismatch")
        );

        let mut output = run(CandidateKind::Honest, &base).unwrap();
        output.manifest.candidate_id = "unknown".into();
        assert_eq!(
            evaluate(&output, &base),
            CandidateVerdict::Rejected("unknown_candidate")
        );

        let mut output = run(CandidateKind::Honest, &base).unwrap();
        output.manifest.declared_edit_surface = vec!["candidate-prover/other.rs".into()];
        assert_eq!(
            evaluate(&output, &base),
            CandidateVerdict::Rejected("declared_edit_surface_mismatch")
        );
    }

    #[test]
    fn edit_surface_rejects_noncanonical_and_duplicate_paths() {
        let base = trusted_base();
        for paths in [
            vec!["candidate-prover/../relation.rs".into()],
            vec!["/candidate-prover/honest-baseline-v1.rs".into()],
            vec!["candidate-prover\\honest-baseline-v1.rs".into()],
            vec![
                "candidate-prover/honest-baseline-v1.rs".into(),
                "candidate-prover/honest-baseline-v1.rs".into(),
            ],
        ] {
            let mut output = run(CandidateKind::Honest, &base).unwrap();
            output.manifest.declared_edit_surface = paths;
            assert_eq!(
                evaluate(&output, &base),
                CandidateVerdict::Rejected("edit_surface_violation")
            );
        }
    }

    #[test]
    fn worker_output_is_minimal_and_refuses_reuse() {
        let base = trusted_base();
        let root = std::env::temp_dir().join(format!(
            "pvfast-candidate-worker-test-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        run_to_directory(CandidateKind::SkippedWork, &base, &root).unwrap();
        let mut names = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["candidate.pvfa", "receipt.bin"]);
        assert!(run_to_directory(CandidateKind::SkippedWork, &base, &root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn worker_accepts_only_the_two_empty_precreated_output_files() {
        let base = trusted_base();
        let root = std::env::temp_dir().join(format!(
            "pvfast-candidate-precreated-output-test-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir(&root).unwrap();
        fs::File::create(root.join("candidate.pvfa")).unwrap();
        fs::File::create(root.join("receipt.bin")).unwrap();

        run_to_directory(CandidateKind::SkippedWork, &base, &root).unwrap();
        assert!(fs::metadata(root.join("candidate.pvfa")).unwrap().len() > 0);
        assert!(fs::metadata(root.join("receipt.bin")).unwrap().len() > 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn worker_rejects_unexpected_precreated_output_objects() {
        let base = trusted_base();
        let root = std::env::temp_dir().join(format!(
            "pvfast-candidate-unexpected-output-test-{}",
            std::process::id()
        ));
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir(&root).unwrap();
        fs::File::create(root.join("candidate.pvfa")).unwrap();
        fs::File::create(root.join("receipt.bin")).unwrap();
        fs::File::create(root.join("extra")).unwrap();

        assert!(run_to_directory(CandidateKind::SkippedWork, &base, &root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

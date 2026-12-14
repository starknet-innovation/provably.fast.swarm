//! Shared read-only verification plumbing for Lane 2 commands.
//!
//! This module adds no cryptographic or promotion rule. It assembles the
//! evaluator-owned context required by `provably_fast_replay`, delegates the
//! per-record verdict there, and applies the CLI-owned current executable
//! approval check already used by `promote`.

use provably_fast_artifacts::{
    decode, AttemptStatus, AuthorizationIdentity, CandidateManifest, ReplayStatus,
    MIN_PROMOTION_REPETITIONS,
};
use provably_fast_candidates::CandidateKind;
use provably_fast_replay::{
    verify_retained_record, EvaluationRecord, PromotionContext, RecordVerification,
    MEASUREMENT_BOUNDARY,
};

use crate::config::ExecutableApprovalPolicy;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::{Ledger, LedgerError, Side};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordCheck {
    Verified,
    Refuted,
    ExecutableNoLongerApproved {
        kind: CandidateKind,
        ordinal: u32,
        executable: String,
    },
}

/// The only CLI type from which descriptive timing values may be read.
/// Its fields are private so callers cannot construct it from positional
/// record slices and bypass signed campaign-side membership.
pub(crate) struct VerifiedMatchedExperiment {
    baseline: Vec<EvaluationRecord>,
    candidate: Vec<EvaluationRecord>,
}

impl VerifiedMatchedExperiment {
    pub(crate) fn baseline(&self) -> &[EvaluationRecord] {
        &self.baseline
    }

    pub(crate) fn candidate(&self) -> &[EvaluationRecord] {
        &self.candidate
    }
}

pub(crate) struct BlockedExperiment {
    pub(crate) exit: ExitCode,
    pub(crate) reason: String,
    pub(crate) side: &'static str,
    pub(crate) ordinal: u32,
}

pub(crate) enum MatchedExperimentLoad {
    Verified(VerifiedMatchedExperiment),
    Blocked(BlockedExperiment),
}

/// Checks the cross-record identities that make two signed campaign sides one
/// matched experiment. This is separate from per-record verification because
/// every record can be genuine in isolation while the collection mixes hosts,
/// profiles, workloads, or candidate identities from incompatible runs.
pub(crate) fn validate_matched_experiment_identity(
    baseline: &[EvaluationRecord],
    candidate: &[EvaluationRecord],
) -> Result<(), CliError> {
    let Some(first_baseline) = baseline.first() else {
        return Err(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput("missing baseline attempts"),
        ));
    };
    let Some(first_candidate) = candidate.first() else {
        return Err(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput("missing candidate attempts"),
        ));
    };
    let shared_identities = baseline.iter().chain(candidate).all(|record| {
        record.attempt.profile == first_baseline.attempt.profile
            && record.attempt.workload == first_baseline.attempt.workload
            && record.attempt.verifier == first_baseline.attempt.verifier
            && record.attempt.host_facts == first_baseline.attempt.host_facts
            && record.attempt.command == first_baseline.attempt.command
            && record.attempt.measurement_boundary == MEASUREMENT_BOUNDARY
            && record.attempt.authorization_id == first_baseline.attempt.authorization_id
    });
    let baseline_constant = baseline.iter().all(|record| {
        record.attempt.candidate == first_baseline.attempt.candidate
            && record.attempt.executable == first_baseline.attempt.executable
    });
    let candidate_constant = candidate.iter().all(|record| {
        record.attempt.candidate == first_candidate.attempt.candidate
            && record.attempt.executable == first_candidate.attempt.executable
    });
    if !shared_identities
        || !baseline_constant
        || !candidate_constant
        || first_baseline.attempt.candidate == first_candidate.attempt.candidate
    {
        return Err(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput(
                "campaign sides are not one matched experiment",
            ),
        ));
    }
    Ok(())
}

fn blocked_status(
    attempt: AttemptStatus,
    replay: ReplayStatus,
    replay_reason: Option<&str>,
) -> Option<(ExitCode, String)> {
    if attempt != AttemptStatus::Completed {
        return Some((
            ExitCode::from_attempt(attempt),
            "attempt_not_completed".into(),
        ));
    }
    if replay != ReplayStatus::Valid {
        return Some((
            ExitCode::from_replay(replay),
            replay_reason.unwrap_or("record_not_valid").into(),
        ));
    }
    None
}

impl RecordCheck {
    /// Returns the one machine-visible classification shared by every
    /// read-only command. A refuted record is invalid evidence; a record
    /// whose executable is no longer approved is valid historical evidence
    /// under superseded evaluator policy and is therefore stale.
    pub(crate) const fn blocked_outcome(&self) -> Option<(ExitCode, &'static str)> {
        match self {
            Self::Verified => None,
            Self::Refuted => Some((ExitCode::Rejected, "retained_record_refuted")),
            Self::ExecutableNoLongerApproved { .. } => {
                Some((ExitCode::Stale, "executable_no_longer_approved"))
            }
        }
    }
}

/// Re-checks one retained record's executable against the evaluator's current
/// kind-to-executable approval table.
///
/// This is CLI policy, not a cryptographic check, so it deliberately remains
/// outside `provably_fast_replay`. The trusted verifier runs first: malformed
/// or substituted record bytes are reported as refuted evidence rather than
/// being accidentally reclassified by manifest decoding here.
pub(crate) fn check_record<P: ExecutableApprovalPolicy>(
    policy: &P,
    context: &PromotionContext<'_>,
    record: &EvaluationRecord,
) -> Result<RecordCheck, CliError> {
    match verify_retained_record(context, record)? {
        RecordVerification::Refuted => return Ok(RecordCheck::Refuted),
        RecordVerification::Verified => {}
    }
    let Some((kind, ordinal, executable)) = approval_mismatch(policy, record)? else {
        return Ok(RecordCheck::Verified);
    };
    Ok(RecordCheck::ExecutableNoLongerApproved {
        kind,
        ordinal,
        executable,
    })
}

/// Returns the mismatching `(kind, ordinal, executable)` when a genuine
/// retained record no longer matches the evaluator's current approval table.
///
/// Records without a decodable supported kind are left to the trusted record
/// verifier, which already checks manifest-derived identity and edit surface.
pub(crate) fn approval_mismatch<P: ExecutableApprovalPolicy>(
    policy: &P,
    record: &EvaluationRecord,
) -> Result<Option<(CandidateKind, u32, String)>, CliError> {
    if record.candidate_manifest.is_empty() {
        return Ok(None);
    }
    let manifest: CandidateManifest = decode(&record.candidate_manifest)?;
    let Some(kind) = CandidateKind::parse(&manifest.candidate_id) else {
        return Ok(None);
    };
    let executable = record.attempt.executable.hex();
    if policy.approved_executable(kind) == Some(executable.as_str()) {
        return Ok(None);
    }
    Ok(Some((kind, record.attempt.ordinal, executable)))
}

/// Constructs the one opaque timing-bearing experiment from evaluator-owned
/// state. Both directional sides come from signed reservation finalizations;
/// every record is re-verified under the current campaign context before any
/// elapsed time becomes visible to `compare`.
pub(crate) fn load_verified_matched_experiment<P: ExecutableApprovalPolicy>(
    policy: &P,
    authorization: &AuthorizationIdentity,
    ledger: &Ledger,
    context: &PromotionContext<'_>,
) -> Result<MatchedExperimentLoad, CliError> {
    let (baseline, candidate) = load_side_bound_campaign_records(authorization, ledger)?;

    for (side, records) in [("baseline", &baseline), ("candidate", &candidate)] {
        for record in records {
            let check = check_record(policy, context, record)?;
            if let Some((exit, reason)) = check.blocked_outcome() {
                return Ok(MatchedExperimentLoad::Blocked(BlockedExperiment {
                    exit,
                    reason: reason.into(),
                    side,
                    ordinal: record.attempt.ordinal,
                }));
            }
            if let Some((exit, reason)) = blocked_status(
                record.attempt.status,
                record.replay.status,
                record.replay.reason_code.as_deref(),
            ) {
                return Ok(MatchedExperimentLoad::Blocked(BlockedExperiment {
                    exit,
                    reason,
                    side,
                    ordinal: record.attempt.ordinal,
                }));
            }
        }
    }

    validate_matched_experiment_identity(&baseline, &candidate)?;
    Ok(MatchedExperimentLoad::Verified(VerifiedMatchedExperiment {
        baseline,
        candidate,
    }))
}

/// Loads both sides only from signed reservation finalizations and enforces
/// complete repetition cardinality plus one gapless cross-side ordinal run.
/// Promotion uses this lower boundary because it must retain decisions for
/// rejected and infrastructure-failed attempts as well as valid ones.
pub(crate) fn load_side_bound_campaign_records(
    authorization: &AuthorizationIdentity,
    ledger: &Ledger,
) -> Result<(Vec<EvaluationRecord>, Vec<EvaluationRecord>), CliError> {
    let baseline_digests = ledger.campaign_side_bound(authorization, Side::Baseline)?;
    let candidate_digests = ledger.campaign_side_bound(authorization, Side::Candidate)?;
    if baseline_digests.len() < MIN_PROMOTION_REPETITIONS
        || baseline_digests.len() != candidate_digests.len()
    {
        return Err(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput(
                "matched comparison requires equal complete repetition sets",
            ),
        ));
    }
    let baseline = baseline_digests
        .iter()
        .map(|digest| ledger.load_record(digest))
        .collect::<Result<Vec<_>, _>>()?;
    let candidate = candidate_digests
        .iter()
        .map(|digest| ledger.load_record(digest))
        .collect::<Result<Vec<_>, _>>()?;
    let baseline_last =
        baseline
            .last()
            .map(|record| record.attempt.ordinal)
            .ok_or(CliError::Replay(
                provably_fast_replay::ReplayError::InvalidInput("missing baseline attempts"),
            ))?;
    let candidate_first = candidate
        .first()
        .map(|record| record.attempt.ordinal)
        .ok_or(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput("missing candidate attempts"),
        ))?;
    if !boundary_is_contiguous(baseline_last, candidate_first) {
        return Err(CliError::Ledger(
            LedgerError::CampaignOrdinalsNotContiguous {
                found: vec![baseline_last, candidate_first],
            },
        ));
    }

    Ok((baseline, candidate))
}

pub(crate) fn boundary_is_contiguous(baseline_last: u32, candidate_first: u32) -> bool {
    baseline_last.checked_add(1) == Some(candidate_first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use provably_fast_artifacts::{
        AttemptAttestation, AttemptIdentity, CandidateIdentity, ProfileIdentity, ReplayResult,
        ResultIdentity, RunAttempt, VerifierIdentity, WorkloadIdentity, SCHEMA_VERSION,
    };

    fn matched_record(candidate_byte: u8, executable_byte: u8, ordinal: u32) -> EvaluationRecord {
        let hex = |byte: u8| format!("{byte:02x}").repeat(32);
        let result = |byte: u8| ResultIdentity::sha256(hex(byte)).unwrap();
        EvaluationRecord {
            attempt: RunAttempt {
                schema_version: SCHEMA_VERSION,
                authorization_id: "matched-test".into(),
                ordinal,
                profile: ProfileIdentity::sha256(hex(1)).unwrap(),
                candidate: CandidateIdentity::sha256(hex(candidate_byte)).unwrap(),
                workload: WorkloadIdentity::sha256(hex(2)).unwrap(),
                verifier: VerifierIdentity::sha256(hex(3)).unwrap(),
                receipt: result(4),
                stdout: result(5),
                stderr: result(6),
                executable: result(executable_byte),
                host_facts: result(7),
                command: "checked-in-worker-v1".into(),
                measurement_boundary: MEASUREMENT_BOUNDARY.into(),
                elapsed_ns: 10,
                status: AttemptStatus::Completed,
            },
            attempt_bytes: vec![],
            replay: ReplayResult {
                schema_version: SCHEMA_VERSION,
                attempt: AttemptIdentity::sha256(hex(8)).unwrap(),
                profile: ProfileIdentity::sha256(hex(1)).unwrap(),
                verifier: VerifierIdentity::sha256(hex(3)).unwrap(),
                receipt: result(4),
                status: ReplayStatus::Valid,
                reason_code: None,
            },
            replay_bytes: vec![],
            stdout: vec![],
            stderr: vec![],
            receipt: vec![],
            candidate_manifest: vec![],
            host_facts: vec![],
            attestation: AttemptAttestation {
                schema_version: SCHEMA_VERSION,
                domain: "test".into(),
                key_purpose: "test".into(),
                verification_key: [1; 32],
                authorization: AuthorizationIdentity::sha256(hex(9)).unwrap(),
                attempt: AttemptIdentity::sha256(hex(8)).unwrap(),
                replay: result(10),
                candidate_manifest: result(11),
                signature: [0; 64],
            },
            attestation_bytes: vec![],
        }
    }

    #[test]
    fn record_refutation_and_policy_revocation_remain_distinct() {
        assert_eq!(
            RecordCheck::Refuted.blocked_outcome(),
            Some((ExitCode::Rejected, "retained_record_refuted"))
        );
        assert_eq!(
            RecordCheck::ExecutableNoLongerApproved {
                kind: CandidateKind::Honest,
                ordinal: 1,
                executable: "11".repeat(32),
            }
            .blocked_outcome(),
            Some((ExitCode::Stale, "executable_no_longer_approved"))
        );
        assert_eq!(RecordCheck::Verified.blocked_outcome(), None);
    }

    #[test]
    fn every_noncompleted_attempt_and_nonvalid_replay_blocks_timing() {
        for status in [
            AttemptStatus::Rejected,
            AttemptStatus::InfrastructureFailed,
            AttemptStatus::Unsupported,
        ] {
            let (exit, reason) =
                blocked_status(status, ReplayStatus::Valid, None).expect("must block");
            assert_eq!(exit, ExitCode::from_attempt(status));
            assert_eq!(reason, "attempt_not_completed");
        }
        for status in [
            ReplayStatus::Rejected,
            ReplayStatus::InfrastructureFailed,
            ReplayStatus::Unsupported,
            ReplayStatus::Stale,
        ] {
            let (exit, reason) =
                blocked_status(AttemptStatus::Completed, status, Some("retained_reason"))
                    .expect("must block");
            assert_eq!(exit, ExitCode::from_replay(status));
            assert_eq!(reason, "retained_reason");
        }
        assert_eq!(
            blocked_status(AttemptStatus::Completed, ReplayStatus::Valid, None),
            None
        );
    }

    #[test]
    fn matched_experiment_identity_rejects_cross_record_substitution() {
        let baseline = (1..=3)
            .map(|ordinal| matched_record(20, 21, ordinal))
            .collect::<Vec<_>>();
        let candidate = (4..=6)
            .map(|ordinal| matched_record(30, 31, ordinal))
            .collect::<Vec<_>>();
        assert!(validate_matched_experiment_identity(&baseline, &candidate).is_ok());

        let mut wrong_profile = candidate.clone();
        wrong_profile[1].attempt.profile = ProfileIdentity::sha256("ff".repeat(32)).unwrap();
        assert!(validate_matched_experiment_identity(&baseline, &wrong_profile).is_err());

        let mut changing_executable = candidate.clone();
        changing_executable[2].attempt.executable =
            ResultIdentity::sha256("ee".repeat(32)).unwrap();
        assert!(validate_matched_experiment_identity(&baseline, &changing_executable).is_err());

        let identical_candidate = (4..=6)
            .map(|ordinal| matched_record(20, 31, ordinal))
            .collect::<Vec<_>>();
        assert!(validate_matched_experiment_identity(&baseline, &identical_candidate).is_err());
    }
}

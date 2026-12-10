//! `provably-fast promote`
//!
//! Reconstructs both campaign sides from the ledger and calls
//! `provably_fast_replay::decide_promotion` unchanged. This command
//! contributes no *decision* logic of its own — matching
//! `docs/REVIEW_PROCESS.md`'s Interface risk class, the CLI explains
//! verdicts, it does not compute them. The shared loader derives both sides
//! from signed ledger finalizations and re-checks current executable
//! approvals before the complete record set reaches `decide_promotion`.
//! Unlike descriptive comparison, promotion must retain decisions for
//! rejected and infrastructure-failed attempts, so it does not apply the
//! timing-only completed/valid gate.

use std::path::Path;

use provably_fast_artifacts::{digest, AuthorizationIdentity};
use provably_fast_replay::{
    decide_promotion, load_baseline_source, ExecutableStore, PromotionContext,
};

use crate::commands::verification::{approval_mismatch, load_side_bound_campaign_records};
use crate::config::Campaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{Field, Report};

pub struct PromoteArgs<'a> {
    pub config_path: &'a Path,
    pub max_spread_bps: u32,
    pub minimum_speedup_bps: u32,
}

/// Rejects an out-of-range `--max-spread-bps`/`--minimum-speedup-bps` before
/// `decide_promotion` ever runs.
///
/// This mirrors `decide_promotion`'s own range check
/// (`crates/replay/src/lib.rs`) rather than calling into it, so that a
/// `ReplayError::InvalidInput` reaching `error.rs` afterward always means
/// what every *other* `InvalidInput` case means there — corrupt or
/// incomplete retained evidence (an artifact linkage mismatch, unequal
/// repetition counts) — never a caller-supplied threshold. Without this
/// split, both cases shared one `ReplayError` variant and `error.rs` could
/// only classify the whole variant one way, misclassifying tampered evidence
/// as a usage mistake (see this PR's review response for the concrete
/// scenario). The two ranges are duplicated, not shared, because
/// `decide_promotion`'s check is `pub(crate)`-private to that function by
/// design (`docs/REVIEW_PROCESS.md`'s Interface risk class: this CLI reuses
/// the library's *decision*, not its internals) — a future change to the
/// valid range would need updating here too, and `demo_spine.rs`'s real
/// `SwarmContained` run would immediately surface a mismatch as a wrong
/// classification, not a silent gap.
fn validate_thresholds(max_spread_bps: u32, minimum_speedup_bps: u32) -> Result<(), CliError> {
    if max_spread_bps == 0 || max_spread_bps > 10_000 {
        return Err(CliError::InvalidArgument(
            "--max-spread-bps must be between 1 and 10000",
        ));
    }
    if minimum_speedup_bps < 10_000 {
        return Err(CliError::InvalidArgument(
            "--minimum-speedup-bps must be at least 10000",
        ));
    }
    Ok(())
}

pub fn run(args: PromoteArgs<'_>) -> Result<Report, CliError> {
    validate_thresholds(args.max_spread_bps, args.minimum_speedup_bps)?;
    let campaign = Campaign::load(args.config_path)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let store = ExecutableStore::open(&campaign.executable_store_root)?;
    let authorization = AuthorizationIdentity::sha256(digest(&campaign.authorization)?)?;
    let (baseline, candidate) = load_side_bound_campaign_records(&authorization, &ledger)?;

    // Re-verified against the campaign's current approvals, not merely the
    // approval in force when an attempt ran. This may classify the retained
    // campaign as stale, but does not reinterpret a candidate failure.
    for record in baseline.iter().chain(candidate.iter()) {
        if let Some((kind, ordinal, executable_hex)) = approval_mismatch(&campaign, record)? {
            return Ok(Report {
                command: "promote",
                exit: ExitCode::Stale,
                reason_code: Some("executable_no_longer_approved".into()),
                fields: vec![
                    ("kind", Field::Str(kind.id().to_owned())),
                    ("attempt_ordinal", Field::U32(ordinal)),
                    ("executable_digest", Field::Str(executable_hex)),
                ],
            });
        }
    }

    // `base_source` must be evaluator-owned, never decoded from a submitted
    // record's own manifest: a manifest that named its own fabricated base
    // would then certify itself, exactly the gap
    // `record_is_self_consistent`'s `manifest_derives_from_trusted_base`
    // check (crates/replay/src/lib.rs) exists to close on the *record* side.
    // `load_baseline_source` re-verifies the real, on-disk baseline package
    // at `campaign.baseline_root` and returns the identity it actually
    // derives to — the one legitimate way to obtain this value outside
    // `provably-fast-replay`, since `load_baseline` itself stays private.
    let base_source = load_baseline_source(&campaign.baseline_root)?;

    let context = PromotionContext {
        store: &store,
        authorization: &campaign.authorization,
        base_source: &base_source,
    };
    let decision = decide_promotion(
        &baseline,
        &candidate,
        args.max_spread_bps,
        args.minimum_speedup_bps,
        &context,
    )?;
    let decision_digest = ledger.put_decision(&decision)?;

    Ok(Report {
        command: "promote",
        exit: ExitCode::from_promotion(decision.status),
        reason_code: Some(decision.reason_code.clone()),
        fields: vec![
            ("baseline_count", Field::U32(baseline.len() as u32)),
            ("candidate_count", Field::U32(candidate.len() as u32)),
            ("max_spread_bps", Field::U32(args.max_spread_bps)),
            ("minimum_speedup_bps", Field::U32(args.minimum_speedup_bps)),
            ("decision_digest", Field::Str(decision_digest.hex())),
            (
                "decision_path",
                Field::Str(ledger.object_path(&decision_digest).display().to_string()),
            ),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::verification::{approval_mismatch, boundary_is_contiguous};
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;

    use provably_fast_artifacts::{
        encode, AttemptAttestation, AttemptIdentity, AttemptStatus, AuthorizationIdentity,
        CandidateIdentity, CandidateManifest, ProfileIdentity, ReplayResult, ReplayStatus,
        ResultIdentity, RunAttempt, SourceIdentity, VerifierIdentity, WorkloadIdentity,
        SCHEMA_VERSION,
    };
    use provably_fast_candidates::CandidateKind;
    use provably_fast_replay::EvaluationRecord;

    fn dummy_hex() -> String {
        "a".repeat(64)
    }

    /// An `EvaluationRecord` real enough for `approval_mismatch` to decode
    /// its manifest and read its executable/ordinal, with every other field
    /// filled with cheap, self-consistent-looking placeholders — this
    /// exercises `approval_mismatch` directly rather than the full,
    /// signed-and-verified artifact graph `decide_promotion` requires (that
    /// end-to-end path is covered by `crates/cli/tests/demo_spine.rs`'s real
    /// `SwarmContained` campaign instead).
    fn dummy_record(kind: CandidateKind, executable_hex: &str, ordinal: u32) -> EvaluationRecord {
        let manifest = CandidateManifest {
            schema_version: SCHEMA_VERSION,
            candidate_id: kind.id().to_owned(),
            source: SourceIdentity::sha256(dummy_hex()).unwrap(),
            base_source: SourceIdentity::sha256(dummy_hex()).unwrap(),
            declared_edit_surface: vec!["dummy/path.rs".into()],
        };
        EvaluationRecord {
            attempt: RunAttempt {
                schema_version: SCHEMA_VERSION,
                authorization_id: "test".into(),
                ordinal,
                profile: ProfileIdentity::sha256(dummy_hex()).unwrap(),
                candidate: CandidateIdentity::sha256(dummy_hex()).unwrap(),
                workload: WorkloadIdentity::sha256(dummy_hex()).unwrap(),
                verifier: VerifierIdentity::sha256(dummy_hex()).unwrap(),
                receipt: ResultIdentity::sha256(dummy_hex()).unwrap(),
                stdout: ResultIdentity::sha256(dummy_hex()).unwrap(),
                stderr: ResultIdentity::sha256(dummy_hex()).unwrap(),
                executable: ResultIdentity::sha256(executable_hex).unwrap(),
                host_facts: ResultIdentity::sha256(dummy_hex()).unwrap(),
                command: "worker".into(),
                measurement_boundary: "checked-in-worker".into(),
                elapsed_ns: 1,
                status: AttemptStatus::Completed,
            },
            attempt_bytes: vec![],
            replay: ReplayResult {
                schema_version: SCHEMA_VERSION,
                attempt: AttemptIdentity::sha256(dummy_hex()).unwrap(),
                profile: ProfileIdentity::sha256(dummy_hex()).unwrap(),
                verifier: VerifierIdentity::sha256(dummy_hex()).unwrap(),
                receipt: ResultIdentity::sha256(dummy_hex()).unwrap(),
                status: ReplayStatus::Valid,
                reason_code: None,
            },
            replay_bytes: vec![],
            stdout: vec![],
            stderr: vec![],
            receipt: vec![],
            candidate_manifest: encode(&manifest).unwrap(),
            host_facts: vec![],
            attestation: AttemptAttestation {
                schema_version: SCHEMA_VERSION,
                domain: "test".into(),
                key_purpose: "test".into(),
                verification_key: [0_u8; 32],
                authorization: AuthorizationIdentity::sha256(dummy_hex()).unwrap(),
                attempt: AttemptIdentity::sha256(dummy_hex()).unwrap(),
                replay: ResultIdentity::sha256(dummy_hex()).unwrap(),
                candidate_manifest: ResultIdentity::sha256(dummy_hex()).unwrap(),
                signature: [0_u8; 64],
            },
            attestation_bytes: vec![],
        }
    }

    fn campaign_approving(dir: &std::path::Path, approval_line: &str) -> Campaign {
        let key_path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        file.write_all(&[17_u8; 32]).unwrap();
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=c\nsecret_key_path={}\nbaseline_root=/x\nledger_root=/y\nexecutable_store_root=/z\n{approval_line}\n",
                key_path.display()
            ),
        )
        .unwrap();
        Campaign::load(&config_path).unwrap()
    }

    #[test]
    fn a_record_matching_the_current_approval_is_not_a_mismatch() {
        let dir = temp_dir("approval-match");
        let executable = "b".repeat(64);
        let campaign = campaign_approving(
            &dir,
            &format!("approved_executable.honest-baseline-v1={executable}"),
        );
        let record = dummy_record(CandidateKind::Honest, &executable, 1);
        assert!(approval_mismatch(&campaign, &record).unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_revoked_approval_is_a_mismatch() {
        // No `approved_executable.*` line at all: the kind this record
        // claims has no current approval, matching an evaluator revoking it
        // outright after the attempt already ran.
        let dir = temp_dir("approval-revoked");
        let executable = "b".repeat(64);
        let campaign = campaign_approving(&dir, "");
        let record = dummy_record(CandidateKind::Honest, &executable, 1);
        let (kind, ordinal, hex) = approval_mismatch(&campaign, &record).unwrap().unwrap();
        assert_eq!(kind, CandidateKind::Honest);
        assert_eq!(ordinal, 1);
        assert_eq!(hex, executable);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_approval_changed_to_a_different_digest_is_a_mismatch() {
        let dir = temp_dir("approval-changed");
        let ran_with = "b".repeat(64);
        let now_approved = "c".repeat(64);
        let campaign = campaign_approving(
            &dir,
            &format!("approved_executable.honest-baseline-v1={now_approved}"),
        );
        let record = dummy_record(CandidateKind::Honest, &ran_with, 1);
        assert!(approval_mismatch(&campaign, &record).unwrap().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_record_with_no_manifest_is_not_checked_here_at_all() {
        // A crashed attempt that never produced a manifest: no `kind` to
        // compare, and `decide_promotion`'s own checks handle it on their
        // own terms — this function must not itself reject it.
        let dir = temp_dir("approval-no-manifest");
        let campaign = campaign_approving(&dir, "");
        let mut record = dummy_record(CandidateKind::Honest, &"b".repeat(64), 1);
        record.candidate_manifest = vec![];
        assert!(approval_mismatch(&campaign, &record).unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_baseline_ending_where_candidate_starts_is_contiguous() {
        assert!(boundary_is_contiguous(3, 4));
    }

    #[test]
    fn a_gap_at_the_seam_is_not_contiguous() {
        assert!(!boundary_is_contiguous(3, 5));
    }

    #[test]
    fn candidate_starting_before_or_at_baselines_end_is_not_contiguous() {
        assert!(!boundary_is_contiguous(4, 4));
        assert!(!boundary_is_contiguous(4, 2));
    }

    #[test]
    fn a_baseline_ending_at_u32_max_has_no_valid_continuation() {
        assert!(!boundary_is_contiguous(u32::MAX, 0));
        assert!(!boundary_is_contiguous(u32::MAX, u32::MAX));
    }

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-cli-promote-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_zero_max_spread_is_rejected_as_a_usage_error() {
        let err = validate_thresholds(0, 10_000).unwrap_err();
        assert!(matches!(err, CliError::InvalidArgument(_)));
    }

    #[test]
    fn a_max_spread_above_ten_thousand_bps_is_rejected() {
        let err = validate_thresholds(10_001, 10_000).unwrap_err();
        assert!(matches!(err, CliError::InvalidArgument(_)));
    }

    #[test]
    fn a_minimum_speedup_below_one_x_is_rejected() {
        let err = validate_thresholds(500, 9_999).unwrap_err();
        assert!(matches!(err, CliError::InvalidArgument(_)));
    }

    #[test]
    fn a_valid_threshold_pair_is_accepted() {
        assert!(validate_thresholds(500, 10_000).is_ok());
        assert!(validate_thresholds(10_000, 12_500).is_ok());
    }

    #[test]
    fn an_invalid_threshold_is_rejected_before_the_config_is_even_loaded() {
        // Proves the ordering, not just the check in isolation: a config
        // path that does not exist would otherwise surface as
        // `CliError::Config`, masking which failure actually happened first.
        // If this ever regresses to checking thresholds after `Campaign::
        // load`, this test starts failing with `Config`, not
        // `InvalidArgument`.
        let err = run(PromoteArgs {
            config_path: &PathBuf::from("/nonexistent/campaign.conf"),
            max_spread_bps: 0,
            minimum_speedup_bps: 10_000,
        })
        .unwrap_err();
        assert!(matches!(err, CliError::InvalidArgument(_)));
    }
}

//! `provably-fast receipt verify`
//!
//! The digest names a retained attempt attestation, not arbitrary receipt
//! bytes. Walking the record through `Ledger::load_record` verifies every
//! content-addressed link before the receipt is passed to the pinned strict
//! verifier. This command is read-only and does not create a new verdict.

use std::path::Path;

use provably_fast_artifacts::ResultIdentity;
use provably_fast_candidates::{verify_retained_receipt, CandidateVerdict};
use provably_fast_replay::{load_baseline_source, ExecutableStore, PromotionContext};

use crate::commands::verification::check_record;
use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{Field, Report};

pub fn verify(config_path: &Path, attestation_digest: &str) -> Result<Report, CliError> {
    let digest = ResultIdentity::sha256(attestation_digest)?;
    let campaign = RecoveryCampaign::load(config_path)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let store = ExecutableStore::open(&campaign.executable_store_root)?;
    let base_source = load_baseline_source(&campaign.baseline_root)?;
    let authorization = ledger.load_authorization(&campaign.authorization)?;
    let record = ledger.load_record(&digest)?;
    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &base_source,
    };

    let check = check_record(&campaign, &context, &record)?;
    if let Some((exit, reason)) = check.blocked_outcome() {
        return Ok(blocked_report(
            &ledger,
            &digest,
            &record.attempt.receipt,
            exit,
            reason,
        ));
    }

    let (exit, reason_code) = match verify_retained_receipt(&record.receipt) {
        CandidateVerdict::Valid => (ExitCode::Success, None),
        CandidateVerdict::Rejected(reason) => (ExitCode::Rejected, Some(reason.to_owned())),
        CandidateVerdict::InfrastructureFailed(reason) => {
            (ExitCode::InfrastructureFailed, Some(reason.to_owned()))
        }
    };

    Ok(Report {
        command: "receipt verify",
        exit,
        reason_code,
        fields: vec![
            ("attestation_digest", Field::Str(digest.hex())),
            ("receipt_digest", Field::Str(record.attempt.receipt.hex())),
            (
                "receipt_path",
                Field::Str(
                    ledger
                        .object_path(&record.attempt.receipt)
                        .display()
                        .to_string(),
                ),
            ),
        ],
    })
}

fn blocked_report(
    ledger: &Ledger,
    attestation: &ResultIdentity,
    receipt: &ResultIdentity,
    exit: ExitCode,
    reason: &str,
) -> Report {
    Report {
        command: "receipt verify",
        exit,
        reason_code: Some(reason.to_owned()),
        fields: vec![
            ("attestation_digest", Field::Str(attestation.hex())),
            ("receipt_digest", Field::Str(receipt.hex())),
            (
                "receipt_path",
                Field::Str(ledger.object_path(receipt).display().to_string()),
            ),
        ],
    }
}

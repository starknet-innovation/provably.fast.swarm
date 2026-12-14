//! `provably-fast replay`
//!
//! Rebuilds one evaluation record from retained bytes, re-runs the trusted
//! per-record verifier with evaluator-owned context, and re-checks the current
//! executable approval. It never writes to the ledger.

use std::path::Path;

use provably_fast_artifacts::ResultIdentity;
use provably_fast_replay::{load_baseline_source, ExecutableStore, PromotionContext};

use crate::commands::verification::{check_record, RecordCheck};
use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{Field, Report};

pub fn run(config_path: &Path, attestation_digest: &str) -> Result<Report, CliError> {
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
    let (exit, reason_code, mut fields) = match &check {
        RecordCheck::Verified => (
            ExitCode::from_replay(record.replay.status),
            record.replay.reason_code.clone(),
            Vec::new(),
        ),
        RecordCheck::ExecutableNoLongerApproved {
            kind,
            ordinal: _,
            executable,
        } => {
            let (exit, reason) = check
                .blocked_outcome()
                .expect("a revoked approval is a blocked record");
            (
                exit,
                Some(reason.into()),
                vec![
                    ("kind", Field::Str(kind.id().to_owned())),
                    ("executable_digest", Field::Str(executable.clone())),
                ],
            )
        }
        RecordCheck::Refuted => {
            let (exit, reason) = check
                .blocked_outcome()
                .expect("a refuted record is a blocked record");
            (exit, Some(reason.into()), Vec::new())
        }
    };
    fields.extend([
        ("attestation_digest", Field::Str(digest.hex())),
        ("attempt_ordinal", Field::U32(record.attempt.ordinal)),
        ("receipt_digest", Field::Str(record.attempt.receipt.hex())),
        (
            "replay_status",
            Field::Str(replay_status_name(record.replay.status).to_owned()),
        ),
    ]);

    Ok(Report {
        command: "replay",
        exit,
        reason_code,
        fields,
    })
}

fn replay_status_name(status: provably_fast_artifacts::ReplayStatus) -> &'static str {
    use provably_fast_artifacts::ReplayStatus::*;
    match status {
        Valid => "VALID",
        Rejected => "REJECTED",
        InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        Unsupported => "UNSUPPORTED",
        Stale => "STALE",
    }
}

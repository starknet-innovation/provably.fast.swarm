//! `provably-fast explain`
//!
//! Looks up one retained object by digest and prints what it decodes as.
//! This is the "artifact view" internal #13's Lane 4 will eventually build a page
//! around (manifests, digests, receipt identity, non-claims); here it is the
//! same lookup as a single command, with no narrative generation and no new
//! verdict logic — matching the Interface risk class in
//! `docs/REVIEW_PROCESS.md`.
//!
//! Every artifact type this repository defines is tried in turn; the first
//! one whose tag byte matches is decoded and its fields printed. An object
//! that matches none of them is one of the four raw, non-artifact buffers a
//! record retains (`receipt`, `stdout`, `stderr`, `host_facts`) and is
//! reported as an opaque blob rather than mis-reported as a decode failure.

use std::path::Path;

use provably_fast_artifacts::{
    decode, AttemptAttestation, AttemptReservation, CampaignAuthorization, CampaignSide,
    CandidateManifest, PromotionDecision, ReplayResult, ReservationFailure,
    ReservationFailureStatus, ResultIdentity, RunAttempt,
};

use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{Field, Report};

pub fn run(config_path: &Path, digest_hex: &str) -> Result<Report, CliError> {
    let campaign = RecoveryCampaign::load(config_path)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let identity = ResultIdentity::sha256(digest_hex)
        .map_err(|_| CliError::InvalidArgument("--digest must be a 64-character hex sha256"))?;
    let bytes = ledger.get(&identity)?;
    let path = ledger.object_path(&identity).display().to_string();

    let mut fields = vec![
        ("digest", Field::Str(digest_hex.to_owned())),
        ("path", Field::Str(path)),
        ("size_bytes", Field::U64(bytes.len() as u64)),
    ];

    let artifact_type = if let Ok(v) = decode::<RunAttempt>(&bytes) {
        fields.push(("candidate", Field::Str(v.candidate.hex())));
        fields.push(("ordinal", Field::U32(v.ordinal)));
        // Named `worker_command`, not `command`: the latter is the
        // envelope's own reserved field on every `Report` (this command's
        // own name, e.g. `"explain"`) — the same collision class the
        // `ReplayResult`/`PromotionDecision` arms below avoid, caught here
        // while fixing those rather than left for a later discovery.
        fields.push(("worker_command", Field::Str(v.command)));
        fields.push(("measurement_boundary", Field::Str(v.measurement_boundary)));
        fields.push(("elapsed_ns", Field::U64(v.elapsed_ns)));
        "RunAttempt"
    } else if let Ok(v) = decode::<ReplayResult>(&bytes) {
        fields.push(("attempt", Field::Str(v.attempt.hex())));
        fields.push(("receipt", Field::Str(v.receipt.hex())));
        // Named `replay_reason_code`, not `reason_code`: every `Report`
        // already emits an envelope `reason_code` (this command's own,
        // always `None` here — `explain` looked the object up
        // successfully). Reusing the name would silently produce two JSON
        // members with the same key, and which one a consumer's parser
        // keeps is unspecified.
        if let Some(reason) = v.reason_code {
            fields.push(("replay_reason_code", Field::Str(reason)));
        }
        "ReplayResult"
    } else if let Ok(v) = decode::<AttemptAttestation>(&bytes) {
        fields.push(("attempt", Field::Str(v.attempt.hex())));
        fields.push(("replay", Field::Str(v.replay.hex())));
        fields.push(("candidate_manifest", Field::Str(v.candidate_manifest.hex())));
        fields.push(("authorization", Field::Str(v.authorization.hex())));
        "AttemptAttestation"
    } else if let Ok(v) = decode::<CandidateManifest>(&bytes) {
        fields.push(("candidate_id", Field::Str(v.candidate_id)));
        fields.push(("base_source", Field::Str(v.base_source.hex())));
        fields.push((
            "declared_edit_surface",
            Field::List(v.declared_edit_surface),
        ));
        "CandidateManifest"
    } else if let Ok(v) = decode::<PromotionDecision>(&bytes) {
        // `promotion_status`/`decision_reason_code`, not `status`/
        // `reason_code`: those two names are the envelope's own reserved
        // fields on every `Report` (see the `ReplayResult` arm above for
        // why colliding with them is a real bug, not a style choice).
        fields.push((
            "promotion_status",
            Field::Str(promotion_status_name(v.status).to_owned()),
        ));
        fields.push(("decision_reason_code", Field::Str(v.reason_code)));
        fields.push((
            "baseline_attempts",
            Field::List(v.baseline_attempts.iter().map(|a| a.hex()).collect()),
        ));
        fields.push((
            "candidate_attempts",
            Field::List(v.candidate_attempts.iter().map(|a| a.hex()).collect()),
        ));
        "PromotionDecision"
    } else if let Ok(v) = decode::<CampaignAuthorization>(&bytes) {
        fields.push(("authorization_id", Field::Str(v.authorization_id)));
        "CampaignAuthorization"
    } else if let Ok(v) = decode::<AttemptReservation>(&bytes) {
        fields.push(("authorization", Field::Str(v.authorization.hex())));
        fields.push(("side", Field::Str(campaign_side_name(v.side).into())));
        fields.push(("ordinal", Field::U32(v.ordinal)));
        "AttemptReservation"
    } else if let Ok(v) = decode::<ReservationFailure>(&bytes) {
        fields.push(("reservation", Field::Str(v.reservation.hex())));
        fields.push(("authorization", Field::Str(v.authorization.hex())));
        fields.push(("side", Field::Str(campaign_side_name(v.side).into())));
        fields.push(("ordinal", Field::U32(v.ordinal)));
        fields.push((
            "failure_status",
            Field::Str(reservation_failure_status_name(v.status).into()),
        ));
        fields.push(("failure_reason_code", Field::Str(v.reason_code)));
        "ReservationFailure"
    } else {
        "opaque"
    };
    fields.insert(0, ("artifact_type", Field::Str(artifact_type.to_owned())));

    Ok(Report {
        command: "explain",
        exit: ExitCode::Success,
        reason_code: None,
        fields,
    })
}

fn campaign_side_name(side: CampaignSide) -> &'static str {
    match side {
        CampaignSide::Baseline => "baseline",
        CampaignSide::Candidate => "candidate",
    }
}

fn reservation_failure_status_name(status: ReservationFailureStatus) -> &'static str {
    match status {
        ReservationFailureStatus::Aborted => "ABORTED",
        ReservationFailureStatus::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
    }
}

fn promotion_status_name(status: provably_fast_artifacts::PromotionStatus) -> &'static str {
    use provably_fast_artifacts::PromotionStatus::*;
    match status {
        Promoted => "PROMOTED",
        ValidButNotPromoted => "VALID_BUT_NOT_PROMOTED",
        Rejected => "REJECTED",
        InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        Unsupported => "UNSUPPORTED",
        Stale => "STALE",
    }
}

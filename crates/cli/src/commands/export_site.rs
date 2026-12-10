//! Deterministic, read-only evidence export for the static site.
//!
//! The exporter is intentionally not a promotion engine. It accepts verdicts
//! only from the campaign's canonical retained `PromotionDecision` sequence,
//! re-verifies every referenced record, and derives timing fields solely for
//! display. Any incomplete legacy decision history or broken artifact link
//! aborts before the output directory becomes visible.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use provably_fast_artifacts::{
    decode, AttemptStatus, AuthorizationIdentity, CandidateManifest, PromotionDecision,
    PromotionStatus, ReplayStatus, ResultIdentity,
};
use provably_fast_baseline::{REPOSITORY, UPSTREAM_TREE_OBJECT_ID};
use provably_fast_replay::{
    decide_promotion, load_baseline_source, EvaluationRecord, ExecutableStore, PromotionContext,
};
use provably_fast_strict_profile::{TOOLCHAIN_ID, UPSTREAM_REVISION};
use sha2::{Digest, Sha256};

use crate::commands::verification::{
    check_record, load_side_bound_campaign_records, validate_matched_experiment_identity,
    RecordCheck,
};
use crate::config::{ExecutableApprovalPolicy, RecoveryCampaign};
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{json_string, Field, Report};

const SITE_SCHEMA_VERSION: u32 = 1;
const JSON_SAFE_INTEGER_MAX: u64 = 9_007_199_254_740_991;

pub fn run(config_paths: &[PathBuf], out: &Path) -> Result<Report, CliError> {
    if config_paths.is_empty() {
        return Err(CliError::InvalidArgument(
            "export-site requires at least one --config",
        ));
    }
    let mut campaigns = Vec::with_capacity(config_paths.len());
    for config_path in config_paths {
        match prepare_campaign(config_path)? {
            PreparedCampaign::Ready(campaign) => campaigns.push(campaign),
            PreparedCampaign::Blocked(report) => return Ok(report),
        }
    }
    normalize_campaigns(&mut campaigns)?;
    validate_json_numeric_contract(&campaigns)?;

    let index_json = render_index(&campaigns);
    publish_tree(out, &index_json, &campaigns)?;
    let record_count = campaigns
        .iter()
        .map(|campaign| campaign.baseline.len() + campaign.candidate.len())
        .sum::<usize>();
    let decision_count = campaigns
        .iter()
        .map(|campaign| campaign.decisions.len())
        .sum::<usize>();

    let campaign_count = u32::try_from(campaigns.len())
        .map_err(|_| invalid_evidence("campaign count does not fit in u32"))?;
    let record_count = u32::try_from(record_count)
        .map_err(|_| invalid_evidence("record count does not fit in u32"))?;
    let decision_count = u32::try_from(decision_count)
        .map_err(|_| invalid_evidence("decision count does not fit in u32"))?;
    let mut fields = vec![
        ("campaign_count", Field::U32(campaign_count)),
        ("record_count", Field::U32(record_count)),
        ("decision_count", Field::U32(decision_count)),
        ("output_path", Field::Str(out.display().to_string())),
    ];
    if let [campaign] = campaigns.as_slice() {
        fields.insert(
            0,
            ("authorization", Field::Str(campaign.authorization.hex())),
        );
    }
    Ok(Report {
        command: "export-site",
        exit: ExitCode::Success,
        reason_code: None,
        fields,
    })
}

enum PreparedCampaign {
    Ready(CampaignExport),
    Blocked(Report),
}

struct CampaignExport {
    authorization: AuthorizationIdentity,
    authorization_id: String,
    baseline: Vec<RecordEntry>,
    candidate: Vec<RecordEntry>,
    decisions: Vec<DecisionEntry>,
}

fn normalize_campaigns(campaigns: &mut [CampaignExport]) -> Result<(), CliError> {
    campaigns.sort_by(|left, right| left.authorization.hex().cmp(&right.authorization.hex()));
    if campaigns
        .windows(2)
        .any(|pair| pair[0].authorization == pair[1].authorization)
    {
        return Err(invalid_evidence(
            "export-site received the same campaign authorization more than once",
        ));
    }
    Ok(())
}

fn ensure_json_safe(value: u64, message: &'static str) -> Result<(), CliError> {
    if value > JSON_SAFE_INTEGER_MAX {
        return Err(invalid_evidence(message));
    }
    Ok(())
}

/// Invariant: every schema-v1 integer is exactly representable by all
/// consumers, including JavaScript, before any export path becomes visible.
fn validate_json_numeric_contract(campaigns: &[CampaignExport]) -> Result<(), CliError> {
    for campaign in campaigns {
        for record in campaign.baseline.iter().chain(&campaign.candidate) {
            ensure_json_safe(
                record.record.attempt.elapsed_ns,
                "elapsed_ns exceeds the schema-v1 exact JSON integer range",
            )?;
        }
        for decision in &campaign.decisions {
            if let Some(metric) = decision.metric {
                ensure_json_safe(
                    metric.baseline_median_ns,
                    "baseline_median_ns exceeds the schema-v1 exact JSON integer range",
                )?;
                ensure_json_safe(
                    metric.candidate_median_ns,
                    "candidate_median_ns exceeds the schema-v1 exact JSON integer range",
                )?;
                ensure_json_safe(
                    metric.speedup_ratio_bps,
                    "speedup_ratio_bps exceeds the schema-v1 exact JSON integer range",
                )?;
            }
        }
    }
    Ok(())
}

fn render_index(campaigns: &[CampaignExport]) -> String {
    format!(
        "{{\"schema_version\":{SITE_SCHEMA_VERSION},\"campaigns\":[{}]}}\n",
        campaigns
            .iter()
            .map(|campaign| json_string(&campaign.authorization.hex()))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn prepare_campaign(config_path: &Path) -> Result<PreparedCampaign, CliError> {
    let campaign = RecoveryCampaign::load(config_path)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let authorization = campaign.authorization.clone();
    let retained_authorization = ledger.load_authorization(&authorization)?;

    // Directional performance evidence must come from signed reservation
    // finalizations and form one complete, gapless matched campaign. Reusing
    // the comparison loader keeps cardinality and seam checks identical.
    let (baseline_records, candidate_records) =
        load_side_bound_campaign_records(&authorization, &ledger)?;
    validate_matched_experiment_identity(&baseline_records, &candidate_records)?;
    let store = ExecutableStore::open(&campaign.executable_store_root)?;
    let base_source = load_baseline_source(&campaign.baseline_root)?;
    let context = PromotionContext {
        store: &store,
        authorization: &retained_authorization,
        base_source: &base_source,
    };
    let baseline = load_and_verify_side(&campaign, &authorization, baseline_records, &context)?;
    let candidate = load_and_verify_side(&campaign, &authorization, candidate_records, &context)?;

    if let Some(blocked) = baseline
        .iter()
        .chain(&candidate)
        .find(|entry| entry.verification != Verification::Verified)
    {
        return Ok(PreparedCampaign::Blocked(blocked_report(
            &authorization,
            blocked,
        )));
    }

    let decisions =
        load_and_verify_decisions(&ledger, &authorization, &baseline, &candidate, &context)?;
    Ok(PreparedCampaign::Ready(CampaignExport {
        authorization,
        authorization_id: retained_authorization.authorization_id,
        baseline,
        candidate,
        decisions,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verification {
    Verified,
    Refuted,
    ApprovalRevoked,
}

struct RecordEntry {
    attestation: ResultIdentity,
    record: EvaluationRecord,
    candidate_manifest: Option<CandidateManifest>,
    verification: Verification,
}

struct DecisionEntry {
    digest: ResultIdentity,
    decision: PromotionDecision,
    metric: Option<Metric>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Metric {
    baseline_median_ns: u64,
    candidate_median_ns: u64,
    speedup_ratio_bps: u64,
}

fn load_and_verify_side(
    campaign: &impl ExecutableApprovalPolicy,
    authorization: &AuthorizationIdentity,
    retained_records: Vec<EvaluationRecord>,
    context: &PromotionContext<'_>,
) -> Result<Vec<RecordEntry>, CliError> {
    let mut records = Vec::with_capacity(retained_records.len());
    for record in retained_records {
        let attestation = ResultIdentity::sha256(hex_digest(&record.attestation_bytes))?;
        let verification = match check_record(campaign, context, &record)? {
            RecordCheck::Verified => Verification::Verified,
            RecordCheck::Refuted => Verification::Refuted,
            RecordCheck::ExecutableNoLongerApproved { .. } => Verification::ApprovalRevoked,
        };
        if record.attestation.authorization != *authorization {
            return Err(invalid_evidence(
                "campaign index contains an attestation for another authorization",
            ));
        }
        let candidate_manifest =
            if record.candidate_manifest.is_empty() || verification == Verification::Refuted {
                None
            } else {
                Some(decode::<CandidateManifest>(&record.candidate_manifest)?)
            };
        records.push(RecordEntry {
            attestation,
            record,
            candidate_manifest,
            verification,
        });
    }
    records.sort_by_key(|entry| entry.record.attempt.ordinal);
    Ok(records)
}

fn load_and_verify_decisions(
    ledger: &Ledger,
    authorization: &AuthorizationIdentity,
    baseline: &[RecordEntry],
    candidate: &[RecordEntry],
    context: &PromotionContext<'_>,
) -> Result<Vec<DecisionEntry>, CliError> {
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    for decision_digest in ledger.campaign_decisions(authorization)? {
        if !seen.insert(decision_digest.hex()) {
            return Err(invalid_evidence(
                "canonical decision sequence contains a duplicate digest",
            ));
        }
        let decision: PromotionDecision = decode(&ledger.get(&decision_digest)?)?;
        if decision.authorization != *authorization {
            return Err(invalid_evidence(
                "retained decision names another campaign authorization",
            ));
        }
        if decision.baseline_attestations
            != baseline
                .iter()
                .map(|entry| entry.attestation.clone())
                .collect::<Vec<_>>()
            || decision.candidate_attestations
                != candidate
                    .iter()
                    .map(|entry| entry.attestation.clone())
                    .collect::<Vec<_>>()
        {
            return Err(invalid_evidence(
                "retained decision does not cover the canonical campaign attempt sequence",
            ));
        }
        let baseline_records = decision_records(&decision, true, baseline)?;
        let candidate_records = decision_records(&decision, false, candidate)?;
        let reproduced = decide_promotion(
            &baseline_records
                .iter()
                .map(|record| (*record).clone())
                .collect::<Vec<_>>(),
            &candidate_records
                .iter()
                .map(|record| (*record).clone())
                .collect::<Vec<_>>(),
            decision.max_spread_bps,
            decision.minimum_speedup_bps,
            context,
        )?;
        if reproduced != decision {
            return Err(invalid_evidence(
                "retained promotion decision does not reproduce exactly",
            ));
        }
        let metric = match decision.status {
            PromotionStatus::Promoted => {
                if baseline_records
                    .iter()
                    .chain(&candidate_records)
                    .any(|record| {
                        record.attempt.status != AttemptStatus::Completed
                            || record.replay.status != ReplayStatus::Valid
                    })
                {
                    return Err(invalid_evidence(
                        "metric-bearing decision does not reference one valid matched experiment",
                    ));
                }
                Some(metric(&baseline_records, &candidate_records)?)
            }
            PromotionStatus::ValidButNotPromoted
                if decision.reason_code != "unstable_measurement" =>
            {
                if baseline_records
                    .iter()
                    .chain(&candidate_records)
                    .any(|record| {
                        record.attempt.status != AttemptStatus::Completed
                            || record.replay.status != ReplayStatus::Valid
                    })
                {
                    return Err(invalid_evidence(
                        "metric-bearing decision does not reference one valid matched experiment",
                    ));
                }
                Some(metric(&baseline_records, &candidate_records)?)
            }
            PromotionStatus::ValidButNotPromoted
            | PromotionStatus::Rejected
            | PromotionStatus::InfrastructureFailed
            | PromotionStatus::Unsupported
            | PromotionStatus::Stale => None,
        };
        entries.push(DecisionEntry {
            digest: decision_digest,
            decision,
            metric,
        });
    }
    Ok(entries)
}

fn decision_records<'a>(
    decision: &PromotionDecision,
    baseline_side: bool,
    side: &'a [RecordEntry],
) -> Result<Vec<&'a EvaluationRecord>, CliError> {
    let (attestations, attempts, replays) = if baseline_side {
        (
            &decision.baseline_attestations,
            &decision.baseline_attempts,
            &decision.baseline_replays,
        )
    } else {
        (
            &decision.candidate_attestations,
            &decision.candidate_attempts,
            &decision.candidate_replays,
        )
    };
    if attestations.len() != attempts.len() || attestations.len() != replays.len() {
        return Err(invalid_evidence(
            "retained decision has unequal attestation, attempt, and replay lists",
        ));
    }
    let mut records = Vec::with_capacity(attestations.len());
    for ((attestation, attempt), replay) in attestations.iter().zip(attempts).zip(replays) {
        let entry = side
            .iter()
            .find(|entry| &entry.attestation == attestation)
            .ok_or_else(|| invalid_evidence("decision references an unindexed attestation"))?;
        if entry.record.attestation.attempt != *attempt {
            return Err(invalid_evidence(
                "decision attempt does not match its retained attestation",
            ));
        }
        let replay_digest = ResultIdentity::sha256(hex_digest(&entry.record.replay_bytes))?;
        if replay_digest != *replay {
            return Err(invalid_evidence(
                "decision replay does not match its retained attestation",
            ));
        }
        records.push(&entry.record);
    }
    Ok(records)
}

fn metric(
    baseline: &[&EvaluationRecord],
    candidate: &[&EvaluationRecord],
) -> Result<Metric, CliError> {
    if baseline.is_empty() || candidate.is_empty() {
        return Err(invalid_evidence(
            "a metric-bearing decision has an empty campaign side",
        ));
    }
    metric_from_times(
        &baseline
            .iter()
            .map(|record| record.attempt.elapsed_ns)
            .collect::<Vec<_>>(),
        &candidate
            .iter()
            .map(|record| record.attempt.elapsed_ns)
            .collect::<Vec<_>>(),
    )
}

fn metric_from_times(baseline: &[u64], candidate: &[u64]) -> Result<Metric, CliError> {
    if baseline.is_empty() || candidate.is_empty() {
        return Err(invalid_evidence(
            "a metric-bearing decision has an empty campaign side",
        ));
    }
    let baseline_median_ns = median(baseline);
    let candidate_median_ns = median(candidate);
    if candidate_median_ns == 0 {
        return Err(invalid_evidence(
            "candidate median is zero in a metric-bearing decision",
        ));
    }
    let speedup = u128::from(baseline_median_ns) * 10_000 / u128::from(candidate_median_ns);
    let speedup_ratio_bps = u64::try_from(speedup)
        .map_err(|_| invalid_evidence("derived speedup does not fit in u64"))?;
    Ok(Metric {
        baseline_median_ns,
        candidate_median_ns,
        speedup_ratio_bps,
    })
}

fn hex_digest(bytes: &[u8]) -> String {
    crate::ledger::encode_hex(&Sha256::digest(bytes))
}

fn median(values: &[u64]) -> u64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    values[values.len() / 2]
}

fn render_campaign(
    authorization: &AuthorizationIdentity,
    authorization_id: &str,
    baseline: &[RecordEntry],
    candidate: &[RecordEntry],
    decisions: &[DecisionEntry],
) -> String {
    let mut out = format!(
        "{{\"schema_version\":{SITE_SCHEMA_VERSION},\"authorization\":{},\"authorization_id\":{},\"baseline\":[",
        json_string(&authorization.hex()),
        json_string(authorization_id)
    );
    render_records(&mut out, baseline);
    out.push_str("],\"candidate\":[");
    render_records(&mut out, candidate);
    out.push_str("],\"decisions\":[");
    for (index, entry) in decisions.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str(&render_decision(entry));
    }
    out.push_str("]}\n");
    out
}

fn render_records(out: &mut String, records: &[RecordEntry]) {
    for (index, entry) in records.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        let reason = entry
            .record
            .replay
            .reason_code
            .as_deref()
            .map(json_string)
            .unwrap_or_else(|| "null".into());
        let candidate_id = entry
            .candidate_manifest
            .as_ref()
            .map(|manifest| manifest.candidate_id.as_str())
            .map(json_string)
            .unwrap_or_else(|| "null".into());
        let source = entry
            .candidate_manifest
            .as_ref()
            .map(|manifest| json_string(&manifest.source.hex()))
            .unwrap_or_else(|| "null".into());
        let base_source = entry
            .candidate_manifest
            .as_ref()
            .map(|manifest| json_string(&manifest.base_source.hex()))
            .unwrap_or_else(|| "null".into());
        let host_facts_text = std::str::from_utf8(&entry.record.host_facts)
            .ok()
            .map(json_string)
            .unwrap_or_else(|| "null".into());
        let host_facts_hex = crate::ledger::encode_hex(&entry.record.host_facts);
        out.push_str(&format!(
            "{{\"ordinal\":{},\"attestation\":{},\"attempt\":{},\"replay\":{},\"attempt_status\":{},\"replay_status\":{},\"reason_code\":{},\"elapsed_ns\":{},\"profile\":{},\"workload\":{},\"verifier\":{},\"candidate\":{},\"executable\":{},\"receipt\":{},\"stdout\":{},\"stderr\":{},\"candidate_manifest\":{},\"host_facts\":{},\"host_facts_hex\":{},\"host_facts_text\":{},\"command\":{},\"measurement_boundary\":{},\"candidate_id\":{},\"source\":{},\"base_source\":{},\"repository\":{},\"revision\":{},\"tree\":{},\"toolchain\":{},\"verification\":\"VERIFIED\"}}",
            entry.record.attempt.ordinal,
            json_string(&entry.attestation.hex()),
            json_string(&entry.record.replay.attempt.hex()),
            json_string(&entry.record.attestation.replay.hex()),
            json_string(attempt_status(entry.record.attempt.status)),
            json_string(replay_status(entry.record.replay.status)),
            reason,
            entry.record.attempt.elapsed_ns,
            json_string(&entry.record.attempt.profile.hex()),
            json_string(&entry.record.attempt.workload.hex()),
            json_string(&entry.record.attempt.verifier.hex()),
            json_string(&entry.record.attempt.candidate.hex()),
            json_string(&entry.record.attempt.executable.hex()),
            json_string(&entry.record.attempt.receipt.hex()),
            json_string(&entry.record.attempt.stdout.hex()),
            json_string(&entry.record.attempt.stderr.hex()),
            json_string(&entry.record.attestation.candidate_manifest.hex()),
            json_string(&entry.record.attempt.host_facts.hex()),
            json_string(&host_facts_hex),
            host_facts_text,
            json_string(&entry.record.attempt.command),
            json_string(&entry.record.attempt.measurement_boundary),
            candidate_id,
            source,
            base_source,
            json_string(REPOSITORY),
            json_string(UPSTREAM_REVISION),
            json_string(UPSTREAM_TREE_OBJECT_ID),
            json_string(TOOLCHAIN_ID),
        ));
    }
}

fn render_decision(entry: &DecisionEntry) -> String {
    let list = |items: &[ResultIdentity]| {
        items
            .iter()
            .map(|item| json_string(&item.hex()))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut out = format!(
        "{{\"digest\":{},\"status\":{},\"reason_code\":{},\"max_spread_bps\":{},\"minimum_speedup_bps\":{},\"baseline_attestations\":[{}],\"candidate_attestations\":[{}]",
        json_string(&entry.digest.hex()),
        json_string(promotion_status(entry.decision.status)),
        json_string(&entry.decision.reason_code),
        entry.decision.max_spread_bps,
        entry.decision.minimum_speedup_bps,
        list(&entry.decision.baseline_attestations),
        list(&entry.decision.candidate_attestations),
    );
    if let Some(metric) = entry.metric {
        out.push_str(&format!(
            ",\"metric\":{{\"baseline_median_ns\":{},\"candidate_median_ns\":{},\"speedup_ratio_bps\":{}}}",
            metric.baseline_median_ns, metric.candidate_median_ns, metric.speedup_ratio_bps
        ));
    }
    out.push('}');
    out
}

fn publish_tree(out: &Path, index: &str, campaigns: &[CampaignExport]) -> io::Result<()> {
    match fs::symlink_metadata(out) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("export destination already exists: {}", out.display()),
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let parent = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = out
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("site");
    let staging = allocate_staging(parent, name)?;
    let mut cleanup = ExportGuard(Some(staging.clone()));
    fs::create_dir(staging.join("campaigns"))?;
    fs::write(staging.join("index.json"), index.as_bytes())?;
    for campaign in campaigns {
        let rendered = render_campaign(
            &campaign.authorization,
            &campaign.authorization_id,
            &campaign.baseline,
            &campaign.candidate,
            &campaign.decisions,
        );
        fs::write(
            staging
                .join("campaigns")
                .join(format!("{}.json", campaign.authorization.hex())),
            rendered.as_bytes(),
        )?;
    }
    rename_noreplace(&staging, out)?;
    cleanup.0 = None;
    Ok(())
}

fn path_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path contains an interior NUL byte: {}", path.display()),
        )
    })
}

/// Atomically publishes a completed tree without replacing any destination
/// that appeared after the initial absence check.
#[cfg(target_os = "linux")]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let from = path_cstring(from)?;
    let to = path_cstring(to)?;
    // SAFETY: both pointers refer to live NUL-terminated byte strings for the
    // duration of the call; AT_FDCWD gives the same path semantics as rename.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "macos")]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let from = path_cstring(from)?;
    let to = path_cstring(to)?;
    // SAFETY: both pointers refer to live NUL-terminated byte strings for the
    // duration of the call. RENAME_EXCL makes publication fail if `to` exists.
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_noreplace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace publication is supported only on Linux and macOS",
    ))
}

struct ExportGuard(Option<PathBuf>);

impl Drop for ExportGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn allocate_staging(parent: &Path, name: &str) -> io::Result<PathBuf> {
    allocate_staging_with(parent, name, || {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(nonce)
    })
}

fn allocate_staging_with(
    parent: &Path,
    name: &str,
    mut next_nonce: impl FnMut() -> io::Result<[u8; 16]>,
) -> io::Result<PathBuf> {
    for _ in 0..32 {
        let nonce = next_nonce()?;
        let nonce = nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let path = parent.join(format!(".{name}.tmp.{nonce}"));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate an export staging directory",
    ))
}

fn blocked_report(authorization: &AuthorizationIdentity, entry: &RecordEntry) -> Report {
    let (reason, exit) = match entry.verification {
        Verification::Refuted => ("retained_record_refuted", ExitCode::Rejected),
        Verification::ApprovalRevoked => ("executable_no_longer_approved", ExitCode::Stale),
        Verification::Verified => unreachable!(),
    };
    Report {
        command: "export-site",
        exit,
        reason_code: Some(reason.into()),
        fields: vec![
            ("authorization", Field::Str(authorization.hex())),
            ("attestation", Field::Str(entry.attestation.hex())),
            ("attempt_ordinal", Field::U32(entry.record.attempt.ordinal)),
        ],
    }
}

fn invalid_evidence(message: &'static str) -> CliError {
    CliError::Replay(provably_fast_replay::ReplayError::InvalidInput(message))
}

fn attempt_status(status: AttemptStatus) -> &'static str {
    match status {
        AttemptStatus::Completed => "COMPLETED",
        AttemptStatus::Rejected => "REJECTED",
        AttemptStatus::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        AttemptStatus::Unsupported => "UNSUPPORTED",
    }
}

fn replay_status(status: ReplayStatus) -> &'static str {
    match status {
        ReplayStatus::Valid => "VALID",
        ReplayStatus::Rejected => "REJECTED",
        ReplayStatus::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        ReplayStatus::Unsupported => "UNSUPPORTED",
        ReplayStatus::Stale => "STALE",
    }
}

fn promotion_status(status: PromotionStatus) -> &'static str {
    match status {
        PromotionStatus::Promoted => "PROMOTED",
        PromotionStatus::ValidButNotPromoted => "VALID_BUT_NOT_PROMOTED",
        PromotionStatus::Rejected => "REJECTED",
        PromotionStatus::InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        PromotionStatus::Unsupported => "UNSUPPORTED",
        PromotionStatus::Stale => "STALE",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_EXPORT: AtomicU64 = AtomicU64::new(0);

    fn test_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "provably-fast-export-site-{name}-{}-{}",
            std::process::id(),
            NEXT_EXPORT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        directory
    }

    fn empty_campaign(byte: u8) -> CampaignExport {
        CampaignExport {
            authorization: AuthorizationIdentity::sha256(format!("{byte:02x}").repeat(32)).unwrap(),
            authorization_id: format!("campaign-{byte}"),
            baseline: vec![],
            candidate: vec![],
            decisions: vec![],
        }
    }

    #[test]
    fn campaign_index_is_sorted_and_duplicate_authorizations_fail() {
        let mut campaigns = vec![empty_campaign(0xbb), empty_campaign(0x11)];
        normalize_campaigns(&mut campaigns).unwrap();
        let index = render_index(&campaigns);
        assert!(index.find(&"11".repeat(32)).unwrap() < index.find(&"bb".repeat(32)).unwrap());

        let mut duplicates = vec![empty_campaign(0x22), empty_campaign(0x22)];
        assert!(normalize_campaigns(&mut duplicates).is_err());
    }

    #[test]
    fn metric_uses_upper_median_and_integer_bps() {
        assert_eq!(median(&[30, 10, 20]), 20);
        assert_eq!(median(&[40, 10, 30, 20]), 30);
        assert_eq!(
            metric_from_times(&[10, 31, 40], &[10, 20, 30]).unwrap(),
            Metric {
                baseline_median_ns: 31,
                candidate_median_ns: 20,
                speedup_ratio_bps: 15_500,
            }
        );
    }

    #[test]
    fn schema_v1_refuses_integers_javascript_cannot_represent_exactly() {
        let message = "metric exceeds the schema-v1 exact JSON integer range";
        ensure_json_safe(JSON_SAFE_INTEGER_MAX, message).unwrap();
        assert!(ensure_json_safe(JSON_SAFE_INTEGER_MAX + 1, message).is_err());
    }

    #[test]
    fn every_non_metric_status_omits_the_metric_key() {
        for status in [
            PromotionStatus::Rejected,
            PromotionStatus::InfrastructureFailed,
            PromotionStatus::Unsupported,
            PromotionStatus::Stale,
        ] {
            let identity =
                |byte: u8| ResultIdentity::sha256(format!("{byte:02x}").repeat(32)).unwrap();
            let decision = PromotionDecision {
                schema_version: provably_fast_artifacts::SCHEMA_VERSION,
                authorization: AuthorizationIdentity::sha256("11".repeat(32)).unwrap(),
                baseline_attempts: vec![],
                candidate_attempts: vec![],
                baseline_replays: vec![],
                candidate_replays: vec![],
                baseline_attestations: vec![],
                candidate_attestations: vec![],
                promotion_policy: provably_fast_artifacts::PromotionPolicyIdentity::sha256(
                    "22".repeat(32),
                )
                .unwrap(),
                measurement_boundary: provably_fast_artifacts::MeasurementBoundaryIdentity::sha256(
                    "33".repeat(32),
                )
                .unwrap(),
                max_spread_bps: 500,
                minimum_speedup_bps: 11_000,
                status,
                reason_code: "test".into(),
            };
            let rendered = render_decision(&DecisionEntry {
                digest: identity(9),
                decision,
                metric: None,
            });
            assert!(!rendered.contains("\"metric\""));
        }
    }

    #[test]
    fn unstable_valid_decision_omits_the_metric_key() {
        let identity = |byte: u8| ResultIdentity::sha256(format!("{byte:02x}").repeat(32)).unwrap();
        let decision = PromotionDecision {
            schema_version: provably_fast_artifacts::SCHEMA_VERSION,
            authorization: AuthorizationIdentity::sha256("11".repeat(32)).unwrap(),
            baseline_attempts: vec![],
            candidate_attempts: vec![],
            baseline_replays: vec![],
            candidate_replays: vec![],
            baseline_attestations: vec![],
            candidate_attestations: vec![],
            promotion_policy: provably_fast_artifacts::PromotionPolicyIdentity::sha256(
                "22".repeat(32),
            )
            .unwrap(),
            measurement_boundary: provably_fast_artifacts::MeasurementBoundaryIdentity::sha256(
                "33".repeat(32),
            )
            .unwrap(),
            max_spread_bps: 500,
            minimum_speedup_bps: 11_000,
            status: PromotionStatus::ValidButNotPromoted,
            reason_code: "unstable_measurement".into(),
        };
        let rendered = render_decision(&DecisionEntry {
            digest: identity(9),
            decision,
            metric: None,
        });
        assert!(!rendered.contains("\"metric\""));
    }

    #[test]
    fn a_dangling_destination_symlink_is_not_treated_as_absent() {
        let directory = test_directory("dangling-destination");
        let destination = directory.join("export");
        symlink(directory.join("missing-target"), &destination).unwrap();
        let error = publish_tree(&destination, "{}\n", &[]).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(fs::symlink_metadata(&destination)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn final_publish_never_replaces_a_destination() {
        let directory = test_directory("no-replace");
        let source = directory.join("source");
        let destination = directory.join("destination");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("source-marker"), b"source").unwrap();
        fs::create_dir(&destination).unwrap();
        fs::write(destination.join("destination-marker"), b"destination").unwrap();

        let error = rename_noreplace(&source, &destination).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(source.join("source-marker").is_file());
        assert_eq!(
            fs::read(destination.join("destination-marker")).unwrap(),
            b"destination"
        );
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_crash_left_random_staging_name_does_not_block_the_next_export() {
        let directory = test_directory("stale-random-stage");
        let stale = directory.join(format!(".site.tmp.{}", "00".repeat(16)));
        fs::create_dir(&stale).unwrap();
        let mut call = 0;
        let allocated = allocate_staging_with(&directory, "site", || {
            let nonce = if call == 0 { [0_u8; 16] } else { [1_u8; 16] };
            call += 1;
            Ok(nonce)
        })
        .unwrap();

        assert_eq!(
            allocated,
            directory.join(format!(".site.tmp.{}", "01".repeat(16)))
        );
        assert!(stale.is_dir());
        assert!(allocated.is_dir());
        fs::remove_dir_all(&directory).unwrap();
    }
}

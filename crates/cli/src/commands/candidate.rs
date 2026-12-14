//! `provably-fast candidate run`
//!
//! Wraps `provably_fast_replay::run_candidate` and retains the resulting
//! record in the ledger. The one piece of logic that is not a pass-through
//! to the trusted library is the kind-to-executable check documented on
//! `crate::config` — everything after it is unchanged evaluator behavior.
//!
//! # `--ordinal` is one counter shared by the whole campaign
//!
//! Not two counters that each restart at 1. `decide_promotion` requires
//! every baseline attempt's ordinal to be less than every candidate
//! attempt's ordinal (its own cross-side canonical-ordering check) — so a
//! real campaign numbers baseline `1..=3` and candidate `4..=6`, continuing
//! the same sequence, never `1..=3` on both sides independently. Numbering
//! both sides from 1 makes `promote` fail closed as `STALE`
//! (`identity_mismatch`): a real, caught mistake in this crate's own first
//! draft of `crates/cli/tests/demo_spine.rs`, which is why this is called
//! out here rather than left to be rediscovered.

use std::path::Path;

use provably_fast_artifacts::{
    digest, encode, sign_reservation_finalization, AuthorizationIdentity, CampaignSide,
    ReservationFailureStatus, ReservationFinalizationBinding, ResultIdentity,
};
use provably_fast_candidates::CandidateKind;
use provably_fast_replay::{
    load_baseline_source, Boundary, CampaignSigner, CandidateRun, EvaluationRecord,
    ExecutableStore, PromotionContext, MAX_EXECUTABLE_BYTES,
};

use crate::config::Campaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::{FinalizedAttempt, Ledger, Side};
use crate::output::{Field, Report};

pub struct RunArgs<'a> {
    pub config_path: &'a Path,
    pub kind_id: &'a str,
    pub side: Side,
    pub worker: &'a Path,
    pub boundary: Boundary,
    pub ordinal: u32,
}

pub fn run(args: RunArgs<'_>) -> Result<Report, CliError> {
    let campaign = Campaign::load(args.config_path)?;
    let kind = CandidateKind::parse(args.kind_id)
        .ok_or_else(|| CliError::UnknownCandidateKind(args.kind_id.to_owned()))?;
    if !args.worker.is_absolute() {
        return Err(CliError::InvalidArgument(
            "--worker must be an absolute path",
        ));
    }
    if args.ordinal == 0 {
        return Err(CliError::InvalidArgument("--ordinal must be at least 1"));
    }

    let store = ExecutableStore::open(&campaign.executable_store_root)?;

    // The kind-to-executable binding (internal issue #23/internal #25) is mandatory, not an
    // opt-in mode: a campaign that never pinned a digest for `kind` cannot
    // run it at all. An earlier draft treated an absent pin as "this
    // campaign never opted in" and let the run proceed unchecked, which
    // review correctly flagged as making the advertised guarantee
    // bypassable in exactly the adversarial case it exists to prevent —
    // see `crate::config`'s module doc.
    //
    // Staging is idempotent and content-verified (see
    // `ExecutableStore::stage`'s doc comment), so staging here to learn the
    // digest and letting `run_candidate` stage the same object again
    // internally costs one redundant, cheap re-read and re-hash — not a
    // second copy, and not a second trust decision. What this buys is
    // refusing an unapproved worker *before* it is ever staged for
    // execution as the requested kind, rather than after.
    let Some(expected_digest) = campaign.approved_executable(kind) else {
        return Ok(Report {
            command: "candidate run",
            exit: ExitCode::Rejected,
            reason_code: Some("executable_kind_not_approved".into()),
            fields: vec![("kind", Field::Str(kind.id().to_owned()))],
        });
    };
    let staged = store.stage(args.worker, MAX_EXECUTABLE_BYTES)?;
    if staged.identity().hex() != expected_digest {
        return Ok(Report {
            command: "candidate run",
            exit: ExitCode::Rejected,
            reason_code: Some("executable_not_approved_for_kind".into()),
            fields: vec![
                ("kind", Field::Str(kind.id().to_owned())),
                ("staged_digest", Field::Str(staged.identity().hex())),
                ("expected_digest", Field::Str(expected_digest.to_owned())),
            ],
        });
    }

    // Opened and validated before `run_candidate` runs the real, potentially
    // expensive attempt, not after: a misconfigured `ledger_root` (relative,
    // symlinked, inaccessible) discovered only once the attempt already
    // completed would waste a genuine measurement and lose it entirely — the
    // signed record would exist only in this function's local `record`
    // binding and vanish when `?` propagates `Ledger::open`'s error, never
    // reaching a caller who could retry storing it.
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let authorization_identity = AuthorizationIdentity::sha256(digest(&campaign.authorization)?)?;

    // Published before the worker ever runs, not after: `campaign.
    // authorization` is fully known from config alone and does not depend
    // on anything the attempt produces, so there is no reason for this
    // write to happen after the real, expensive work. Publishing it
    // afterward risked the same orphaned-measurement shape as the ledger-
    // root and ordinal checks above: a failure here (an object already
    // exists at this exact digest with corrupted bytes, `Ledger::put`'s own
    // documented hard-failure case) would return before `record_attempt`
    // ever ran, leaving a real, already-retained attempt (`put_record`
    // above would have already succeeded) unindexed and its digest
    // unreported. Retained so a later `explain --digest
    // <authorization-digest>` can resolve the campaign this attempt
    // belongs to, not merely its raw hex id string.
    ledger.put_authorization(&campaign.authorization)?;

    let signer = CampaignSigner::new(&campaign.authorization, &campaign.secret_key)?;
    let reservation = ledger.reserve_attempt(&authorization_identity, args.side, args.ordinal)?;
    let record = match provably_fast_replay::run_candidate(
        &store,
        // `staged.path()`, never `args.worker` again: the approval check
        // above verified *this* store's own retained copy, published
        // read-only (`ExecutableStore::publish`, mode 0o555) so nothing
        // can rewrite it after the check.
        staged.path(),
        CandidateRun {
            kind,
            boundary: args.boundary,
        },
        &campaign.baseline_root,
        &signer,
        args.ordinal,
        campaign.limits,
    ) {
        Ok(record) => record,
        Err(error) => {
            // No signed attempt exists yet, so the reservation may truthfully
            // become a terminal "no attempt" artifact. After this point that
            // transition is forbidden: retention/index failures must preserve
            // the unresolved token for exact attestation recovery instead.
            // The process is still alive, so close the claimed slot now. A
            // hard kill or power loss cannot run this branch; the recovery
            // command performs the same one-way terminal transition later.
            let terminalization = ledger.finalize_reservation_failure(
                &authorization_identity,
                args.side,
                args.ordinal,
                &reservation,
                ReservationFailureStatus::InfrastructureFailed,
                "candidate_run_infrastructure_failed",
            );
            return Err(preserve_run_and_terminalization_error(
                CliError::Replay(error),
                terminalization,
            ));
        }
    };

    let base_source = load_baseline_source(&campaign.baseline_root)?;
    let verification_context = PromotionContext {
        store: &store,
        authorization: &campaign.authorization,
        base_source: &base_source,
    };
    let expected_attestation = ResultIdentity::sha256(digest(&record.attestation)?)?;
    let finalization_artifact = sign_reservation_finalization(
        &campaign.secret_key,
        &ReservationFinalizationBinding {
            authorization: authorization_identity.clone(),
            side: match args.side {
                Side::Baseline => CampaignSide::Baseline,
                Side::Candidate => CampaignSide::Candidate,
            },
            ordinal: args.ordinal,
            reservation: reservation.clone(),
            attestation: expected_attestation.clone(),
        },
    )?;

    let attestation_digest = retain_record_with_retry(&ledger, &record)?;
    if attestation_digest != expected_attestation {
        return Err(CliError::Replay(
            provably_fast_replay::ReplayError::InvalidInput(
                "retained attestation identity changed during publication",
            ),
        ));
    }
    let finalization_digest =
        retain_finalization_with_retry(&ledger, &finalization_artifact, &attestation_digest)?;
    retry_attempt_finalization(&attestation_digest, &finalization_digest, || {
        ledger.record_attempt(
            &verification_context,
            FinalizedAttempt {
                authorization: &authorization_identity,
                side: args.side,
                ordinal: args.ordinal,
                reservation: &reservation,
                attestation: &attestation_digest,
                finalization: &finalization_digest,
            },
        )
    })?;

    Ok(Report {
        command: "candidate run",
        // The attempt's own completion status, not a promotion verdict:
        // `candidate run` reports whether this one attempt was produced at
        // all. Whether its receipt is strictly valid is `replay_status`,
        // reported alongside rather than folded into the exit code.
        exit: ExitCode::from_attempt(record.attempt.status),
        reason_code: record.replay.reason_code.clone(),
        fields: vec![
            ("kind", Field::Str(kind.id().to_owned())),
            ("side", Field::Str(args.side.as_str().to_owned())),
            ("ordinal", Field::U32(args.ordinal)),
            ("reservation_digest", Field::Str(reservation.hex())),
            (
                "authorization_digest",
                Field::Str(authorization_identity.hex()),
            ),
            (
                "attempt_status",
                Field::Str(attempt_status_name(record.attempt.status).to_owned()),
            ),
            (
                "replay_status",
                Field::Str(replay_status_name(record.replay.status).to_owned()),
            ),
            ("attestation_digest", Field::Str(attestation_digest.hex())),
            ("finalization_digest", Field::Str(finalization_digest.hex())),
            (
                "attestation_path",
                Field::Str(
                    ledger
                        .object_path(&attestation_digest)
                        .display()
                        .to_string(),
                ),
            ),
            (
                "executable_digest",
                Field::Str(record.attempt.executable.hex()),
            ),
            ("executable_approval_enforced", Field::Bool(true)),
        ],
    })
}

fn retain_finalization_with_retry(
    ledger: &Ledger,
    finalization: &provably_fast_artifacts::ReservationFinalizationAttestation,
    attestation: &ResultIdentity,
) -> Result<ResultIdentity, CliError> {
    let bytes = encode(finalization)?;
    let expected = ResultIdentity::sha256(digest(finalization)?)?;
    match ledger.put(&bytes) {
        Ok(identity) => Ok(identity),
        Err(primary) => match ledger.put(&bytes) {
            Ok(identity) => Ok(identity),
            Err(retry) => Err(CliError::FinalizationRetention {
                finalization: expected.hex(),
                attestation: attestation.hex(),
                primary: Box::new(primary),
                retry: Box::new(retry),
            }),
        },
    }
}

fn retain_record_with_retry(
    ledger: &Ledger,
    record: &EvaluationRecord,
) -> Result<ResultIdentity, CliError> {
    let expected = ResultIdentity::sha256(digest(&record.attestation)?)?;
    match ledger.put_record(record) {
        Ok(attestation) => Ok(attestation),
        Err(primary) => match ledger.put_record(record) {
            Ok(attestation) => Ok(attestation),
            Err(retry) => Err(CliError::AttemptRetention {
                attestation: expected.hex(),
                primary,
                retry,
            }),
        },
    }
}

fn retry_attempt_finalization(
    attestation: &ResultIdentity,
    finalization: &ResultIdentity,
    mut finalize: impl FnMut() -> Result<(), crate::ledger::LedgerError>,
) -> Result<(), CliError> {
    match finalize() {
        Ok(()) => Ok(()),
        Err(primary) => match finalize() {
            Ok(()) => Ok(()),
            Err(retry) => Err(CliError::AttemptFinalization {
                attestation: attestation.hex(),
                finalization: finalization.hex(),
                primary: Box::new(primary),
                retry: Box::new(retry),
            }),
        },
    }
}

fn preserve_run_and_terminalization_error(
    primary: CliError,
    terminalization: Result<ResultIdentity, crate::ledger::LedgerError>,
) -> CliError {
    match terminalization {
        Ok(_) => primary,
        Err(terminalization) => CliError::ReservationTerminalization {
            primary: Box::new(primary),
            terminalization,
        },
    }
}

fn attempt_status_name(status: provably_fast_artifacts::AttemptStatus) -> &'static str {
    use provably_fast_artifacts::AttemptStatus::*;
    match status {
        Completed => "COMPLETED",
        Rejected => "REJECTED",
        InfrastructureFailed => "INFRASTRUCTURE_FAILED",
        Unsupported => "UNSUPPORTED",
    }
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

/// Parses `--boundary`. A tiny hand-rolled match rather than deriving
/// `clap::ValueEnum` on `Boundary` itself: that type lives in
/// `provably-fast-replay` and deriving a CLI-facing trait on a trusted
/// library type would make this crate's argument surface part of that
/// crate's own public contract by accident.
pub fn parse_boundary(value: &str) -> Result<Boundary, String> {
    match value {
        "checked-in-worker" => Ok(Boundary::CheckedInWorker),
        "swarm-contained" => Ok(Boundary::SwarmContained),
        other => Err(format!(
            "unknown boundary {other:?}; expected checked-in-worker or swarm-contained"
        )),
    }
}

pub fn parse_side(value: &str) -> Result<Side, String> {
    match value {
        "baseline" => Ok(Side::Baseline),
        "candidate" => Ok(Side::Candidate),
        other => Err(format!(
            "unknown side {other:?}; expected baseline or candidate"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::LedgerError;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-cli-candidate-test-{label}-{}-{}",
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
    fn a_terminalization_failure_preserves_the_original_run_error() {
        let error = preserve_run_and_terminalization_error(
            CliError::InvalidArgument("primary-run-error"),
            Err(LedgerError::OrdinalNotReserved { ordinal: 7 }),
        );
        let rendered = error.to_string();
        assert!(matches!(error, CliError::ReservationTerminalization { .. }));
        assert!(rendered.contains("primary-run-error"));
        assert!(rendered.contains("ordinal 7"));
    }

    #[test]
    fn a_post_attestation_index_failure_never_becomes_a_terminal_no_attempt() {
        let attestation = ResultIdentity::sha256("ab".repeat(32)).unwrap();
        let finalization = ResultIdentity::sha256("cd".repeat(32)).unwrap();
        let mut calls = 0;
        let error = retry_attempt_finalization(&attestation, &finalization, || {
            calls += 1;
            Err(LedgerError::ReservationTokenMismatch { ordinal: 4 })
        })
        .expect_err("two failed index publications must remain recoverable");

        assert_eq!(calls, 2, "ambiguous publication is retried exactly once");
        assert!(matches!(error, CliError::AttemptFinalization { .. }));
        let rendered = error.to_string();
        assert!(rendered.contains(&attestation.hex()));
        assert!(rendered.contains(&finalization.hex()));
        assert!(rendered.contains("reservation remains unresolved"));
        assert!(!rendered.contains("terminal failure"));
    }

    /// A campaign config with no `approved_executable` entries at all —
    /// only enough for `Campaign::load` to succeed.
    fn campaign_with_no_approvals(dir: &std::path::Path) -> std::path::PathBuf {
        let key_path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        file.write_all(&[5_u8; 32]).unwrap();
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=no-approvals-test\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n",
                key_path.display(),
                dir.join("baseline").display(),
                dir.join("ledger").display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();
        config_path
    }

    #[test]
    fn a_kind_with_no_approval_entry_is_refused_before_any_worker_is_touched() {
        // The guard this test targets runs before `ExecutableStore::stage`
        // or `run_candidate` are ever called, so a worker path that does
        // not exist is sufficient to prove the refusal happens first: if
        // the guard were bypassed, staging a missing file would surface as
        // an `ExecutableStoreError`/`CliError::ExecutableStore`, not this
        // `Rejected` report — a different, distinguishable failure this
        // test would catch.
        let dir = temp_dir("no-approvals");
        let config_path = campaign_with_no_approvals(&dir);
        let report = run(RunArgs {
            config_path: &config_path,
            kind_id: "honest-baseline-v1",
            side: Side::Baseline,
            worker: &dir.join("worker-that-does-not-exist"),
            boundary: Boundary::CheckedInWorker,
            ordinal: 1,
        })
        .expect("the guard must produce a Report, not an Err");

        assert_eq!(report.exit.code(), ExitCode::Rejected.code());
        assert_eq!(
            report.reason_code.as_deref(),
            Some("executable_kind_not_approved")
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_broken_ledger_root_is_reported_before_the_worker_ever_runs() {
        // Proves the ordering, not merely that both eventually fail: a
        // worker file that genuinely exists and is approved (so staging
        // succeeds and this run gets past the F3 guard) paired with a
        // `ledger_root` that can never be created as a directory (a regular
        // file sits where a path component needs one). If `Ledger::open`
        // ran *after* `run_candidate` (the bug this fix closes), the
        // failure would come from `run_candidate` itself instead — most
        // concretely a baseline error, since this test's `baseline_root`
        // was never built into a real package. Getting `CliError::Ledger`
        // specifically is what proves the ledger was checked first, before
        // any of that real work started.
        use sha2::{Digest, Sha256};
        let dir = temp_dir("broken-ledger");
        let worker_path = dir.join("worker");
        fs::write(&worker_path, b"not a real worker, just needs to stage").unwrap();
        let digest = Sha256::digest(fs::read(&worker_path).unwrap());
        let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

        let key_path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        file.write_all(&[7_u8; 32]).unwrap();

        // A regular file where `ledger_root` needs a directory: no
        // directory can ever be created under it.
        let blocking_file = dir.join("blocks-the-ledger-path");
        fs::write(&blocking_file, b"i am a file, not a directory").unwrap();
        let broken_ledger_root = blocking_file.join("ledger");

        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=broken-ledger-test\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n\
                 approved_executable.honest-baseline-v1={digest_hex}\n",
                key_path.display(),
                dir.join("baseline").display(),
                broken_ledger_root.display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();

        let err = run(RunArgs {
            config_path: &config_path,
            kind_id: "honest-baseline-v1",
            side: Side::Baseline,
            worker: &worker_path,
            boundary: Boundary::CheckedInWorker,
            ordinal: 1,
        })
        .expect_err("a broken ledger_root must fail, not silently proceed");
        assert!(
            matches!(err, CliError::Ledger(_)),
            "expected a ledger error caught before run_candidate; got {err:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupted_authorization_object_is_reported_before_the_worker_ever_runs() {
        // Proves the ordering, the same way the ledger-root test above
        // does: `campaign.authorization` is fully known from config alone,
        // so publishing it does not need to wait for a real attempt — and a
        // worker with garbage bytes (never a real, protocol-compliant
        // worker) is sufficient to prove that: if `put_authorization` ran
        // *after* `run_candidate` instead (the bug this fix closes), the
        // failure would come from `run_candidate` itself, not from
        // `Ledger::put`'s digest-mismatch check.
        use crate::ledger::LedgerError;
        use provably_fast_artifacts::encode;
        use sha2::{Digest, Sha256};
        let dir = temp_dir("corrupted-authorization");
        let worker_path = dir.join("worker");
        fs::write(&worker_path, b"not a real worker, just needs to stage").unwrap();
        let digest = Sha256::digest(fs::read(&worker_path).unwrap());
        let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

        let key_path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        file.write_all(&[19_u8; 32]).unwrap();

        let ledger_root = dir.join("ledger");
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=corrupted-authorization-test\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n\
                 approved_executable.honest-baseline-v1={digest_hex}\n",
                key_path.display(),
                dir.join("baseline").display(),
                ledger_root.display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();

        // Plants a wrong-content object at the exact digest
        // `put_authorization` will try to publish under, bypassing
        // `Ledger::put` entirely — the same "corrupted or substituted
        // object" case its own doc comment names as a hard failure.
        let campaign = Campaign::load(&config_path).unwrap();
        let ledger = Ledger::open(&ledger_root).unwrap();
        let authorization_bytes = encode(&campaign.authorization).unwrap();
        let authorization_digest_hex: String = Sha256::digest(&authorization_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let objects_dir = ledger_root.join("objects").join("sha256");
        fs::write(objects_dir.join(&authorization_digest_hex), b"wrong bytes").unwrap();
        drop(ledger);

        let err = run(RunArgs {
            config_path: &config_path,
            kind_id: "honest-baseline-v1",
            side: Side::Baseline,
            worker: &worker_path,
            boundary: Boundary::CheckedInWorker,
            ordinal: 1,
        })
        .expect_err("a corrupted authorization object must fail, not silently proceed");
        assert!(
            matches!(
                err,
                CliError::Ledger(LedgerError::ObjectDigestMismatch { .. })
            ),
            "expected the digest-mismatch caught before run_candidate; got {err:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_already_recorded_ordinal_is_refused_before_the_worker_ever_runs() {
        // Proves the ordering, the same way the ledger-root test above
        // does: a worker whose bytes are not remotely a real, protocol-
        // compliant worker, paired with a campaign side that already has
        // this exact `--ordinal` recorded (inserted directly through
        // `Ledger::record_attempt`, standing in for "a prior real run
        // already used this ordinal" without needing a full end-to-end run
        // to produce one). If the early check in `run` were removed, or
        // reordered to after `run_candidate`, this worker's bytes would
        // make `run_candidate` itself fail — a different, distinguishable
        // error this test would catch by getting something other than
        // `CliError::InvalidArgument`.
        use sha2::{Digest, Sha256};
        let dir = temp_dir("duplicate-ordinal");
        let worker_path = dir.join("worker");
        fs::write(&worker_path, b"not a real worker, just needs to stage").unwrap();
        let digest_hex: String = Sha256::digest(fs::read(&worker_path).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let key_path = dir.join("key");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        file.write_all(&[11_u8; 32]).unwrap();

        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=duplicate-ordinal-test\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n\
                 approved_executable.honest-baseline-v1={digest_hex}\n",
                key_path.display(),
                dir.join("baseline").display(),
                dir.join("ledger").display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();

        // Pre-populate ordinal 1 on the baseline side directly through the
        // ledger's own public API, rather than by actually running a
        // candidate — this test is about the guard in `run`, not about
        // producing a real attempt.
        let campaign = Campaign::load(&config_path).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        let authorization_identity =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        ledger.put_authorization(&campaign.authorization).unwrap();
        ledger
            .reserve_attempt(&authorization_identity, Side::Baseline, 1)
            .unwrap();

        let err = run(RunArgs {
            config_path: &config_path,
            kind_id: "honest-baseline-v1",
            side: Side::Baseline,
            worker: &worker_path,
            boundary: Boundary::CheckedInWorker,
            ordinal: 1,
        })
        .expect_err("an already-recorded ordinal must be refused, not silently re-run");
        assert!(
            matches!(
                err,
                CliError::Ledger(LedgerError::OrdinalAlreadyClaimed { ordinal: 1 })
            ),
            "expected an already-claimed ordinal before run_candidate; got {err:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_post_reservation_worker_failure_becomes_terminal_evidence() {
        use crate::ledger::LedgerError;
        use sha2::{Digest, Sha256};

        let dir = temp_dir("terminal-after-worker-failure");
        let worker_path = dir.join("worker");
        fs::write(&worker_path, b"not a protocol worker").unwrap();
        let digest_hex: String = Sha256::digest(fs::read(&worker_path).unwrap())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let key_path = dir.join("key");
        let mut key = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        key.write_all(&[23_u8; 32]).unwrap();
        let config_path = dir.join("campaign.conf");
        fs::write(
            &config_path,
            format!(
                "authorization_id=terminal-worker-test\n\
                 secret_key_path={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n\
                 approved_executable.honest-baseline-v1={digest_hex}\n",
                key_path.display(),
                dir.join("missing-baseline").display(),
                dir.join("ledger").display(),
                dir.join("store").display(),
            ),
        )
        .unwrap();

        run(RunArgs {
            config_path: &config_path,
            kind_id: "honest-baseline-v1",
            side: Side::Baseline,
            worker: &worker_path,
            boundary: Boundary::CheckedInWorker,
            ordinal: 1,
        })
        .expect_err("the malformed worker or missing baseline must fail");

        let campaign = Campaign::load(&config_path).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        assert!(matches!(
            ledger
                .campaign_side(&authorization, Side::Baseline)
                .unwrap_err(),
            LedgerError::OrdinalTerminalFailure { ordinal: 1, .. }
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}

//! Recovery for a claimed ordinal whose worker process could not finalize.

use std::path::Path;

use clap::ValueEnum;
use provably_fast_artifacts::{ReservationFailureStatus, ResultIdentity};
use provably_fast_replay::{load_baseline_source, ExecutableStore, PromotionContext};

use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::{FinalizedAttempt, Ledger, Side};
use crate::output::{Field, Report};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FailureKind {
    Aborted,
    InfrastructureFailed,
}

impl From<FailureKind> for ReservationFailureStatus {
    fn from(value: FailureKind) -> Self {
        match value {
            FailureKind::Aborted => Self::Aborted,
            FailureKind::InfrastructureFailed => Self::InfrastructureFailed,
        }
    }
}

pub struct FailArgs<'a> {
    pub config_path: &'a Path,
    pub side: Side,
    pub ordinal: u32,
    pub reservation: &'a str,
    pub status: FailureKind,
    pub reason_code: &'a str,
}

pub struct ShowArgs<'a> {
    pub config_path: &'a Path,
    pub side: Side,
    pub ordinal: u32,
}

pub struct FinalizeArgs<'a> {
    pub config_path: &'a Path,
    pub side: Side,
    pub ordinal: u32,
    pub reservation: &'a str,
    pub attestation: &'a str,
    pub finalization: &'a str,
}

pub fn show(args: ShowArgs<'_>) -> Result<Report, CliError> {
    if args.ordinal == 0 {
        return Err(CliError::InvalidArgument("--ordinal must be at least 1"));
    }
    let campaign = RecoveryCampaign::load(args.config_path)?;
    let authorization = campaign.authorization;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let reservation = ledger.unresolved_reservation(&authorization, args.side, args.ordinal)?;
    Ok(Report {
        command: "reservation show",
        exit: ExitCode::Success,
        reason_code: None,
        fields: vec![
            ("side", Field::Str(args.side.as_str().to_owned())),
            ("ordinal", Field::U32(args.ordinal)),
            ("reservation_digest", Field::Str(reservation.hex())),
        ],
    })
}

pub fn fail(args: FailArgs<'_>) -> Result<Report, CliError> {
    if args.ordinal == 0 {
        return Err(CliError::InvalidArgument("--ordinal must be at least 1"));
    }
    if args.reason_code.is_empty() {
        return Err(CliError::InvalidArgument("--reason-code must not be empty"));
    }
    let campaign = RecoveryCampaign::load(args.config_path)?;
    let authorization = campaign.authorization;
    let reservation = ResultIdentity::sha256(args.reservation)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    // Recovery may consume a slot only when the supplied digest identifies
    // the unresolved reservation retained for this exact authorization,
    // side, and ordinal. The ledger validates that identity tuple and uses
    // compare-and-swap so successful terminalization consumes the ordinal
    // permanently and a stale or substituted token fails closed.
    let terminal = ledger.finalize_reservation_failure(
        &authorization,
        args.side,
        args.ordinal,
        &reservation,
        args.status.into(),
        args.reason_code,
    )?;
    Ok(Report {
        command: "reservation fail",
        exit: ExitCode::InfrastructureFailed,
        reason_code: Some(args.reason_code.to_owned()),
        fields: vec![
            ("side", Field::Str(args.side.as_str().to_owned())),
            ("ordinal", Field::U32(args.ordinal)),
            ("reservation_digest", Field::Str(reservation.hex())),
            ("terminal_digest", Field::Str(terminal.hex())),
            (
                "terminal_path",
                Field::Str(ledger.object_path(&terminal).display().to_string()),
            ),
        ],
    })
}

pub fn finalize(args: FinalizeArgs<'_>) -> Result<Report, CliError> {
    if args.ordinal == 0 {
        return Err(CliError::InvalidArgument("--ordinal must be at least 1"));
    }
    let campaign = RecoveryCampaign::load(args.config_path)?;
    let authorization = campaign.authorization;
    let reservation = ResultIdentity::sha256(args.reservation)?;
    let attestation = ResultIdentity::sha256(args.attestation)?;
    let finalization = ResultIdentity::sha256(args.finalization)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let authorization_artifact = ledger.load_authorization(&authorization)?;
    let store = ExecutableStore::open(&campaign.executable_store_root)?;
    let base_source = load_baseline_source(&campaign.baseline_root)?;
    let context = PromotionContext {
        store: &store,
        authorization: &authorization_artifact,
        base_source: &base_source,
    };
    // A post-attestation recovery may publish only the exact retained signed
    // record whose authorization and ordinal match this unresolved token.
    // `record_attempt` validates the full record graph and performs the same
    // exact-token compare-and-swap as the live path; it never invents a
    // terminal "no attempt" artifact for an attempt that already exists.
    ledger.record_attempt(
        &context,
        FinalizedAttempt {
            authorization: &authorization,
            side: args.side,
            ordinal: args.ordinal,
            reservation: &reservation,
            attestation: &attestation,
            finalization: &finalization,
        },
    )?;
    Ok(Report {
        command: "reservation finalize",
        exit: ExitCode::Success,
        reason_code: None,
        fields: vec![
            ("side", Field::Str(args.side.as_str().to_owned())),
            ("ordinal", Field::U32(args.ordinal)),
            ("reservation_digest", Field::Str(reservation.hex())),
            ("attestation_digest", Field::Str(attestation.hex())),
            ("finalization_digest", Field::Str(finalization.hex())),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    use provably_fast_artifacts::{
        digest, encode, sign_attestation, sign_reservation_finalization, verification_key_of,
        AttemptIdentity, AttemptReservation, AttemptStatus, AttestationBinding,
        AuthorizationIdentity, CampaignAuthorization, CampaignSide, CandidateIdentity,
        ProfileIdentity, ReplayResult, ReplayStatus, ReservationFinalizationBinding,
        ResultIdentity, RunAttempt, VerifierIdentity, WorkloadIdentity, ATTESTATION_DOMAIN,
        ATTESTATION_KEY_PURPOSE, SCHEMA_VERSION, SIGNATURE_ALGORITHM_ED25519,
    };
    use provably_fast_replay::{EvaluationRecord, ExecutableStore, MAX_EXECUTABLE_BYTES};
    use sha2::{Digest, Sha256};

    use crate::config::Campaign;
    use crate::ledger::LedgerError;

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pvfast-reservation-command-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn campaign_config(root: &Path) -> std::path::PathBuf {
        let key_bytes = [31_u8; 32];
        let key_path = root.join("key");
        let mut key = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap();
        key.write_all(&key_bytes).unwrap();
        let authorization = CampaignAuthorization {
            schema_version: SCHEMA_VERSION,
            authorization_id: "reservation-command-test".to_owned(),
            signature_algorithm: SIGNATURE_ALGORITHM_ED25519.to_owned(),
            key_purpose: ATTESTATION_KEY_PURPOSE.to_owned(),
            domain: ATTESTATION_DOMAIN.to_owned(),
            verification_key: verification_key_of(&key_bytes),
        };
        let authorization_digest = digest(&authorization).unwrap();
        let config = root.join("campaign.conf");
        fs::write(
            &config,
            format!(
                "authorization_id=reservation-command-test\n\
                 secret_key_path={}\n\
                 authorization_digest={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n",
                key_path.display(),
                authorization_digest,
                root.join("baseline").display(),
                root.join("ledger").display(),
                root.join("store").display(),
            ),
        )
        .unwrap();
        config
    }

    fn publish_recovery_config(
        config: &Path,
        campaign: &Campaign,
        authorization: &AuthorizationIdentity,
    ) {
        fs::write(
            config,
            format!(
                "authorization_id={}\n\
                 authorization_digest={}\n\
                 baseline_root={}\n\
                 ledger_root={}\n\
                 executable_store_root={}\n",
                campaign.authorization.authorization_id,
                authorization.hex(),
                campaign.baseline_root.display(),
                campaign.ledger_root.display(),
                campaign.executable_store_root.display(),
            ),
        )
        .unwrap();
    }

    fn hex_digest(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn linked_record(
        authorization: &AuthorizationIdentity,
        secret_key: &[u8; 32],
        ordinal: u32,
        executable: ResultIdentity,
    ) -> EvaluationRecord {
        let receipt = b"receipt".to_vec();
        let stdout = b"stdout".to_vec();
        let stderr = b"stderr".to_vec();
        let host_facts = b"host-facts".to_vec();
        let candidate_manifest = Vec::new();
        let profile = ProfileIdentity::sha256(hex_digest(b"profile")).unwrap();
        let verifier = VerifierIdentity::sha256(hex_digest(b"verifier")).unwrap();
        let attempt = RunAttempt {
            schema_version: SCHEMA_VERSION,
            authorization_id: "reservation-command-test".into(),
            ordinal,
            profile: profile.clone(),
            candidate: CandidateIdentity::sha256(hex_digest(b"candidate")).unwrap(),
            workload: WorkloadIdentity::sha256(hex_digest(b"workload")).unwrap(),
            verifier: verifier.clone(),
            receipt: ResultIdentity::sha256(hex_digest(&receipt)).unwrap(),
            stdout: ResultIdentity::sha256(hex_digest(&stdout)).unwrap(),
            stderr: ResultIdentity::sha256(hex_digest(&stderr)).unwrap(),
            executable,
            host_facts: ResultIdentity::sha256(hex_digest(&host_facts)).unwrap(),
            command: "worker".into(),
            measurement_boundary: "test".into(),
            elapsed_ns: 1,
            status: AttemptStatus::Rejected,
        };
        let attempt_bytes = encode(&attempt).unwrap();
        let attempt_id = AttemptIdentity::sha256(hex_digest(&attempt_bytes)).unwrap();
        let replay = ReplayResult {
            schema_version: SCHEMA_VERSION,
            attempt: attempt_id.clone(),
            profile,
            verifier,
            receipt: attempt.receipt.clone(),
            status: ReplayStatus::Rejected,
            reason_code: Some("test_rejected".into()),
        };
        let replay_bytes = encode(&replay).unwrap();
        let binding = AttestationBinding {
            authorization: authorization.clone(),
            attempt: attempt_id,
            replay: ResultIdentity::sha256(hex_digest(&replay_bytes)).unwrap(),
            candidate_manifest: ResultIdentity::sha256(hex_digest(&candidate_manifest)).unwrap(),
        };
        let attestation = sign_attestation(secret_key, &binding).unwrap();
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

    fn prepare_recovery_dependencies(campaign: &Campaign, root: &Path) -> ResultIdentity {
        provably_fast_baseline::build(&campaign.baseline_root).unwrap();
        let worker = root.join("retained-worker");
        fs::write(&worker, b"retained worker bytes").unwrap();
        ExecutableStore::open(&campaign.executable_store_root)
            .unwrap()
            .stage(&worker, MAX_EXECUTABLE_BYTES)
            .unwrap()
            .identity()
            .clone()
    }

    fn retain_finalization(
        ledger: &Ledger,
        campaign: &Campaign,
        authorization: &AuthorizationIdentity,
        side: Side,
        ordinal: u32,
        reservation: &ResultIdentity,
        attestation: &ResultIdentity,
    ) -> ResultIdentity {
        let artifact = sign_reservation_finalization(
            &campaign.secret_key,
            &ReservationFinalizationBinding {
                authorization: authorization.clone(),
                side: side.into(),
                ordinal,
                reservation: reservation.clone(),
                attestation: attestation.clone(),
            },
        )
        .unwrap();
        ledger.put(&encode(&artifact).unwrap()).unwrap()
    }

    #[test]
    fn recovery_does_not_read_the_private_signing_key() {
        let root = temp_dir("without-signing-key");
        let config = campaign_config(&root);
        let campaign = Campaign::load(&config).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        let reservation = ledger
            .reserve_attempt(&authorization, Side::Candidate, 1)
            .unwrap();
        publish_recovery_config(&config, &campaign, &authorization);
        fs::remove_file(root.join("key")).unwrap();

        let shown = show(ShowArgs {
            config_path: &config,
            side: Side::Candidate,
            ordinal: 1,
        })
        .unwrap();
        assert!(shown.fields.iter().any(|(key, field)| {
            *key == "reservation_digest"
                && matches!(field, Field::Str(value) if value == &reservation.hex())
        }));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn recovery_command_closes_a_reservation_without_reusing_it() {
        let root = temp_dir("success");
        let config = campaign_config(&root);
        let campaign = Campaign::load(&config).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        let reservation = ledger
            .reserve_attempt(&authorization, Side::Candidate, 3)
            .unwrap();

        let shown = show(ShowArgs {
            config_path: &config,
            side: Side::Candidate,
            ordinal: 3,
        })
        .unwrap();
        assert_eq!(shown.command, "reservation show");
        assert!(shown.fields.iter().any(|(key, field)| {
            *key == "reservation_digest"
                && matches!(field, Field::Str(value) if value == &reservation.hex())
        }));

        let report = fail(FailArgs {
            config_path: &config,
            side: Side::Candidate,
            ordinal: 3,
            reservation: &reservation.hex(),
            status: FailureKind::Aborted,
            reason_code: "operator_aborted",
        })
        .unwrap();
        assert_eq!(report.exit.code(), ExitCode::InfrastructureFailed.code());
        assert!(matches!(
            ledger
                .campaign_side(&authorization, Side::Candidate)
                .unwrap_err(),
            LedgerError::OrdinalTerminalFailure { ordinal: 3, .. }
        ));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finalize_reattaches_an_exact_retained_attempt_and_is_idempotent() {
        let root = temp_dir("finalize-retained-attempt");
        let config = campaign_config(&root);
        let campaign = Campaign::load(&config).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        ledger.put_authorization(&campaign.authorization).unwrap();
        let executable = prepare_recovery_dependencies(&campaign, &root);
        let reservation = ledger
            .reserve_attempt(&authorization, Side::Candidate, 4)
            .unwrap();
        let attestation = ledger
            .put_record(&linked_record(
                &authorization,
                &campaign.secret_key,
                4,
                executable,
            ))
            .unwrap();
        let finalization = retain_finalization(
            &ledger,
            &campaign,
            &authorization,
            Side::Candidate,
            4,
            &reservation,
            &attestation,
        );

        for _ in 0..2 {
            let report = finalize(FinalizeArgs {
                config_path: &config,
                side: Side::Candidate,
                ordinal: 4,
                reservation: &reservation.hex(),
                attestation: &attestation.hex(),
                finalization: &finalization.hex(),
            })
            .unwrap();
            assert_eq!(report.exit, ExitCode::Success);
        }
        assert_eq!(
            ledger
                .campaign_side(&authorization, Side::Candidate)
                .unwrap(),
            vec![attestation]
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finalize_rejects_an_unsigned_retained_record_without_consuming_the_slot() {
        let root = temp_dir("finalize-unsigned-attempt");
        let config = campaign_config(&root);
        let campaign = Campaign::load(&config).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        ledger.put_authorization(&campaign.authorization).unwrap();
        let executable = prepare_recovery_dependencies(&campaign, &root);
        let reservation = ledger
            .reserve_attempt(&authorization, Side::Candidate, 4)
            .unwrap();
        let mut record = linked_record(&authorization, &campaign.secret_key, 4, executable);
        record.attestation.signature = [0_u8; 64];
        record.attestation_bytes = encode(&record.attestation).unwrap();
        let attestation = ledger.put_record(&record).unwrap();
        let finalization = retain_finalization(
            &ledger,
            &campaign,
            &authorization,
            Side::Candidate,
            4,
            &reservation,
            &attestation,
        );

        let error = finalize(FinalizeArgs {
            config_path: &config,
            side: Side::Candidate,
            ordinal: 4,
            reservation: &reservation.hex(),
            attestation: &attestation.hex(),
            finalization: &finalization.hex(),
        })
        .expect_err("an unsigned retained record must not consume the reservation");
        assert!(matches!(
            error,
            CliError::Ledger(LedgerError::RecordRefuted)
        ));
        assert_eq!(
            ledger
                .unresolved_reservation(&authorization, Side::Candidate, 4)
                .unwrap(),
            reservation
        );
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn recovery_command_rejects_a_substituted_reservation_token() {
        let root = temp_dir("substitution");
        let config = campaign_config(&root);
        let campaign = Campaign::load(&config).unwrap();
        let authorization =
            AuthorizationIdentity::sha256(digest(&campaign.authorization).unwrap()).unwrap();
        let ledger = Ledger::open(&campaign.ledger_root).unwrap();
        let active = ledger
            .reserve_attempt(&authorization, Side::Baseline, 2)
            .unwrap();
        let substituted = AttemptReservation {
            schema_version: SCHEMA_VERSION,
            authorization: authorization.clone(),
            side: CampaignSide::Baseline,
            ordinal: 2,
            nonce: [0x6d; 32],
        };
        let substituted = ledger.put(&encode(&substituted).unwrap()).unwrap();

        assert!(matches!(
            fail(FailArgs {
                config_path: &config,
                side: Side::Baseline,
                ordinal: 2,
                reservation: &substituted.hex(),
                status: FailureKind::InfrastructureFailed,
                reason_code: "wrong_token",
            })
            .unwrap_err(),
            CliError::Ledger(LedgerError::ReservationTokenMismatch { ordinal: 2 })
        ));
        assert!(matches!(
            ledger
                .campaign_side(&authorization, Side::Baseline)
                .unwrap_err(),
            LedgerError::OrdinalStillReserved { ordinal: 2, reservation }
                if reservation == active.hex()
        ));
        fs::remove_dir_all(&root).unwrap();
    }
}

//! `provably-fast profile verify`
//!
//! Replays the canonical baseline package, whose verifier re-derives the
//! profile artifact and checks it byte-for-byte against this binary's pinned
//! source, toolchain, workload, verifier, transcript, and PCS parameter set.
//! The report below is derived from those same compile-time constants; no
//! candidate- or proof-supplied profile is accepted.

use std::path::Path;

use provably_fast_strict_profile::{
    PcsParameterFloors, StrictProfile, PCS_PARAMETER_SET_ID, PROFILE_ID, TOOLCHAIN_ID,
    TRANSCRIPT_ID, UPSTREAM_REVISION,
};

use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::output::{Field, Report};

pub fn verify(config_path: &Path) -> Result<Report, CliError> {
    let campaign = RecoveryCampaign::load(config_path)?;
    provably_fast_baseline::replay(&campaign.baseline_root)?;
    let profile = StrictProfile::v1(18);
    profile
        .validate()
        .map_err(|error| CliError::Io(std::io::Error::other(error.to_string())))?;
    ensure_floors(&profile)?;

    Ok(Report {
        command: "profile verify",
        exit: ExitCode::Success,
        reason_code: None,
        fields: vec![
            ("profile_id", Field::Str(PROFILE_ID.into())),
            ("upstream_revision", Field::Str(UPSTREAM_REVISION.into())),
            ("toolchain_id", Field::Str(TOOLCHAIN_ID.into())),
            ("transcript_id", Field::Str(TRANSCRIPT_ID.into())),
            (
                "security_profile_id",
                Field::Str(PCS_PARAMETER_SET_ID.into()),
            ),
            ("log_n_rows", Field::U32(profile.log_n_rows)),
            (
                "log_blowup_factor",
                Field::U32(profile.pcs.fri_config.log_blowup_factor),
            ),
            (
                "n_queries",
                Field::U64(profile.pcs.fri_config.n_queries as u64),
            ),
            ("pow_bits", Field::U32(profile.pcs.pow_bits)),
        ],
    })
}

fn ensure_floors(profile: &StrictProfile) -> Result<(), CliError> {
    let floors = PcsParameterFloors::V1;
    if profile.pcs.fri_config.log_blowup_factor < floors.min_log_blowup_factor
        || profile.pcs.fri_config.n_queries < floors.min_n_queries
        || profile.pcs.pow_bits < floors.min_pow_bits
    {
        return Err(CliError::Io(std::io::Error::other(
            "pinned strict profile is below its evaluator-owned security floor",
        )));
    }
    Ok(())
}

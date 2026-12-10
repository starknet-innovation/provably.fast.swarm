//! The evaluator-owned profile: what the candidate may never choose.
//!
//! Everything in this module belongs to the evaluator. A candidate contributes
//! prover internals and nothing else; it does not supply the statement, the PCS
//! configuration, the component identity, or the transcript grammar.

use provably_fast_artifacts::{
    EvaluatorProfile, SourceIdentity, ToolchainIdentity, VerifierIdentity, WorkloadIdentity,
    SCHEMA_VERSION,
};
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::M31;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo_examples::state_machine::components::{State, STATE_SIZE};

/// Stable identifier for this profile. Any change to the pinned upstream target,
/// the workload shape, the configuration, or the absorption order below requires
/// a new identifier and fresh baseline artifacts.
pub const PROFILE_ID: &str = "provably-fast-stwo-state-machine-v1";
pub const UPSTREAM_REVISION: &str = "3e233e8fbb4cf2bedd33806960eb6980745f1b32";
pub const TOOLCHAIN_ID: &str = "nightly-2026-01-15";
pub const TRANSCRIPT_ID: &str = "blake2s-strict-profile-v1";
pub const PCS_PARAMETER_SET_ID: &str = "pow20-blowup1-queries96-fold1-v1";

/// Domain separator for the identity absorption. Distinct from any upstream tag,
/// so a raw-example transcript can never collide with a strict one.
const DOMAIN: &[u8] = b"provably.fast/strict-profile/v1";

/// Minimum acceptable security parameters. A candidate that proposes anything
/// weaker is refused before transcript processing begins, so it never receives
/// a measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcsParameterFloors {
    pub min_log_blowup_factor: u32,
    pub min_n_queries: usize,
    pub min_pow_bits: u32,
}

impl PcsParameterFloors {
    /// Floors for the v1 profile. These are the evaluator's, not upstream's
    /// defaults, and they are checked in addition to exact configuration
    /// equality: equality catches substitution, the floors catch a profile
    /// revision that would silently weaken the target.
    pub const V1: Self = Self {
        min_log_blowup_factor: 1,
        min_n_queries: 32,
        min_pow_bits: 20,
    };
}

/// Largest supported x-axis size. The relation encodes `2^log_n_rows` as one
/// M31 element; `2^30` is representable and `2^31` is not.
pub const MAX_LOG_N_ROWS: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileError {
    pub log_n_rows: u32,
    pub minimum: u32,
    pub maximum: u32,
}

impl core::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "log_n_rows {} is outside the supported range {}..={}",
            self.log_n_rows, self.minimum, self.maximum
        )
    }
}

impl std::error::Error for ProfileError {}

/// The statement the evaluator expects, supplied to the verifier from outside
/// the proof. The verifier never reads the statement out of the artifact it is
/// checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedStatement {
    pub initial: State,
    pub final_state: State,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileArtifactInputs {
    pub source: SourceIdentity,
    pub toolchain: ToolchainIdentity,
    pub workload: WorkloadIdentity,
    pub verifier: VerifierIdentity,
}

/// A fully-determined verification profile.
#[derive(Debug, Clone, Copy)]
pub struct StrictProfile {
    pub profile_id: &'static str,
    /// Log rows of the x-axis component. The y-axis component is one smaller,
    /// matching the pinned workload.
    pub log_n_rows: u32,
    pub pcs: PcsConfig,
    pub floors: PcsParameterFloors,
}

impl StrictProfile {
    /// The canonical v1 profile against the pinned workload.
    ///
    /// These parameters are evaluator-owned configuration values. This profile
    /// does not convert them into a concrete cryptographic security estimate and
    /// makes no production-security claim.
    pub fn v1(log_n_rows: u32) -> Self {
        Self {
            profile_id: PROFILE_ID,
            log_n_rows,
            pcs: PcsConfig {
                pow_bits: 20,
                fri_config: FriConfig {
                    log_blowup_factor: 1,
                    log_last_layer_degree_bound: 0,
                    n_queries: 96,
                    fold_step: 1,
                },
                lifting_log_size: None,
            },
            floors: PcsParameterFloors::V1,
        }
    }

    pub fn artifact(&self, inputs: ProfileArtifactInputs) -> EvaluatorProfile {
        EvaluatorProfile {
            schema_version: SCHEMA_VERSION,
            profile_id: self.profile_id.to_string(),
            source: inputs.source,
            toolchain: inputs.toolchain,
            workload: inputs.workload,
            verifier: inputs.verifier,
            transcript_id: TRANSCRIPT_ID.to_string(),
            security_profile_id: PCS_PARAMETER_SET_ID.to_string(),
        }
    }

    /// Log rows of the x-axis and y-axis components, derived from the profile
    /// rather than read from the candidate's statement.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if (1..=MAX_LOG_N_ROWS).contains(&self.log_n_rows) {
            Ok(())
        } else {
            Err(ProfileError {
                log_n_rows: self.log_n_rows,
                minimum: 1,
                maximum: MAX_LOG_N_ROWS,
            })
        }
    }

    pub fn axis_log_rows(&self) -> Result<(u32, u32), ProfileError> {
        self.validate()?;
        Ok((self.log_n_rows, self.log_n_rows - 1))
    }

    /// The final state reached from `initial` by the pinned workload. Derived
    /// from the profile, so the expected statement never depends on prover data.
    pub fn expected_statement(&self, initial: State) -> Result<ExpectedStatement, ProfileError> {
        let (x, y) = self.axis_log_rows()?;
        let mut intermediate = initial;
        let x_delta = 1u32.checked_shl(x).ok_or(ProfileError {
            log_n_rows: self.log_n_rows,
            minimum: 1,
            maximum: MAX_LOG_N_ROWS,
        })?;
        intermediate[0] += M31::from_u32_unchecked(x_delta);
        let mut final_state = intermediate;
        let y_delta = 1u32.checked_shl(y).ok_or(ProfileError {
            log_n_rows: self.log_n_rows,
            minimum: 1,
            maximum: MAX_LOG_N_ROWS,
        })?;
        final_state[1] += M31::from_u32_unchecked(y_delta);
        Ok(ExpectedStatement {
            initial,
            final_state,
        })
    }

    /// Absorb the profile and statement identity into the transcript.
    ///
    /// This runs before any other channel operation on both the proving and the
    /// verifying path, so every later Fiat-Shamir challenge depends on it. Two
    /// consequences are load-bearing:
    ///
    /// 1. A receipt produced under the raw upstream example profile — which
    ///    never absorbs these bytes — cannot verify here, because the
    ///    transcripts diverge from the first draw onward.
    /// 2. A candidate cannot re-target a valid proof at a different statement:
    ///    the statement is bound into the transcript, not merely compared.
    ///
    /// Fields are absorbed in a fixed order and byte strings are length-
    /// prefixed, so no two distinct profiles share an absorption.
    pub fn absorb_identity(&self, channel: &mut Blake2sChannel, expected: &ExpectedStatement) {
        absorb_bytes(channel, DOMAIN);
        absorb_bytes(channel, self.profile_id.as_bytes());
        absorb_bytes(channel, UPSTREAM_REVISION.as_bytes());
        absorb_bytes(channel, TRANSCRIPT_ID.as_bytes());
        absorb_bytes(channel, PCS_PARAMETER_SET_ID.as_bytes());

        channel.mix_u64(self.log_n_rows as u64);
        channel.mix_u64(self.pcs.pow_bits as u64);
        channel.mix_u64(self.pcs.fri_config.log_blowup_factor as u64);
        channel.mix_u64(self.pcs.fri_config.log_last_layer_degree_bound as u64);
        channel.mix_u64(self.pcs.fri_config.n_queries as u64);
        channel.mix_u64(self.pcs.fri_config.fold_step as u64);
        // Encode Option<u32> injectively: 0 for None, v+1 for Some(v).
        channel.mix_u64(match self.pcs.lifting_log_size {
            None => 0,
            Some(v) => v as u64 + 1,
        });

        channel.mix_u64(STATE_SIZE as u64);
        for coordinate in expected.initial {
            channel.mix_u64(coordinate.0 as u64);
        }
        for coordinate in expected.final_state {
            channel.mix_u64(coordinate.0 as u64);
        }
    }
}

/// Length-prefixed byte absorption, so concatenations are unambiguous.
fn absorb_bytes(channel: &mut Blake2sChannel, bytes: &[u8]) {
    channel.mix_u64(bytes.len() as u64);
    for chunk in bytes.chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        channel.mix_u64(u64::from_le_bytes(word));
    }
}

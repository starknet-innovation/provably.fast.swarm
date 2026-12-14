//! `provably-fast-stwo-state-machine-v1` — the evaluator-owned verification
//! profile for the pinned Stwo state-machine workload.
//!
//! # Why this crate exists
//!
//! The upstream example verifier at the pinned commit trusts the prover. Read
//! `crates/examples/src/state_machine/mod.rs` at
//! `3e233e8fbb4cf2bedd33806960eb6980745f1b32` and four properties stand out:
//!
//! 1. `public_input` is carried inside the prover-supplied proof, and
//!    `verify_state_machine` receives no independently expected statement.
//! 2. The configuration used for verification is read out of the artifact being
//!    verified: `let pcs_config = proof.stark_proof.config;`.
//! 3. The state-machine equation is checked with `assert_eq!`, so a mismatched
//!    receipt aborts the process rather than returning an error.
//! 4. `components` arrive from the caller instead of being reconstructed.
//!
//! None of that is a defect in an example. All of it is disqualifying in a
//! verification contract, because each one lets the party being evaluated choose
//! part of the evaluation.
//!
//! # What this crate guarantees
//!
//! * The expected statement is supplied externally and is what the logup
//!   equation is evaluated against.
//! * The PCS configuration is evaluator-owned, checked for exact equality and
//!   against absolute floors **before** the transcript is touched.
//! * Profile and statement identity are canonically absorbed before any
//!   dependent Fiat-Shamir challenge, on the proving and verifying paths alike.
//! * Components and column sizes are reconstructed from the profile.
//! * Covered structural mismatches yield typed rejections; any residual panic
//!   yields `INFRASTRUCTURE_FAILED` and never `REJECTED`.
//! * A receipt produced under the raw example profile does not verify here.
//!
//! # What this crate does not claim
//!
//! It does not prove whole-system security, and it does not decide promotion.
//! Acceptance means "valid under this exact profile and statement"; measurement,
//! stability and replay are separate gates owned by the promotion engine.
//! One rejected candidate is not evidence of a production vulnerability.

pub mod error;
pub mod profile;
pub mod prove;
pub mod receipt;
pub mod status;
pub mod verify;

pub use error::{ProveError, RejectionReason};
pub use profile::{
    ExpectedStatement, PcsParameterFloors, ProfileArtifactInputs, ProfileError, StrictProfile,
    MAX_LOG_N_ROWS, PCS_PARAMETER_SET_ID, PROFILE_ID, TOOLCHAIN_ID, TRANSCRIPT_ID,
    UPSTREAM_REVISION,
};
pub use prove::{prove_strict, StrictReceipt};
pub use receipt::{decode_receipt, encode_receipt, ReceiptCodecError};
pub use status::{Status, VerifyOutcome};
pub use verify::verify_strict;

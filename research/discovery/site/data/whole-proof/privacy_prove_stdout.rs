//! Timed #224 privacy-transaction proof worker. The evaluator builds it from a candidate or pristine
//! archive extraction and launches it with no arguments inside the contained supervisor, which
//! binds the prepared input read-only at /run/pvfast-proof-input. An optional first argument
//! overrides that path for non-contained tests only.
//!
//! This file is evaluator-owned: it reads the prepared input, checks its header and owns stdout.
//! The proof itself is `pvfast_workload.rs`, which a patch may edit at
//! `crates/privacy_prove/src/pvfast_workload.rs`; the evaluator builds its default copy when a
//! patch has none. `prove` mode writes the version-prefixed compressed recursive proof to stdout;
//! `setup_only` mode builds only the reusable precomputes and writes a marker, so the evaluator
//! can report setup separately from per-proof work.
use std::io::{self, Write};

use anyhow::Result;

#[path = "../pvfast_workload.rs"]
mod workload;

// Prepared-input format: one line of JSON header, a newline, then (prove mode only) the
// `stwo_cairo_adapter::ProverInput` JSON. The header is exactly
// {"schema": PREPARED_SCHEMA, "mode": "prove", "output_preimage": [felt, ...]} or
// {"schema": PREPARED_SCHEMA, "mode": "setup_only"}; any other key or value is rejected.
/// Schema tag of the evaluator-prepared input.
pub const PREPARED_SCHEMA: &str = "pf224-privacy-prepared/1";

/// Fixed path where the contained supervisor binds the prepared input read-only.
pub const PREPARED_INPUT_PATH: &str = "/run/pvfast-proof-input";

/// Parsed header: `Some(preimage)` for prove mode, `None` for setup-only mode.
pub fn parse_prepared_header(
    bytes: &[u8],
) -> anyhow::Result<(Option<Vec<starknet_types_core::felt::Felt>>, &[u8])> {
    let newline = bytes
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| anyhow::anyhow!("prepared input has no header line"))?;
    let header: serde_json::Value = serde_json::from_slice(&bytes[..newline])?;
    let object = header.as_object().ok_or_else(|| anyhow::anyhow!("prepared header is not an object"))?;
    anyhow::ensure!(
        object.get("schema").and_then(|v| v.as_str()) == Some(PREPARED_SCHEMA),
        "unexpected prepared-input schema"
    );
    let body = &bytes[newline + 1..];
    match object.get("mode").and_then(|v| v.as_str()) {
        Some("setup_only") => {
            anyhow::ensure!(object.len() == 2 && body.is_empty(), "setup-only input has extra content");
            Ok((None, body))
        }
        Some("prove") => {
            anyhow::ensure!(object.len() == 3, "prove header has unexpected keys");
            let preimage = serde_json::from_value(
                object.get("output_preimage").cloned().ok_or_else(|| anyhow::anyhow!("missing output_preimage"))?,
            )?;
            anyhow::ensure!(!body.is_empty(), "prove input has no witness");
            Ok((Some(preimage), body))
        }
        _ => anyhow::bail!("unknown prepared-input mode"),
    }
}

fn main() -> Result<()> {
    let path = std::env::args().nth(1).unwrap_or_else(|| PREPARED_INPUT_PATH.to_string());
    let bytes = std::fs::read(&path)?;
    let (preimage, body) = parse_prepared_header(&bytes)?;
    let witness_start = bytes.len() - body.len();
    let mut stdout = io::stdout().lock();
    match preimage {
        None => {
            workload::setup()?;
            stdout.write_all(b"PF224_SETUP_ONLY\n")?;
        }
        Some(output_preimage) => workload::prove(bytes, witness_start, &output_preimage, &mut stdout)?,
    }
    Ok(stdout.flush()?)
}

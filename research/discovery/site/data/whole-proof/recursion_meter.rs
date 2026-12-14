//! Recursion meter for step three's second lane (stwo.provably.fast): how big the recursion
//! circuit and its proof are at this tree's own settings. Copy it into a proving tree as
//! `crates/privacy_circuit_verify/src/bin/recursion_meter.rs`, then run
//!
//!     cargo run --release -p privacy-circuit-verify --bin recursion_meter -- [PROOF.bin ...]
//!
//! It prints one JSON object: the circuit's PCS settings; for each gate table its rows, the power
//! of two they pad to, its columns (trace plus interaction) and its cells; the totals; and for
//! each proof file given (`privacy_prove_stdout`'s output) its size as sent and uncompressed.
//! The circuit is built from the verifier configuration alone, with the zk blinding every proof
//! adds, so the counts need no proving and are the same on every machine.
use std::error::Error;

use circuit_cairo_verifier::verify::build_cairo_verifier_circuit;
use circuit_common::finalize::{add_zk_blinding, raw_component_sizes};
use privacy_circuit_verify::consts::CIRCUIT_FRI_CONFIG;
use privacy_circuit_verify::utils::VERSION_BYTES;
use privacy_circuit_verify::{get_cairo_verifier_config, get_proof_config};

fn main() -> Result<(), Box<dyn Error>> {
    let mut context = build_cairo_verifier_circuit(&get_cairo_verifier_config()?);
    add_zk_blinding(&mut context, [0; 32], CIRCUIT_FRI_CONFIG.n_queries);
    let raw = raw_component_sizes(&context);
    // The gate tables lead the circuit's components, in this order (all_circuit_components).
    let rows = [("eq", raw.eq), ("qm31_ops", raw.qm31_ops), ("triple_xor", raw.triple_xor),
        ("m_31_to_u_32", raw.m31_to_u32), ("blake_g_gate", raw.blake_g_gate)];
    let shapes = get_proof_config().component_shapes;
    let (mut cells, mut padded_cells, mut largest) = (0, 0, 0);
    let mut tables = vec![];
    for (&(name, n), shape) in rows.iter().zip(&shapes) {
        let columns = shape.trace_columns + shape.interaction_columns;
        let padded = n.next_power_of_two();
        cells += n * columns;
        padded_cells += padded * columns;
        largest = largest.max(padded.ilog2());
        tables.push(format!(
            r#"{{"name": "{name}", "rows": {n}, "padded_log2": {}, "columns": {columns}, "cells": {}, "padded_cells": {}}}"#,
            padded.ilog2(), n * columns, padded * columns));
    }
    let mut proofs = vec![];
    for path in std::env::args().skip(1) {
        let bytes = std::fs::read(&path)?;
        let uncompressed = zstd::decode_all(&bytes[VERSION_BYTES..])?.len();
        proofs.push(format!(r#"{{"file": {path:?}, "bytes": {}, "uncompressed_bytes": {uncompressed}}}"#, bytes.len()));
    }
    let fri = CIRCUIT_FRI_CONFIG;
    println!(
        r#"{{"circuit_settings": {{"log_blowup_factor": {}, "n_queries": {}, "pow_bits": {}, "fold_step": {}}},"#,
        fri.log_blowup_factor, fri.n_queries, fri.pow_bits, fri.fold_step);
    println!(r#" "tables": [{}],"#, tables.join(", "));
    println!(r#" "total": {{"cells": {cells}, "padded_cells": {padded_cells}, "largest_padded_log2": {largest}}},"#);
    println!(r#" "proofs": [{}]}}"#, proofs.join(", "));
    Ok(())
}

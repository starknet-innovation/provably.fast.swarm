//! Benchmark scenarios for the SLH-DSA-SHAKE-128s verifier: the fixed key and its signature on
//! 'BENCH_MSG', and the same inputs without the verification, for the baseline cost of building them.

use pqbench_interface::PqSignatureVerifier;
use pqbench_slh_dsa_128s::SlhDsa128sVerifier;
use pqbench_slh_dsa_128s::fixtures::bench::{msg, public_key, signature};

#[test]
fn bench_baseline_slh_dsa_128s() {
    let pk = public_key();
    let sig = signature();
    assert!(pk.len() == 2 && sig.len() == 254 && msg() != 0);
}

#[test]
fn bench_verify_slh_dsa_128s() {
    let pk = public_key();
    let sig = signature();
    assert!(SlhDsa128sVerifier::verify(msg(), pk.span(), sig.span()));
}

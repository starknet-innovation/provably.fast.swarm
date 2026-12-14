//! Test fixture only. Delegates to the real `provably-fast-candidates`
//! contract for the "valid worker" case exercised end to end by
//! `crates/replay/tests/subprocess.rs`.
//!
//! `run_candidate` always invokes a worker as `<kind.id()> <base-source-sha256>
//! <output>`, where `kind` is a closed `CandidateKind` — a test can never make
//! it pass an arbitrary scenario string as the first argument. This binary
//! therefore exercises exactly the real production path a `CandidateKind`
//! selects; every misbehaving scenario `subprocess.rs` needs is instead
//! staged as a small standalone POSIX shell script whose *content* (not an
//! argument `run_candidate` controls) determines its behavior.
//!
//! Never installed or invoked by evaluator orchestration code.

use std::path::Path;

use provably_fast_artifacts::SourceIdentity;
use provably_fast_candidates::{run_to_directory, CandidateKind};

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let [_, kind, base_source, output] = args.as_slice() else {
        eprintln!("usage: adversarial-worker <kind> <base-source-sha256> <output>");
        std::process::exit(2);
    };
    let Some(kind) = CandidateKind::parse(kind) else {
        eprintln!("unknown candidate: {kind}");
        std::process::exit(2);
    };
    let base_source = SourceIdentity::sha256(base_source).unwrap_or_else(|e| {
        eprintln!("invalid base source identity: {e}");
        std::process::exit(2);
    });
    if let Err(error) = run_to_directory(kind, &base_source, Path::new(output)) {
        eprintln!("candidate execution failed: {error}");
        std::process::exit(1);
    }
}

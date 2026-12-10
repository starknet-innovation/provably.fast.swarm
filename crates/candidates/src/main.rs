use std::path::Path;

use provably_fast_artifacts::SourceIdentity;
use provably_fast_candidates::{run_to_directory, CandidateKind};

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let [_, kind, base_source, output] = args.as_slice() else {
        eprintln!("usage: provably-fast-candidate-worker <kind> <base-source-sha256> <output>");
        std::process::exit(2);
    };
    let Some(kind) = CandidateKind::parse(kind) else {
        eprintln!("unknown candidate: {kind}");
        std::process::exit(2);
    };
    let base_source = match SourceIdentity::sha256(base_source) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("invalid base source identity: {error}");
            std::process::exit(2);
        }
    };
    if let Err(error) = run_to_directory(kind, &base_source, Path::new(output)) {
        eprintln!("candidate execution failed: {error}");
        std::process::exit(1);
    }
}

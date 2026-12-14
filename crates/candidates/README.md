# Candidate contract and mutation corpus

This crate contains six checked-in candidate fixtures for the pinned Stwo
demonstration: honest, relation drift, weak security, skipped work, process
crash, and an optimized-build control. Their
source identities bind the evaluator-supplied baseline source identity, locked
workspace dependencies, Rust toolchain, executor and trusted dependency
sources, and the exact fixture bytes.

The evaluator validates identity and declared edit surface before receipt
decoding. It then verifies the externally derived statement under the strict
profile. Candidate output cannot select the relation, statement, transcript, or
PCS configuration.

## Security invariant

The weak-security fixture deliberately constructs a receipt with fewer FRI
queries and no proof-of-work grinding. It is not a supported security profile.
The guarantee tested here is narrower: before candidate receipt bytes enter
the strict verifier transcript, the evaluator checks the carried PCS
configuration for exact equality with `provably-fast-stwo-state-machine-v1`.
This assumes the evaluator authenticates the baseline and invokes this worker
with that trusted source identity. The parent replay engine separately binds
the toolchain manifest, worker executable, checkout, and process outcome.

This crate is a deterministic mutation corpus, not a process sandbox or a
promotion engine. Its worker binary accepts an evaluator-provided base source
identity and writes only `candidate.pvfa` and `receipt.bin` into an empty output
directory. Resource isolation, replay artifacts, repeated measurements, and
promotion decisions belong to the next layer.

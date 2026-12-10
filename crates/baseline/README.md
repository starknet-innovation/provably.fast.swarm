# Pinned baseline adapter

This crate builds and replays the honest baseline for
`provably-fast-stwo-state-machine-v1` against Stwo commit
`3e233e8fbb4cf2bedd33806960eb6980745f1b32` and toolchain
`nightly-2026-01-15`.

```bash
cargo run -p provably-fast-baseline --release --locked -- build --output /tmp/pvfast-baseline
cargo run -p provably-fast-baseline --release --locked -- replay --output /tmp/pvfast-baseline
(cd /tmp/pvfast-baseline && shasum -a 256 -c SHA256SUMS)
```

The immutable source, workload, verifier, profile, candidate, and receipt bytes
are deterministic. `attempt.pvfa` is intentionally per-run because it records
the executable identity, host facts, canonical command grammar, and elapsed
time. Replay requires the same executable bytes and reconstructs every
evaluator-owned manifest before proof verification.

`SHA256SUMS` is a canonical self-consistency manifest, not an authenticity
signature. Publish or otherwise anchor `sha256(SHA256SUMS)` outside the package
when the package must be tamper-evident after distribution. The source manifest
binds the upstream repository, revision, and Git tree object ID; it does not
claim to re-hash a fetched upstream checkout during replay.

This adapter does not measure a candidate, establish concrete security bits, or
promote a result.

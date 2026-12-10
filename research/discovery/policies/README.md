# Internal source policies

Status: internal whole-proof lane only (internal #292, internal #224). This is not a public
campaign, a score, or evidence of a faster prover.

`internal-stwo-prover-mainnet-v1.json` is the edit surface of the mainnet season (step three):
the 100-bit v2's surface and rules below, over its base, `starknet-innovation/proving` commit
`9df00f2249b61849be69cc14942742d0c1f81ad2` (tree `d8c851a5b6ed6065ace016a7edcf20b25cde83d1`,
branch `mainnet-season`). That base is the 100-bit season's last frontier 501c2958 with
`crates/privacy_circuit_verify/src/consts.rs` back at StarkWare's own settings. 836 files, 311
protected regions; 173 base blobs differ from v2's. The file's SHA-256 is
`99a96bbb820f57171347a91ea91d4c2b20284e14a57e2a1816ac65a8c8c2601b`, its source map
`2c86d9d8158418401885c832679398c377ad7f4906bebb336a0054457630ff81`. The Worker opens it as the
mainnet season's intake contract (`MAINNET_POLICY`), and the season's first rotation pins it.
Client 1.34.0 ships it.

`internal-stwo-prover-provable-100-v2.json` is the 100-bit season's second policy, over the
same base as v1. It is v1 plus three files and three freedoms, and two rules that keep them safe:

- **The crate roots are open.** `crates/common/src/lib.rs`, `crates/constraint-framework/src/lib.rs`
  (318 lines: `EvalAtRow`, `Relation`, `RelationEntry`, `relation!`, `logup_proxy!`) and
  `crates/stwo/src/lib.rs`. A crate root's inner attributes (`#![...]`: feature gates, lint levels,
  `no_std`, cfg gates) are frozen: a patch adds, drops or changes none. Outside crate roots the v1
  rule stands, so no file gains an inner `cfg` or `cfg_attr` that could gate tests.
- **`unsafe` may grow in Stwo's SIMD backend** (`crates/stwo/src/prover/backend/simd/`, listed files
  and new ones), the code upstream already writes with it. `target_feature(` stays at the pinned
  count everywhere.
- **Elsewhere one `unsafe` form may be added:** a block holding only a call of an `uninitialized`
  constructor (`Col`, `BaseColumn`, `SecureColumnByCoords`, `ComponentTrace`, `LookupData` and the
  like, by any path) on a plain argument (identifiers, fields, `.len()`, integers, `+ - * << >>`).
  Uninitialised memory can only change the proof's bytes, and the evaluator refuses any proof that
  differs from the frontier's.
- **Foreign blocks are frozen** in every file: no `extern { ... }` block gains, loses or changes a
  declaration, and no new one appears. A patch adds no `extern` at all, in code or in a string's
  value: a `macro_rules!` arm can turn any of them into a foreign block (`extern crate` and
  `extern "C" fn` included), and a derive such as serde's `bound` parses strings into code. No
  `extern` goes inside a macro's input or body, where an arm could rewrite the pinned block. The
  one file that uses `paste`, which joins pieces into an identifier, stays as pinned, and no file
  starts to use it. The two proc-macro crates, `air-utils-derive` and `cairo-serialize-derive`,
  run inside the compiler and write code the policy cannot read, so they stay as pinned too.
- **What the policy does not see:** it reads source and expands no macro. Unsafe code in the SIMD
  backend can still call a C function by its address. Builds and proof runs happen in systemd
  sandboxes with no network (`PrivateNetwork`, `AF_UNIX` only), no capabilities, a read-only view
  of the source and the evaluator's state out of reach, so the sandbox is the boundary and the
  policy keeps honest patches far from it.

836 files (v1's 833 and the crate roots), 311 protected regions; every other base blob is v1's.
The file's SHA-256 is `4848939fe55b6dfce3026de4915635fc9847856987db2f65cb9e7d84b129270a`, its
source map `d24e4a20dec3606d9465747bf7d0acaebc652a8bd1ebf654f3d3d718a8762a02`. The Worker carries
it unpinned (`PROVABLE_100_V2_POLICY`); the first rotation under an EVALUATOR_RUNNER that enforces
it pins it (`frontier_autopilot.rotation_policy_name`), and registration carries the queued jobs
over and checks each against v2. Client 1.26.0 ships it; until the switch it says to submit after
the rotation instead of asking for a newer client.

`internal-stwo-prover-provable-100-v1.json` was the first edit surface of the 100-bit season: the
same surface and rules over its base, `starknet-innovation/proving` commit
`d6276445fc581908f10908294dc5c4638fc1766c` (tree `daca80c300509583ab7af0b559c7cd534d2c39e2`,
branch `provable-100-season`). That base is the provable season's frontier 8d458c53 with a
12-bit proof of work before the DEEP and batching challenges of both proofs, which lifts the
statement to 100 provable bits. 833 files, 20 base blobs differ from the provable policy's. The
file's SHA-256 is `ed1be3eb9ca47dad2f40389af4eb8641961eeb53cb39ffbe84b3b4615e95de36`.

`internal-stwo-prover-provable-v1.json` was the edit surface of the provable-security season
(internal issue #629): the same surface and rules as tier 5 below, over the season's base,
`starknet-innovation/proving` commit `1d7c6f752d286a765e4f551c976140c8ad7b024a` (tree
`29d82eb7a142ce600f39f2cc59802662b5cf1337`, branch `provable-season`). That base is the memory
season's last frontier, 77964886, with the privacy statement pinned to 90 provable bits: 90
and 110 queries, the recursion circuit at 2^23 rows, and the proof-size constants that follow.
833 files, 79 base blobs differ from tier 5's.

`internal-stwo-prover-tier5-v1.json` was the edit surface for the internal lane through the
memory season at
`starkware-libs/proving` commit `dd1787bc9748f0afbbede34f47f91bbef64f6f6d`
(tree `22505ecee8195e1a3b0800b5b2724c9bc10d1c36`): the whole prover build. That is every
workspace crate the privacy prover binary depends on, its cargo dependency closure at the
pinned commit, 21 crates and 810 regular Rust files under their `src/` directories:
`adapter`, `air-utils`, `air-utils-derive`, `cairo-air`, `cairo-program-runner-lib`,
`cairo-serialize`, `cairo-serialize-derive`, `cairo_verifier`, `circuit_common`,
`circuit_prover`, `circuit_serialize`, `circuit_verifier`, `circuits`, `common`,
`constraint-framework`, `leaf_proof_format`, `prover`, `privacy_circuit_verify`,
`privacy_prove`, `stark_verifier` and `stwo`; new `.rs` files under those directories
(never under a `bin/`); and the 21 crates' `Cargo.toml` plus `Cargo.lock`. Manifest lines
may add only workspace dependencies or feature lists, and `Cargo.lock` may change
dependency lists but never its set of packages. Except:

- `backend/cpu/**`, the CPU reference backend. `backend/simd/fri.rs` calls
  `cpu/fri.rs` at run time, so that fallback stays pristine.
- `backend/simd/blake2s_ref.rs`, the `#[cfg(test)]` oracle that the SIMD
  Blake2s tests compare against.
- `lookups/gkr_verifier.rs`, verifier-named code.
- the crate roots `crates/common/src/lib.rs`, `crates/constraint-framework/src/lib.rs` and
  `crates/stwo/src/lib.rs`, whose inner test gates the preflight cannot protect. A new file
  in `common` or `constraint-framework` therefore needs a `mod` line in a file other than
  the crate root.

Tier 5 opened the generated witness files `witness/components/generic_opcode.rs` and
`partial_ec_mul_generic.rs` in `crates/prover/src/`. Their only inner attribute is
`#![cfg_attr(rustfmt, rustfmt_skip)]`, which applies under `cfg(rustfmt)`, a cfg no build
sets, so it cannot gate a test; the preflight allows exactly that attribute and refuses
every other inner `cfg` or `cfg_attr`. Tier 5 also raised the patch limit from 1 MiB to
1.5 MiB (1,572,864 bytes): D1 keeps a job's patch in its row, rows stop at 2,000,000
bytes, and auth migration 0043 widened the column's check.

The shared crates (the verifiers, the serializers, the AIR, the constraint framework and
Stwo's core) are open because the verifier the evaluator runs is a separate pristine build
and every proof must be byte-identical to the reference prover's; what verifies and what is
proved cannot change from inside a candidate.

Every evaluated proof must also be byte-identical to the frontier's for the same
statement, so no edit can change what is proved; that is what makes the whole prover build
safe to open, shared crates included. The verifier is a separate pristine binary the evaluator owns.

The file's SHA-256 is
`d7b09f981616cfdd33be1f72e799d2ef4dded07737ad649a59620cf13247185d`.
`pvfast_lab.internal_source_policy.POLICY_SHA256` pins the same value, and the
internal Worker route must pin it too. The loader rejects any other bytes,
non-canonical JSON, duplicate keys, or rules the code does not enforce. A
different surface is a new file with a new pin, never an edit in place.

## What the evaluator host enforces

`preflight_internal_source` applies the public preflight's rules to this
surface and never runs candidate code:

- exact repository, commit, and tree; clean index; no untracked files;
- ordinary modifications of listed regular files only, so no new, deleted,
  renamed, or mode-changed files;
- a non-empty UTF-8 patch of at most 1.5 MiB with final newlines and no
  whitespace errors;
- per file, zero net-new `unsafe`/`target_feature(` tokens and zero net-new
  detached-work identifiers (`spawn`, `build_global`, `fork`, ...);
- no edit to a base `#[cfg(test)]` region or its attributes, and no inner
  `cfg`/`cfg_attr` gate other than `#![cfg_attr(rustfmt, rustfmt_skip)]`;
- base blobs and protected regions that match the policy file, or an
  `InternalPolicyError` that blames the policy, not the candidate.

`apply_internal_patch` takes stored patch bytes and the digest recorded at
intake. Before writing anything, it checks the digest and parses the bytes
strictly: only ordinary content edits of listed files, each against the
policy's base blob, with exact hunk line counts. It then applies them to a
clean evaluator checkout and accepts them only if they equal the canonical diff
that the preflight derives, so the host builds exactly what was stored. On any
rejection it restores the touched files and requires the checkout to be clean
again. Git execution failures raise `InternalPolicyError` (infrastructure),
never a candidate fault. Receipts use the `provably.fast/internal-preflight/v1`
schema and carry no public policy digest.

`pvfast_lab.internal_candidate_build.build_internal_candidate` is the next
host-only step. It makes a private, standalone clone of the pinned source,
applies and rechecks the stored patch, then adds the hash-pinned
`privacy_prove_stdout.rs` bin from evaluator-owned code and, when neither the
patch nor the pinned source has `crates/privacy_prove/src/pvfast_workload.rs`,
the default proof body that bin includes (`SCORER_CODE` pins its bytes). A
season whose base carries a proof body (the provable season's) builds the
base's copy unless the patch edits it. The existing
`CandidateCommandSandbox` builds that bin with offline Cargo, a read-only
source bind, a bounded tmpfs, no network, and no evaluator credentials. It
copies the completed executable into a private output directory and records
its digest, the toolchain, lockfile, patch, worker-source and build-log
digests. The transient workspace and unit name bind to the job attempt, not
only to patch bytes. This bridge does not execute the proof, issue a result,
or enable the hosted internal lane; the contained privacy scorer and its
negative controls remain separate requirements under internal #292.

The Linux root smoke is `scripts/smoke_internal_candidate_build.py`. It makes
a comment-only patch in a disposable clone, invokes the real contained Cargo
build, and emits a build receipt; it never executes the resulting proof worker.
Run it with the pinned Stwo checkout, reviewed worker source, direct nightly
`cargo`/`rustc` binaries, read-only Cargo cache, a dedicated bounded tmpfs
`--aggregate-root`, and a new private output path.
Pass the reviewed scorer identity's `inputs.rust_toolchain` value as
`--expected-toolchain-digest`; the smoke refuses a different compiler closure.
Pass `inputs.cargo_cache` as `--expected-cargo-cache-digest`; the build hashes
the complete offline registry and Git cache before and after Cargo runs.
Keep its output and log as integration evidence before wiring dispatch.

## Regenerate or check

```sh
cd research/discovery
python3 -I -S scripts/build_internal_source_policy.py --source /path/to/proving --check
PVFAST_PROVING_SOURCE=/path/to/proving python3 -I -S scripts/run_tests.py \
  --pattern test_internal_source_policy.py
```

`--source` must contain the pinned commit; the derivation reads Git objects,
not the working tree.

## Known limits

- The shared `#[cfg(test)]` scanner extends a `;`-terminated test item to the
  next brace block. In `backend/simd/mod.rs` it protects lines 14-41 (the
  module list and `SimdBackend`), not only lines 14-15. This over-protects; it
  does not under-protect.
- Token limits are per file and net. Moving an `unsafe` block into another
  file is rejected; replacing one within a file is not.
- Unit tests are not this lane's correctness gate; the pinned verifier is.
  Protected regions keep the evaluator's own test runs meaningful.

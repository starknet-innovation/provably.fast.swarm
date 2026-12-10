# Replay and promotion engine

This crate runs a checked candidate worker as a separate process under an
evaluator-owned environment, timeout, and Unix resource limits. It validates
the worker's exact output set, reconstructs candidate identity, invokes the
strict verifier, and emits linked `RunAttempt` and `ReplayResult` artifacts.

Promotion is a separate fail-closed decision over at least three baseline and
three candidate attempts. Both sides must be completed, identity-compatible,
strictly valid, stable under the configured spread, and faster by the
configured minimum ratio. A crash, panic, signal, timeout, or evaluator
failure is `INFRASTRUCTURE_FAILED`, never a candidate rejection.

This is process isolation, not a hostile multi-tenant sandbox. The MVP runs
only checked-in workers on a dedicated evaluator host. Arbitrary remote code
remains out of scope.

## Executable binding (internal issue #15)

### The gap this closes

At the historical prototype, `run_candidate` read a worker binary's bytes,
computed their digest, and separately executed the same *path* by name:

```text
let worker_bytes = fs::read(worker)?;      // (1) read
let mut command = Command::new(worker);    // (2) execute the same PATH
...
executable: result_id(&worker_bytes)?,     // (3) record the digest from (1)
```

The digest recorded in `RunAttempt.executable` and the bytes actually
`exec`'d were related only by timing and pathname convention. Nothing
prevented `worker` from resolving to different bytes between steps (1) and
(2), and the bytes from (1) were discarded, so no later replay or promotion
could resolve that digest back to retained evidence.

### What this crate guarantees instead

[`ExecutableStore`] (`src/executable_store.rs`) is an evaluator-owned,
content-addressed store, following the same core rule as the [OCI
descriptor]/[OCI image layout] convention: a content identity is a
`(digest, size)` pair that must be independently re-verified, never trusted
by filename alone.

- `ExecutableStore::stage(source, max_bytes)` reads and hashes an
  evaluator-selected source once, after rejecting a non-absolute path, a
  symlink, a non-regular file, or anything over `max_bytes`, and publishes
  those exact bytes into `<root>/sha256/<hex>` through a private temporary
  file, a read-back-and-verify step, and an atomic no-clobber `link(2)`
  publish. A pre-existing object at that digest path is reused only after
  independently re-reading and re-hashing it.
- `run_candidate` executes only `staged.path()`, the store's own retained
  copy, never `worker` again after staging. A later change to whatever
  `worker` points at cannot affect this or any future run bound to the
  resulting identity.
- `ExecutableStore::verify(identity)` independently re-derives an identity's
  bytes from the store. `run_candidate` calls this once after the child
  exits, before any status is assigned to the attempt: a storage-integrity
  failure here is `INFRASTRUCTURE_FAILED` and poisons the attempt regardless
  of whether the candidate itself crashed, timed out, or produced valid
  output.
- `decide_promotion` calls the same `verify` for every attempt on both sides
  (via `record_is_self_consistent`) before considering promotion, and
  additionally requires each side's `RunAttempt.executable` to be constant
  across all of that side's own repetitions (baseline and candidate may use
  different executables; neither may change within itself). Either violation
  makes the campaign `Stale` with reason `identity_mismatch`, or, for a
  resolution failure specifically, refuses to produce any `PromotionDecision`
  at all (an `Err`, the same treatment already given to any other
  self-consistency violation, such as a receipt whose bytes don't hash to
  what its own attempt claims).

### The same rule applied to receipts

A digest proves *which* bytes were recorded. It says nothing about whether
those bytes are a valid proof, so binding the executable while trusting a
recorded `status: Valid` beside a receipt would leave the identical hole one
field over. `record_is_self_consistent` therefore re-runs strict verification
(`candidates::verify_retained_receipt`) on the retained receipt of every
record claiming `VALID`, re-deriving the verdict from bytes instead of
accepting the caller's assertion about them.

This matters specifically because `decide_promotion` must not depend on
having been the producer of its own inputs: a CLI reading stored artifacts
(lane 2 in internal #13) reconstructs records, and before this check such a caller
could supply arbitrary receipt bytes, hash them, mark them valid, and obtain
`PROMOTED` with no proof ever decoded. Verification is demanded only where
`VALID` is claimed; a rejected or infrastructure-failed repetition
legitimately carries no receipt, and requiring a proof from it would fail
closed on honest evidence.

### What this does not claim

This closes accidental and adversarial path/digest substitution *within* the
repository's declared checked-in bounded-worker model. It provides **no**
isolation from arbitrary hostile native code running as the evaluator's own
OS user: [`fexecve(3)`][fexecve] would remove the remaining path-vs-fd gap at
`exec` time, but portable `std::process::Command` exposes no equivalent and
shell workers have their own descriptor-handling caveats, so this MVP accepts
a documented, narrower boundary. Public, arbitrary-code submission remains
explicitly unsupported and would require a VM/microVM boundary this crate
does not provide.

[`ExecutableStore`]: src/executable_store.rs
[OCI descriptor]: https://github.com/opencontainers/image-spec/blob/main/descriptor.md
[OCI image layout]: https://github.com/opencontainers/image-spec/blob/main/image-layout.md
[fexecve]: https://man7.org/linux/man-pages/man3/fexecve.3.html

## Subprocess boundary

- Environment is cleared (`env_clear()`) and fixed to `LANG=C LC_ALL=C
  TZ=UTC`; the candidate receives no secrets and no ambient locale/timezone
  state.
- The worker runs in its own session/process group (`setsid()` in
  `pre_exec`); the *whole* group is sent `SIGKILL` before the leader is
  reaped, so a grandchild the worker spawns and leaves in that group cannot
  outlive it. The kill precedes the reap deliberately: reaping releases the
  pid for kernel reuse, after which `kill(-pid, ...)` could name an
  unrelated process group.
- `stdout`/`stderr` are drained by this evaluator's own deadline-controlled
  loop under a byte cap (`ExecutionLimits::output_bytes`); a hostile worker
  that floods either stream is rejected (`candidate_output_limit`) rather
  than deadlocking the parent on a full pipe.
- Elapsed time is **parent-observed wall clock from immediately before
  `spawn()` to the observed child exit**, which is exactly what
  `MEASUREMENT_BOUNDARY` records: `"parent wall clock from pre-spawn to
  observed child exit; parent validation excluded"`. It therefore **includes**
  this evaluator's own fork/exec cost, and excludes post-exit parent
  validation (store re-verification, output reads, strict verification).

  Neither endpoint can be tightened honestly on this boundary. The parent
  cannot observe when the child truly began (`spawn()` returning is not a
  barrier, so the child may already be running or even finished), and asking
  the candidate to timestamp itself would take a measurement from hostile
  input. Starting the clock *after* `spawn()` returned was tried and reverted:
  it silently omits however much the child executed while this parent was
  descheduled, which biases a speedup **toward** the candidate. Including
  fork/exec instead is symmetric (baseline and candidate are launched
  identically) and can only ever understate a speedup, which is the safe
  direction for a promotion gate.

  The exit endpoint is narrower but still parent-observed, and it is worth
  being precise about why. A dedicated observer thread parks in a blocking
  non-reaping `waitid` and timestamps once it returns, so it is *woken by the
  exit* rather than by a poll; the endpoint is not rounded up to the drain
  loop's cadence. But `Instant::now()` runs after `waitid` returns, so
  descheduling that thread between wakeup and the call shifts the recorded
  endpoint later, and the fallback used when no timestamp arrives in time is
  later still. This is a scheduling-dependent parent observation, tighter
  than polling and never exact; retained timings should not be read as the
  kernel's own exit time.

  Exit *detection* is separate and asks the kernel directly every iteration,
  so observer publication is never used as a liveness signal. The evaluator
  keeps the earliest of the observer and main-thread observations. This
  removes the avoidable race where a late observer replaced an earlier main
  observation, but it does not manufacture a kernel exit timestamp: if both
  parent observations are delayed past the deadline, an on-time exit can be
  conservatively recorded as `candidate_timeout`. That attempt is an
  infrastructure failure and cannot promote. Conversely, exiting unprompted
  is not the same as exiting on time: the classification compares the measured
  upper bound against the configured timeout, so a child that finishes after
  its deadline but before the loop next looks is still recorded as having
  overrun, rather than becoming a promotion-eligible `Completed` attempt (or,
  since such a worker usually produced no outputs, a `REJECTED` one, charging
  a resource overrun to the candidate as its own invalidity, which invariant 3
  forbids).

### Descendant containment is bounded, not guaranteed

A descendant that calls `setsid()` leaves the process group this evaluator
can name, and it keeps whatever pipe ends it inherited. Because end-of-file
on a pipe requires *every* write end to close, such a descendant can hold
the read side open indefinitely. An earlier revision drained the pipes on
threads joined unconditionally, which meant exactly this shape of worker
held `run_candidate` open with no bound at all: a two-second configured
timeout was observed blocking past sixty seconds.

Output is therefore collected for a bounded grace period after the
group-kill (`OUTPUT_DRAIN_GRACE`) rather than until end-of-file. If a pipe
is still open when it expires, the attempt is `INFRASTRUCTURE_FAILED` with
reason `descendant_retained_output_pipe`, never `REJECTED`, since the
boundary failed rather than the candidate, and this evaluator's read ends
are dropped so any surviving writer gets `EPIPE`.

What this guarantees is that an escaped descendant **cannot extend an
attempt**. It does not guarantee that the descendant is dead: killing a
process outside your own process group requires knowing it exists, and real
containment needs a cgroup, jail, or VM boundary this MVP does not provide.
Collected `stdout`/`stderr` may also be incomplete in this case, which is a
further reason the attempt is unusable as promotion evidence.

**Pipe retention detects one subset of escapes, and its absence proves
nothing.** A descendant that calls `setsid()` and then *closes* its inherited
stdout and stderr lets both pipes reach end-of-file while it keeps running,
so it produces no signal at all: the attempt can reach `COMPLETED` with
candidate code still alive, free to consume resources or warm caches that
contaminate later measurements in the same campaign. Detecting that portably
is not possible from this position: such a descendant is in neither the
evaluator's process group nor its session, and no POSIX interface enumerates
"processes descended from a pid that has already been reaped".

So a `COMPLETED` attempt must **not** be read as certifying that no candidate
process survived it. Closing this needs a containment primitive rather than a
better detector, and is tracked with the other Lane 1 GO questions on issue
internal #15.
- The candidate's two output files (`candidate.pvfa`, `receipt.bin`) are
  read only after checking their filesystem type and size
  (`MAX_CANDIDATE_OUTPUT_BYTES`, 8 MiB): a symlink, a non-regular file, or an
  oversized file at either path is rejected before this evaluator allocates
  memory for its contents (`candidate_output_not_regular_file` /
  `candidate_output_oversized`).
- `CheckedInWorker` applies `RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, and
  best-effort `RLIMIT_AS` in `pre_exec`. `SwarmContained` applies CPU, file,
  and descriptor rlimits to the OCI process itself, plus cgroup pids and
  memory controls, and monitors aggregate `cpu.stat` usage for the candidate
  cgroup. A final sample is required before a successful exit can remain
  promotion-eligible. Polling may overshoot the nominal allowance by one
  scheduling interval, but any observed crossing is an infrastructure
  failure, never accepted measurement evidence. Setting host-side limits on
  `runc` would constrain the launcher rather than the candidate.
- `SwarmContained` exposes no writable output directory. The evaluator
  precreates and mounts only `candidate.pvfa` and `receipt.bin` as writable
  regular files, so aggregate persistent output is bounded by two per-file
  limits and the candidate cannot create extra filesystem objects. Their
  evaluator-owned parent remains mode 0700; each file grants the mapped
  workload principal write access and the evaluator read access for strict
  post-teardown verification.

### Recording supported and unsupported controls honestly

`RLIMIT_AS` is **not enforced on Darwin**. `libc::RLIMIT_AS` is defined as the
literal same resource identifier as `libc::RLIMIT_RSS` on `target_os =
"macos"`, and the XNU kernel rejects any finite value for it with `EINVAL`:
there is no address-space rlimit on Darwin. This was discovered by this
lane's own real subprocess tests: the historical prototype's unconditional
`set_limit(libc::RLIMIT_AS, ...)` made **every** `run_candidate` call fail to
spawn on macOS, since no prior test had exercised `run_candidate` itself
(only `decide_promotion`, against hand-built records) end to end.

`set_limit_best_effort` tolerates exactly this one failure mode (`EINVAL` on
`RLIMIT_AS` specifically) as a documented platform limitation, not a
misconfiguration; every other resource limit in this function still fails
closed on any error. `host_facts()` records `memory_limit_enforced=<bool>`
(a fixed platform property, `false` on Darwin, `true` elsewhere) so evidence
never implies a control was applied when it was not.

## Library calls behind the evaluator CLI

The checked-in `provably-fast` CLI wraps the sequence below. These calls remain
documented because they define the trusted library boundary that the interface
must delegate to rather than reimplement.

### Reconstruct the baseline

```rust
let baseline_root = std::path::Path::new("/absolute/path/to/baseline-package");
provably_fast_baseline::build(baseline_root)?;   // once, to produce the package
provably_fast_baseline::replay(baseline_root)?;  // re-verify it independently
```

### Run one candidate attempt

```rust
use provably_fast_replay::{run_candidate, CampaignSigner, ExecutableStore, ExecutionLimits};
use provably_fast_candidates::CandidateKind;

let store = ExecutableStore::open(std::path::Path::new("/absolute/path/to/executables"))?;
// authorization is the evaluator-owned CampaignAuthorization pinning this
// campaign's verification key (see "Attempt attestation" below); secret_key
// is the matching Ed25519 secret, held only by the evaluator process and
// never derived from or supplied by a candidate.
let signer = CampaignSigner::new(&authorization, &secret_key)?;
let record = run_candidate(
    &store,
    std::path::Path::new("/absolute/path/to/checked-in-worker"),
    CandidateKind::Honest,
    baseline_root,
    &signer,
    /* ordinal */ 1,
    ExecutionLimits::default(),
)?;
// record.attempt.status / record.replay.status / record.replay.reason_code
// classify the outcome; a crash, timeout, or store-integrity failure is
// always AttemptStatus::InfrastructureFailed, never Rejected.
```

### Decide promotion over a completed campaign

```rust
use provably_fast_replay::{decide_promotion, PromotionContext};

// baseline: &[EvaluationRecord], candidate: &[EvaluationRecord], at least
// MIN_PROMOTION_REPETITIONS (3) attempts per side, produced by run_candidate
// against the SAME store and authorization used above. base_source is the
// evaluator's pinned trusted-base SourceIdentity for this corpus, never
// derived from a candidate's own manifest (see crates/candidates).
let context = PromotionContext {
    store: &store,
    authorization: &authorization,
    base_source: &base_source,
};
let decision = decide_promotion(&baseline, &candidate, max_spread_bps, minimum_speedup_bps, &context)?;
// decision.status is one of PROMOTED / VALID_BUT_NOT_PROMOTED / REJECTED /
// INFRASTRUCTURE_FAILED / UNSUPPORTED / STALE, each with decision.reason_code.
```

### Replay (independent re-verification)

Independent replay of a promoted result is not yet a separate entry point in
this crate: `decide_promotion` itself re-verifies every attempt's linkage
(`record_is_self_consistent`) and executable-store resolution before
producing a decision, which is the same check an external replay pass would
need to repeat against freshly reconstructed `EvaluationRecord`s. A dedicated
`replay_promotion(decision, ...)` entry point that reconstructs and re-checks
a `PromotionDecision` from only its content-addressed identities, without
requiring the original in-memory records, is tracked as follow-up work under
internal #13's CLI lane rather than added speculatively here.

## Non-claims

- No Yukon-parity or public-submission-network claim.
- No claim of isolation from arbitrary hostile native code running as the
  evaluator's own OS user (see "What this does not claim" above).
- No verified Stwo speedup claim: this crate decides promotion mechanically
  from measured attempts, but no campaign against the pinned target has been
  run and recorded as of this lane's PR.
- No claim of `RLIMIT_AS` enforcement on Darwin, recorded honestly instead;
  see "Recording supported and unsupported controls honestly" above.
- No claim that a descendant which escapes its process group is terminated,
  and no claim that such an escape is even detected. It cannot extend an
  attempt; beyond that, one that retains an output pipe is reported, and one
  that closes its pipes is invisible. A `COMPLETED` attempt therefore does
  not certify that no candidate process outlived it; see "Descendant
  containment is bounded, not guaranteed" above.
- **Attempt provenance is established (schema v5).** Every record is signed by
  the evaluator that observed it, under an Ed25519 key pinned in
  evaluator-owned campaign authorization, over domain-separated framed bytes
  binding the authorization, the canonical `RunAttempt`, the canonical
  `ReplayResult`, and the retained candidate-manifest bytes, signed
  directly, with no external pre-hash (see `docs/ATTEMPT_ATTESTATION.md`'s
  Construction section). A caller can no
  longer fabricate a self-consistent record set, reuse one honest receipt
  across a campaign, invent favourable timings, edit retained manifest bytes,
  or splice an attempt out of another campaign.

  The boundary that remains: the signature authenticates the trusted
  evaluator's *observation*, not the truth of what was observed. A signed
  `elapsed_ns` is what that evaluator measured, so if its host was contended
  the signature faithfully attests a wrong number; timing trust still rests on
  host policy and the stability gate, not on cryptography. Detecting a
  dishonest evaluator needs independent replay by another party, which a local
  pilot does not provide. Full threat model: `docs/ATTEMPT_ATTESTATION.md`.
- **The candidate manifest's declared identity is bound to what was attested
  (internal issue #15 blocker 3).** `record_is_self_consistent` decodes a record's
  retained `candidate_manifest`, when present and decodable, and requires
  `candidate_identity_from_manifest(manifest) == RunAttempt.candidate`.
  Without it, a worker invoked and attested as one candidate kind could
  instead retain another kind's self-consistent manifest and a receipt that
  genuinely verifies, and every other linkage check would still pass; see
  `crates/replay/tests/campaign_substitution.rs`'s
  `a_manifest_disagreeing_with_its_own_attested_identity_refuses_a_decision`
  for that exact scenario, constructed and refused. This was deferred, not
  merely unimplemented, until a second verifying candidate existed: with
  only `CandidateKind::Honest` reaching `VALID`, both sides of any
  promotable campaign would have had to declare the same candidate, which
  the cross-side rule (`same_candidate_on_both_sides_cannot_promote`)
  already correctly forbids, making the check unexercisable by construction.
- **The promotion path has been exercised by a campaign that could actually
  occur.** `CandidateKind::Optimized` (this PR) is a second candidate whose
  receipt genuinely verifies: it calls the identical `prove_strict` as
  `Honest`, under an unmodified profile, so it proves the same statement
  under the same security parameters; only its candidate identity differs.
  `crates/replay/tests/reachable_candidate_promotion.rs` builds both sides
  as real, statically linked worker binaries, runs each under a real `runc`
  container (`Boundary::SwarmContained`), and reaches `PROMOTED` through the
  genuine `decide_promotion` call, not a hand-assembled record. This is
  pipeline evidence, not the pre-registered, published campaign result Lane
  3 (internal issue #13) requires for a public speedup claim; see the "No verified
  Stwo speedup claim" bullet above, which that distinction leaves intact.
- **A retained manifest's declared base is bound to the campaign's actual
  trusted base, not merely internally self-consistent with itself (Lane 2
  CLI review).** `record_is_self_consistent` calls the identity-only
  `verify_retained_manifest_identity(manifest, context.base_source)`. It
  deliberately does not apply the full edit-surface acceptance policy: a
  signed relation-drift rejection is genuine retained evidence even though
  the candidate itself is invalid. Without the identity-only base check,
  a manifest could name a fabricated `base_source` and, provided the rest of
  a submitted record set was self-consistent with that fabrication, pass
  every other check, including the identity-binding one above (which only
  confirms a manifest agrees with what was attested, never that the
  attestation was produced against the real trusted base). See
  `crates/replay/tests/campaign_substitution.rs`'s
  `a_manifest_naming_a_different_trusted_base_refuses_a_decision`. This
  matters specifically because `decide_promotion` must not depend on having
  produced its own `base_source`: a CLI caller reconstructing a
  `PromotionContext` from stored artifacts must derive it independently
  (`load_baseline_source`, new in this PR, the one public way to obtain it
  outside this crate) rather than from a submitted record's own manifest,
  which would let that manifest certify itself.
- **Single-record verification is public, and shares `decide_promotion`'s
  per-record boundary by construction (Lane 2 PR 2 pre-work, internal issue #30).**
  `verify_retained_record(context, record)` is a thin public delegation to
  the same private check `decide_promotion` applies to every record it
  consumes; it adds no verification logic of its own, so the two boundaries
  cannot drift (pinned by the two boundary-parity tests in
  `campaign_substitution.rs`). Its result is three-way and callers must
  preserve the distinction: `Ok(RecordVerification::Verified)`,
  `Ok(RecordVerification::Refuted)` (a verdict about the evidence), `Err`
  no verdict reached (an infrastructure failure while checking, including
  an executable store that could not be *read*, which is classified apart
  from an object the store is missing or retains tampered: the former is
  `Err`, the latter refutes; see
  `executable_resolution_refutes_the_record`). What it does **not** claim:
  everything
  cross-record (ordinal canonicality, per-side identity and executable
  constancy, equal repetition counts, stability, thresholds) remains
  `decide_promotion`'s alone, and the receipt-interchangeability limitation
  above applies to it unchanged. Callers must supply `context.base_source`
  via `load_baseline_source`, never from the record's own manifest (see the
  bullet above).
- **Matched timing evidence is constructed at the CLI ledger boundary, not
  from caller-provided record slices.** The CLI derives both sides from signed
  reservation finalizations, re-verifies every retained record, and checks
  shared experiment identities before exposing elapsed times through an opaque
  type. `decide_promotion` remains the only promotion boundary.

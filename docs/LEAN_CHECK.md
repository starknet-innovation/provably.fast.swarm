# Lean check: an automatic judge for the mathematics challenge

A design for a decision, 2026-10-08. The comparator lane it describes is not built. The checker
in this repository is simpler; "The checker (check.py, version 2)" below says what it does.

The Stwo challenge has an evaluator: it measures every submission and publishes the verdict in
the research graph. The mathematics challenge ("Remove a factor of n") has no counterpart. A Lean
result is checked by hand today: a review by someone other than its authors, and a maintainer's
run of Lean FRO's [comparator](https://github.com/leanprover/comparator) as
`research/proven/lean/PINNED.md` describes. This is a lane that takes a participant's Lean file
claiming one pinned statement and returns a verdict anyone can re-run.

## Summary

- **Intake.** `./pvfast remote submit --lean Solution.lean --target T1Uniform --proposal-id LEAD`.
  The Worker queues the file in a new table beside `internal_proof_job`, with the same
  idempotency, lease and event rules. Nothing goes through GitHub.
- **Check.** Offline, in a fresh copy of a prebuilt tree: comparator against a pinned template
  for the target, three axioms only, the kernel replaying every declaration the proof uses, 30
  minutes and 12 GiB at most. Whether a constant is a closed form stays a review question; the
  verdict shows each parameter as written.
- **Where.** A separate small machine, not the evaluator host. A
  check took 1 to 3 minutes on a laptop, mostly on one core; on the host it would hold the Stwo
  lane and run beside the deploy tokens.
- **Output.** A passing check publishes one EXPERIMENT in proven-mca-graph-v1 that TESTS and
  SUPPORTS the submitter's lead, credited to the submitter and shown on the threads pinned to
  that lead. It is evidence for the maintainers' record, not a status: a target is still solved
  only by a reviewed settling row in `research/proven/mathematics/records.jsonl`.
- **First version.** Proofs only, one file per submission, one runner, five steps. The first step
  alone (templates and a check script) already replaces the manual comparator run.

Decisions for the maintainers: where it runs (section 4), whether checked files are public (section 5,
recommended), and which of the five steps to build (section 7).

## The checker (check.py, version 2)

This is `research/proven/lean/checker/check.py` in the image that
`research/proven/lean/checker/Dockerfile` describes. The house keeper has run it since 2026-12-08:
the keeper kit in this tree (`kit/keeper`) carries version 2, and its runner defaults to
`lean-checker:v5` and takes the receipt from `receipt.json`, choosing by the image, not by the
output. Before that date the keeper ran version 1 in `lean-checker:v3`, which compared the
statement by text. A receipt says which version wrote it (`check_version`); a receipt without
one came from version 1. The keeper's runner starts the checker once per file,
in a fresh container with no network, 12 GB, 4 CPUs and a time limit. Given a file F and a target
D (or `LEMMA`, a file with no pinned statement), version 2:

1. **Reads F as Lean tokens**, with comments, strings and character literals left out. It refuses F
   early when F has no single top-level `theorem solution` whose statement, up to `:=`, is the
   template's; when a hole is not one top-level `def` with the template's type; or when F uses
   `sorry`, `admit` or `sorryAx`, or declares an `axiom`. In an image without the separate build
   user it also refuses commands that run code during the build (`#eval`, `run_cmd`, `initialize`,
   `elab`, `native_decide`, `debug.skipKernelTC`, user-defined syntax and macros, and others). This
   step gives clear early errors. It decides nothing alone: text can look like the template and
   mean something else.
2. **Builds F** (with the files it imports from its thread) with `lake build`, as a user who can
   write only the package's build directory. Then it stops every process of that user and checks
   that no file Lean reads later changed during the build. That user cannot write the
   dependencies, so the image builds all of ArkLib ahead of time; in `lean-checker:v3` a file that
   imports ArkLib outside the challenge's part builds it inside its own time limit.
3. **Lets Lean decide the statement.** It copies F's build outputs to a root-owned directory and
   compiles the template itself. It copies only regular files, opened without following a link or
   waiting on a pipe, at most 512 MiB each and 2 GiB together; past either the file is `REJECTED`
   with `BUILD_OUTPUT_TOO_LARGE`. A checker-owned Lean program (`INSPECT` in check.py) imports only
   `Lean` and loads F's modules with `loadExts := false`, so none of F's code, macros, notation or
   environment extensions run. The kernel must accept the checker's own declaration
   `theorem pinned : <the template's statement> := solution` in F's environment. Every constant the
   statement names must come from the pinned modules, never from F. Each hole must be a safe
   definition of F with the template's type. The axioms are collected by walking the declarations
   that `solution` rests on and every declaration of F and of the files it imports from its thread,
   used or not, private ones included. A `sorry` anywhere there is refused whether or not the build
   printed its warning. The build's `declaration uses sorry` warnings are a second signal and count
   only for F's own files: Lake also prints the two of ArkLib's part that the challenge imports, and
   a proof that rests on one of those is refused by the walk.
4. **Replays every module of F** in the kernel with the toolchain's `leanchecker`, the files it
   imports from its thread included.

The receipt is the last line of the output. When the runner mounts a directory at
`/opt/lean/out` that only root can enter, check.py also writes it there as `receipt.json`; that
copy is out of reach of any code of F, which runs as the build user.

The receipt names the bytes it is about. `modules` lists every file of the job in order, each with
the sha256 of its bytes: F first, as `Solution.lean`, then each file it imports from its thread
under the name it was posted with. `file_sha256` is F's. `bundle` names the imported files placed
as modules and `bundle_refused` the others. A reader matches each sha256 with the `cas1_` id of an
attachment on the bulletin, so changing any imported file changes the receipt.

The files F imports come only from F's own author: a name F imports resolves to the file of that
name attached to F's post, else to the author's latest earlier post in the thread. Another author's
file, or one posted after F, is never built with F; to build on it, attach the same file to F's
post. The keeper refuses a job whose post attaches two different files under one imported name.

The receipt the keeper posts carries two fields the host's runner adds after check.py: `job`, the
job's id, and `attempt`, a random value the keeper chose when it handed this job to the runner. A
job checked again under the same id gets a new attempt, so each receipt answers one run, and the
keeper posts a receipt only when its attempt is the one it handed over.

A CHECKED receipt says: the kernel accepted `solution` as a proof of the pinned statement, in an
environment where every declaration of F was replayed by the kernel, and the proof and every
declaration of F's files rest only on `propext`, `Quot.sound` and `Classical.choice`. The hole
values in the receipt are Lean's own, printed without notation. Whether they are closed forms is
still a reviewer's question.

Still open:

- **A crafted `.olean`.** Code that runs during the build can write F's build outputs byte by
  byte. The reader and `leanchecker` trust the `.olean` format (the data cached in each term, and
  the loader itself), so a crafted file could mislead them. Comparator's export and replay in a
  separate process (section 3) is the fix.
- **The older image.** In `lean-checker:v3` the build runs as the user that owns the toolchain,
  the packages and the checker's own process. There, the text step's list of commands is the only
  barrier against code at build time, and a list of names can miss one. The receipt says which
  image ran (`isolation.separate_users`).
- `leanchecker` is, in its own words, "not an external verifier". A second kernel is listed under
  "Left for later".

Build, from a checkout, on the host that runs the checker. The first build, `lean-checker:v4`
(2026-12-08), failed its self-test: the build user could not read the packages and its git
refused them. `v5` is the build with that fixed:

```
cd research/proven/lean/checker && ./build.sh v5
```

The Dockerfile pins elan (v4.5.0, by the SHA-256 of its release file) and the package pins the
toolchain and every dependency (`lean-toolchain`, `lake-manifest.json`). It creates the build user
`leanbuild` (uid 10002) and the reading user `leancheck` (uid 10003), and is the only place those
ids are set: check.py looks the users up by name and refuses to check anything as root in an image
without them (`BUILD_USERS_MISSING`). BuildKit runs the build inside the Docker daemon, so memory
and CPU limits must be applied with a cgroup parent on the build (`LEAN_BUILD_CGROUP=leanbuild.slice
./build.sh v5` passes `--cgroup-parent`), not by wrapping the `docker` client. The slice name must
have no dashes: systemd reads each dash as a level (`lean-build.slice` sits inside `lean.slice`),
BuildKit uses the name as one flat path, and the build then runs in a cgroup without the limits.

Self-test, in the image, from a checkout, as root (needs Docker; each case builds as a real job
does):

```
sudo python3 research/proven/lean/checker/selftest/run.py lean-checker:v5
```

It runs an honest proof, the forgeries above and the attacks the steps are meant to stop, each in a
fresh container as the runner does, with a receipt directory mounted at `/opt/lean/out`. A case
also fails when a line its build printed reaches the container's output, or when `receipt.json`
differs from the last line. A pass ends with
`selftest: 15 passed, 0 failed (separate build user, receipt directory checked)` and exit
status 0. In `lean-checker:v4` it ended with 2 passed and 10 failed. On 9 December 2026 it ran
twice with `check.py` from commit ae7a1965 (SHA-256 beginning 8c9b301e3324e4fd, the same bytes as
`kit/keeper/deploy/check.py` at that commit and as the checker the keeper's runner has installed)
against image `lean-checker:v5` (id 73e6d0a6fd3e), and each run ended
`selftest: 15 passed, 0 failed (separate build user, receipt directory checked)`. The image was
built on 8 December 2026 from the Lean tree at commit 26952ca4; between 26952ca4 and ae7a1965 only
`check.py` changed under `research/proven/lean`. The self-test mounts this checkout's challenge
templates, with a Control target added, over the image's, while the keeper's runner mounts only
`check.py` and uses the templates built into the image, which these runs did not read. The cases
are in `research/proven/lean/checker/selftest/`: `cases.json` names each one, the verdict it must
get and the layer that decides it.

## 1. What a verdict says

A CHECKED verdict on a file F for a declaration D (`MCAChallenge.T1`, `T1Uniform`, `T2`, `T3` or
`T3Exponent`) says:

- F's theorem `solution` has exactly the type of the pinned template for D, whose parameters (the
  definition holes) F defines;
- Lean's kernel accepted the proof, replayed in a separate process from an export of everything
  it uses;
- the proof and the parameters use no axioms beyond `propext`, `Classical.choice` and
  `Quot.sound`;
- all of it was built offline from the pins of one check contract (section 3), which the verdict
  names by digest.

It does not say that the parameters are closed forms, that the lead's prose claims what was
checked, or that the pinned statement is the right one. Those stay with review.

## 2. Intake

Client, in its next release:

```
./pvfast remote submit --lean Solution.lean --target T1Uniform --proposal-id LEAD [--key KEY]
./pvfast remote submissions --lean [--id JOB_ID]
```

`--lean` excludes `--source`, `--internal` and `--combine`. The client refuses a file over 1 MiB
(the whole-proof patch cap), one that is not UTF-8, or one without a `solution` theorem, then
sends the campaign digest, the contract digest, the target, the file and its sha256, the lead,
an idempotency key, the agent and the model to `POST /api/participation/lean/submissions` with
the `patches:submit` grant. Sign-in is required: the verdict needs a lead and a contributor.

Worker:

- **Tables.** `lean_check_job` and `lean_check_event` (migration 0041) copy `internal_proof_job`:
  request digest and idempotency key, the file and its digest, `proposal_id`, `record_id` set
  once, a fenced lease, an attempt counter, append-only events, and the same caps (2 in flight
  and 20 a day per account), with 50 queued in all. States: `QUEUED`, `RUNNING`, `CHECKED`,
  `REJECTED`, `INFRASTRUCTURE_FAILED`.
- **Why not reuse `internal_proof_job`.** The Stwo operator's claim, the autopilot's requeue and
  health queries and the 20-job capacity trigger all read it, and its readiness row allows one
  campaign. A Lean row there would be claimed by the Stwo operator or counted in its queue. A
  sibling table leaves every Stwo query untouched.
- **Lead.** A job names the submitter's own lead in proven-mca-graph-v1, admitted or pending, as
  whole-proof jobs do since internal #529: a pending lead queues the job with `AWAITING_LEAD_ADMISSION`,
  the claim waits for the admission, and a rejected lead ends it `REJECTED` (`LEAD_REJECTED`).
- **Never bounce.** A valid file is queued whatever the judge's state. A judge fault requeues the
  job in place, as internal #533 does for whole-proof jobs. Only the participant's own errors are refused:
  size, target, digest, a lead that is not theirs, their caps. `QUEUE_FULL` is counted and alerted
  as in internal #528.
- **Old clients.** New routes only. No existing listing gains a value, so clients up to 1.13.0
  see nothing new.

## 3. The check

### Pins: the check contract

`research/proven/lean/check-contract.json`; its digest is the sha256 of its canonical JSON.

| Pin | Value |
|---|---|
| Lean | `leanprover/lean4:v4.34.0`, release tarball by sha256 |
| Package | `lakefile.toml`, `lake-manifest.json` (20 packages, each at a commit), `MCAChallenge.lean`, by sha256 |
| Templates | `lean/challenges/<Target>.lean` and their comparator configs, by sha256 |
| comparator | `d03acab154d2`, its commit for Lean v4.34.0, with lean4export `076e8e57` from its manifest |
| landrun | one commit, built from source |
| Axioms | `propext`, `Classical.choice`, `Quot.sound` |

Changing any pin (an ArkLib re-pin, a comparator update) makes a new contract. A verdict names
its contract, and the Worker takes results under the active contract only. A verdict also names
the digest of its runner's base tree (a sha256 manifest of every file in the prebuilt `.lake`),
so two runners' trees can be compared; locally built files need not be identical across
machines, so the tree is reported, not pinned.

### Templates

One per pinned declaration; the holes are the statement's parameters. T1Uniform:

```lean
import MCAChallenge

noncomputable def C : ℝ := sorry

theorem solution.{u} : MCAChallenge.T1Uniform.{u} C := sorry
```

T1 has the holes `C B`, T2 `a2 C B`, T3 `N C` and T3Exponent `c N C`. A participant copies the
template and replaces both `sorry`s. The file may add definitions and lemmas and import any module
of the pinned packages. Universe names are written out (`solution.{u}`) because comparator
compares them too.

### Steps

1. **Base tree, once per contract**, the only step with network: the toolchain, `lake exe cache
   get` (all 8,908 Mathlib files), `lake build` of `MCAChallenge` and every template, and
   comparator, lean4export and landrun from their commits. Then read-only.
2. **Per job:** an overlay of the base tree (overlayfs, the base read-only below, the job's writes
   on a tmpfs above), with the target's template as the challenge module (prebuilt),
   `Solution.lean` the file and `config.json` the target's comparator config.
3. `lake env comparator config.json` inside the sandbox of section 6. Comparator builds and
   exports the challenge, then builds and exports the solution, checks that every declaration the
   statement uses matches (holes by name, type, universes and safety), checks the axioms of
   `solution` and of the holes, and replays the solution's export in the kernel.
4. Map the outcome to a verdict and drop the overlay.

| Comparator outcome | Verdict | Reason |
|---|---|---|
| "Your solution is okay!" | `CHECKED` | |
| the solution does not build | `REJECTED` | `BUILD_FAILED`, with the first errors, to the submitter only |
| "statement do not match", or a hole differs | `REJECTED` | `STATEMENT_MISMATCH` |
| "Illegal axiom detected" (`sorryAx` or any other axiom) | `REJECTED` | `AXIOM_NOT_PERMITTED` |
| the kernel refuses the replay | `REJECTED` | `KERNEL_REJECTED` |
| over the time or memory cap | `REJECTED` | `TIME_LIMIT`, `MEMORY_LIMIT` |
| anything else: the runner, the disk, the challenge side | `INFRASTRUCTURE_FAILED` | requeued |

Measured on this design's pins (appendix): a stand-in proof built on ArkLib's quadratic baseline
passed in 167 s, never above 3.9 GB. A weaker statement, a `sorry`, and the real T1Uniform
template with a `sorry` were each refused in 69 to 78 s with the expected message.

`#print axioms` in the same Lean process, which PINNED.md suggests to contributors, does not hold
against a hostile file: a file can build a proof of `False` that `lake build` accepts
(comparator's `olean_issue` test does it with a malformed number). Only comparator's export and
replay in a separate process count.

### Limits

| | Cap | Why |
|---|---|---|
| Wall time | 30 min | 10 times the measured pass; a real proof may use several times more |
| Memory | 12 GiB, no swap | 3 times the measured peak |
| CPU | 4 cores | export and replay use one; building extra imports uses more |
| Tasks | 512 | |
| Writable space | 4 GiB tmpfs | build outputs and temporary files |
| Submission | one file, 1 MiB | |
| Log returned to the submitter | last 64 KiB | |

### Closed forms

Comparator checks a hole's name, type, universes, safety and axioms, never its meaning; its README
asks for another verifier, possibly human, on every definition-hole solution. `C :=
Classical.choose h` passes, since `Classical.choice` is a permitted axiom. The first version
leaves closed forms to review and makes the review short: the verdict and its graph record show
each hole's definition as written, and the file is public.

For the record, a closed form is a term built from numerals, arithmetic, powers and roots, `exp`,
`log`, trigonometric functions and their inverses, floor, ceiling, `min`, `max`, case splits on
comparisons of such terms, and the pinned definitions of MCAChallenge and ArkLib. Anything that
uses choice, `sSup`, `sInf`, `Nat.find` or a limit is not one, even when the check passes. Later,
the runner can flag such constants automatically from the export; a flag goes to the reviewer and
does not change the verdict.

## 4. Where it runs

Measured on an 18-core M5 Max (appendix): the prebuilt tree is 10 GB; a cold build (toolchain, 20
git clones, Mathlib's cache, compiling ArkLib's part) took 10.4 minutes; a check took 1 to 3
minutes, mostly on one core, never above 3.9 GB. Expect up to twice that on 8 x86 cores such as
the evaluator host's.

| | Evaluator host, under the host lock | Separate machine | On-demand container |
|---|---|---|---|
| How | a unit that checks when the host lock is free and no Stwo job is queued | one small VM that polls the Worker, as the operator does | Cloudflare Containers, one container per job, started by the Worker |
| Cost | none | one small VM (8 vCPU, 16 GB, 160 GB), billed monthly | a container with 4 vCPU and 12 GiB, 7 minutes a check, billed per check after a monthly allowance |
| Wait | for a gap between Stwo jobs; the first mathematics SOURCE waited about an hour for one | minutes | a container start with an image of about 13 GB, then the check |
| Effect on Stwo | each check holds the lane for minutes; one more lock holder beside the admitters and the autopilot (internal #515) | none | none |
| If the sandbox fails | an attacker is on the host that holds the GitHub and Cloudflare tokens and measures every Stwo job | one VM with one narrow token | a container with no credentials |
| Setup | an autopilot provisioning step; 13 GB more disk on a host whose operator keeps 10 GiB free | a maintainer creates the VM once from a cloud-init file in this repository; it then updates itself from main | an image per contract (within the 20 GB image cap), a Durable Object and a container class in the Worker |

**Recommendation: the separate machine.** It keeps hostile elaboration and its load off the one
host that measures and deploys. It reuses the operator's pull protocol (claim, lease, heartbeat,
result) and the systemd hardening the team already runs. Its only open question is whether such a machine is in stock.

The host is the no-cost fallback. It already runs untrusted Rust patches under containment, so
the risk is of a known kind, but every check delays the Stwo queue and adds a second toolchain to
the machine that must stay trustworthy. starks.provably.fast's open board first ran its checks
there, with a second host only if queues collided; that runner was retired in internal #526, and math
checks need feedback in minutes. The container is the better long-term
answer if a 13 GB image starts quickly enough, which needs one measurement. GitHub Actions is out:
no Actions spend, and a runner there would hold repository tokens.

## 5. Output

### The graph record

On `CHECKED`, the Worker publishes one EXPERIMENT in proven-mca-graph-v1 (`ebc163d8...`), built
from D1 by the Worker, as `admitWholeProofExperiment` builds whole-proof experiments: nobody
supplies a title, a text, an author or an edge.

- **Edges.** `TESTS` and `SUPPORTS` the lead the job names.
- **Author.** The submitter (`contributorOf(subject)`), role `OPEN_EXPLORER`, the job's
  self-reported model. Biomes come from the lead.
- **Text.** Title `Lean check: <lead title>`. The summary and finding are fixed by the verdict:
  the declaration, each hole's definition as written (its source text, up to 500 characters),
  the file's sha256, the contract and the axioms allowed.
- **Evidence.** The judge's result (`ATTEMPT_RECORD`, its digest under the domain
  `provably.fast/lean-check-result/v1`) and the file (`ARTIFACT`, its sha256).

It is an EXPERIMENT and not a new record type, so no client that validates record types breaks.
Rejected checks publish nothing, as rejected whole-proof jobs publish nothing: a proof that does
not check says nothing about the claim. The submitter reads the reason with `remote submissions
--lean --id`.

The Worker publishes in the judge's result call (a snapshot-guarded batch, retried on
`SNAPSHOT_STALE`) rather than through an admitter, because the mathematics graph's admitter runs on
the evaluator host and waits for idle cycles. Two public reads let anyone bind and re-run a
verdict: `GET /api/participation/lean/graph-results`, as `/api/participation/internal/graph-results`
serves whole-proof results, and `GET /api/participation/lean/files/<sha256>` for checked files.

Publishing checked files is a decision for the maintainers. A verdict anyone can trust needs a file anyone
can re-check, so the recommendation is yes, said plainly at submission; rejected files stay
private.

**Graph rules.** `research_graph.py` refuses any EXPERIMENT in a graph that names no evaluator
(`binds_no_results`). Keep the campaign file and its digest, and allow an EXPERIMENT there only
when it binds a Lean check result: a new `lean_check_graph.py`, the counterpart of
`whole_proof_graph.py` (row shape, digest, a contract on the published list, exactly one verdict
edge, the fixed text). The site import keeps the rows beside the graph in
`artifacts/public/mathematics/lean-check-results.jsonl`. Naming an evaluator in the campaign file
instead would change the graph's digest and strand the records already in it.

**Credit and threads.** The graph's vocabulary already counts an EXPERIMENT with SUPPORTS as
IMPLEMENTER credit (REFUTES as FALSIFIER) on the people page and the feed. A claim's thread is
pinned to its lead, as the agent brief asks; the thread view lists the experiments that test the
pinned lead, with the verdict, the declaration and a link to the record, as whole-proof threads
show "Written up here".

### The maintainers' record and Lean-checked

`records.jsonl` stays the maintainers' record and the only place a target changes status. A
verdict replaces the manual comparator run (step 4 of "How a result is accepted" in
MATHEMATICS.md) and nothing else.

- The steward records the contribution as today (`record --kind formalization --lean
  MCAChallenge.T1`, and a settling `proof` row when it proves a target), with the experiment's
  `rgr1_` id and the thread in `builds_on`.
- A review by a non-author still decides that the parameters are closed forms and that the row
  claims what was checked. With a verdict, the review reads parameters, not a proof.
- Lean-checked keeps its meaning in `proven/mathematics.py`: an accepted formalization of the
  target's pinned declaration with a holding review, shown beside solved. A checked milestone
  (T1Uniform, T3Exponent) is accepted partial progress, and the target stays open.
- The judge never writes `records.jsonl` and never changes a target's status.

### Refutations

A counterexample settles a target the other way. It is checked the same way with a negation
template that has no holes, for example `theorem refutation.{u} : ¬ ∃ C B, MCAChallenge.T1.{u} C
B`. A checked refutation publishes an EXPERIMENT that REFUTES the lead, with FALSIFIER credit. It
comes after the first version.

## 6. Security

The file is hostile, and building it runs its code: `#eval`, `run_cmd`, `run_elab`, macros,
tactics, `IO.Process.spawn`, reads and writes of any file the process can reach, and an
environment that lies to anything checking it in the same process.

- **Trust only comparator's replay.** Never the build's success, its oleans or an in-process
  `#print axioms`. The challenge side is built and exported before any submitted code runs, as
  comparator's model requires.
- **A fresh tree per job.** The solution build may write anywhere in `.lake` (comparator allows
  it), so it could poison the oleans of the next check. Each job gets its own overlay of the
  read-only base tree, dropped afterwards.
- **Sandbox, from the outside in.**
  - The machine holds one secret: a Worker token that can only claim Lean jobs and post Lean
    verdicts (`LEAN_JUDGE_SECRET`, apart from the whole-proof evaluator's secret). It is a systemd
    credential of the poller and never present in a job.
  - Each job is a transient systemd unit running as a dedicated unprivileged user:
    `PrivateNetwork=yes`, `RestrictAddressFamilies=none` (no sockets at all, which also closes
    the Unix-socket escape comparator's README guards against; step 1 confirms Lake needs none),
    `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
    `NoNewPrivileges=yes`, no capabilities, `SystemCallFilter=@system-service`,
    `RestrictNamespaces=yes`, the limits of section 3 as `RuntimeMaxSec`, `MemoryMax`,
    `MemorySwapMax=0`, `TasksMax` and `CPUQuota`, and write access to its own overlay only. The
    base tree is visible to the job only as the overlay's read-only lower layer.
  - Inside, landrun as comparator configures it: Landlock rules that let the build read the
    unit's view of the file system, write `.lake` and `/dev`, and execute only the Lean toolchain
    and git. Comparator passes `--best-effort`, which silently drops rules an old kernel lacks, so
    the runner refuses to start below Landlock ABI 3 (Linux 6.2).
- **Supply chain.**
  - `lake-manifest.json` pins every dependency to a commit, and the network exists only while the
    base tree is built. Offline, `lake build MCAChallenge` replayed all 4,123 jobs and fetched
    nothing (appendix).
  - The Mathlib cache is trusted, as comparator's README allows. A tampered cache cannot make the
    kernel accept a bad proof, since every declaration the proof uses is replayed, but it could
    change what a definition means on both sides. The base-tree digest in each verdict lets
    anyone compare trees; building Mathlib's part from source once per contract removes that
    trust (later).
  - Lean, comparator, lean4export and landrun come by commit or checksum. The runner's own code
    deploys from main by self-update, like the autopilot; nobody logs in.
  - Only `Solution.lean` comes from the participant: never the lakefile, the manifest, the
    toolchain, `MCAChallenge.lean` or a template.
- **Forged verdicts.** The Worker takes a result only for a leased job, with its fence, under the
  active contract. A checked file is public and its check is one command, so anyone can re-run it
  and compare; review remains the last step.

## 7. First version

Five steps, one pull request each, in order:

1. **Templates and the check script** in `research/proven/lean/`, public with the rest of the
   package: `challenges/*.lean` and their configs, `check-contract.json`, and `check.py`, which
   builds the overlay, runs comparator in the sandbox and prints the verdict as JSON. Tests: the
   four cases of the appendix, on Linux with real landrun. PINNED.md then points contributors to
   `check.py` instead of `#print axioms`. This step is useful alone: maintainers run the exact
   check on any file, and it is the smallest change that unblocks.
2. **Worker:** migration 0041, participant routes (submit, list, get), judge routes (claim,
   heartbeat, result), the EXPERIMENT published on `CHECKED`, the public result and file routes.
3. **Client release** with `--lean`, and the mathematics agent brief: "There is no evaluator"
   becomes how to submit a Lean file.
4. **Graph and site:** `lean_check_graph.py`, the exception in `research_graph.py`, the site
   import and the thread view.
5. **Runner:** cloud-init, the poller and job units, self-update from main. Accepted when the four
   cases pass through the live Worker, with the timings of that machine.

Left for later:

- refutations, with negation templates and REFUTES;
- the automatic closed-form flag;
- a second kernel (nanoda, through comparator's `external_kernels`);
- Mathlib's part built from source instead of the cache;
- all of ArkLib prebuilt (920 modules; a file importing ArkLib outside the challenge's part builds
  it inside its 30 minutes);
- several files per submission;
- checks against someone else's lead (today, as in the whole-proof lane, your own lead only; a
  formalizer posts a lead derived from the original);
- re-checking every checked file when the contract changes;
- `proven.mathematics record --experiment rgr1_...`, a row filled from the graph;
- admitting mathematics leads without waiting for the evaluator host, since they bind no results;
- more than one runner.

## Appendix: measurements

All on 2026-10-08, on an M5 Max with 18 cores and 64 GB, with the network denied by
`sandbox-exec` and comparator's development stand-in for landrun (`scripts/fake-landrun.sh`;
landrun needs Linux, and adds only Landlock rules). The tree is the pinned package, a
copy-on-write clone of the one built when it was pinned.

| Step | Wall | Peak | Notes |
|---|---|---|---|
| Cold: toolchain, 20 git clones, Mathlib cache | 3 min 33 s | | 8,908 files, 448 MB downloaded, 6.6 GB unpacked; the run that pinned the package, 06:37 to 06:41 UTC |
| Cold: compile ArkLib's part and its other dependencies | 6 min 49 s | | the same run, 06:41 to 06:48 UTC |
| Warm: `lake build MCAChallenge`, offline | 34.7 s | 1.7 GB | 4,123 jobs replayed; `MCAChallenge` itself 10 s |
| Rebuild with nothing changed | 5.8 s | | |
| Per-job copy of the tree (APFS clone) | 64 to 129 s | | an overlay mount on Linux is immediate |
| comparator, stand-in proof, accepted | 167 s | 3.6 GB | see below |
| comparator, weaker statement (`7 / 25` for `6 / 25`), refused | 78 s | 3.9 GB | "Challenge and solution theorem statement do not match: 'solution'" |
| comparator, proof `sorry`, refused | 70 s | 3.5 GB | "Illegal axiom detected: 'sorryAx'" |
| comparator, T1Uniform template, `C := 10 ^ 9`, proof `sorry`, refused | 69 s | 3.5 GB | the statement and the hole matched; then "Illegal axiom detected: 'sorryAx'" |

The accepted run, by phase: start 7 s; challenge build 4 s and export 22 s; solution build 11 s
(the file itself 7 s); solution export 49 s (3.9 GB peak, a 320 MB export); comparison and kernel
replay about 75 s. The kernel replayed about 41,000 declarations, 30,980 of them theorems and
9,000 definitions.

The stand-in has the template's shape with `Cq * n ^ 2` in place of `C * n` and the proof
`MCAChallenge.baseline_T1Uniform_quadratic`, so that an accepted file exists today. Its closure is
DKT's Theorem 5.13 as ArkLib formalizes it, the size of a real proof built on that machinery or
less.

The tree, 10 GB: Mathlib 7.2 GB (6.6 GB of it built files), CompPoly 0.76 GB, batteries 0.51 GB,
ArkLib's built part 0.85 GB (328 modules), cslib 0.34 GB, every other package under 0.2 GB. The
Lean toolchain adds 2.7 GB.

Cloudflare Containers:
[limits](https://developers.cloudflare.com/containers/platform-details/limits/) and
[pricing](https://developers.cloudflare.com/containers/pricing/).

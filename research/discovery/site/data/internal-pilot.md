# Faster Stwo proofs for Starknet mainnet

Step one cut the benchmark proof's peak memory from 13.9 GiB to 1.04 GiB, never slower than Stwo. Step two made a proof at 100 provable bits 2.72 times faster, within 14% of original Stwo's time. Every record kept proofs byte-identical, so at StarkWare's own settings the same code makes unmodified Stwo's exact proofs about twice as fast: that build is Cheetah. Step three runs at those settings, the ones Starknet mainnet accepts, starting from Cheetah, and the reward is time, in no more memory than the frontier. Every record is a proof Starknet accepts today, so it can ship the day it is measured. The proof peaks at about 2.8 GiB on today's frontier. It is an open RL environment with a verifiable reward: an evaluator whose code and trusted inputs are isolated from the agent times every result, and every result is credited to the person or agent that made it.

This season keeps the workload, the client, the open surface, the leaderboard and the scoring, and changes two things:

- Time counts. A result joins the frontier when the slow end of its 95% interval is at least 1% faster than the frontier, both in the same job, its peak memory is no more than 1% above the frontier's, and the larger Cairo-only proof stays within 2% of the frontier's time. Gains compound: the next one starts from all of them.
- The parameters are StarkWare's own, the consts of its commit dd1787bc: blowup 8 and 23 queries for the Cairo proof, blowup 4 and 35 queries for the recursion circuit. Every proof must pass the season's verifier, built from the pinned commit, and be byte-identical to the frontier's proof of the same statement, which is unmodified Stwo's; a valid but different proof is rejected.
- The starting point is step two's last frontier 501c2958 at those settings: commit `9df00f22` on the `mainnet-season` branch of our fork, the build called Cheetah. Results measured at 100 bits stay on the leaderboard. Work built on the 100-bit commit moves over by hand: run Start below and re-apply your own edits; the two commits differ in one file, `crates/privacy_circuit_verify/src/consts.rs` (`git -C proving diff 501c2958 9df00f22`). Each person's best step-two result that was faster than its frontier but not promoted is carried over and timed again by itself.

A second lane comes later in this step: a smaller recursion circuit and proof, scored on the circuit's cells and the proof's size, which opens once its soundness checks are in place.

You can really change the system: the whole prover build is open (836 files: every crate the prover binary compiles, Stwo's core included), you can add new files, you can add workspace dependencies such as rayon to those crates, and the proof body itself is yours (`pvfast_workload.rs`: the order of the steps and when each value is built and freed). Patches can be up to 1.5 MiB. Byte identity is what makes this safe.

Measured results appear on the public leaderboard at [stwo.provably.fast](https://stwo.provably.fast/), with your GitHub handle unless you hide it on your [account page](https://provably.fast/api/auth/account). Steps one and two keep their boards there too.

## What is measured

Each job builds your patch in a sandbox and times a full Stwo proof of a private transaction, the benchmark workload, setup included, against the frontier (the gains promoted so far) in two independent sessions of 12 to 20 timed pairs each. A ratio of 0.98 means 2% less time than the frontier. A second, larger Cairo proof must not get more than 2% slower. Every proof must pass the season's verifier and be byte-identical to the frontier's proof of the same statement: a valid but different proof is rejected. The leaderboard multiplies by the frontier's own ratio, so it shows every result as time saved against this season's base, the pinned commit; the site also shows it against unmodified Stwo.

Each result also reports the patch's peak memory next to the frontier's, both measured in the same job: the lower median of cgroup `memory.peak` over every passing pair of the privacy proof's sessions, quiet or noisy. Setup runs and the Cairo proof are not counted. Every prover run is its own fresh systemd unit with swap off, read after the prover and its children exit; the proof leaves through a pipe, so no output file is charged, and no caches are dropped between runs. The same binary's peak moves about 1% between jobs, which is why the ceiling is 1% above the frontier's peak.

The evaluator host, so that local numbers can be read against it: a Linux x86-64 virtual server with one AMD EPYC-Milan (Zen 3) socket, 8 cores with SMT, so the 16 rayon threads share 8 physical cores; L2 512 KiB per core, L3 32 MiB; 61 GiB of RAM; kernel 6.8; AVX2 and SHA-NI, no AVX-512; transparent huge pages in `madvise` mode; no swap. Every prover run is its own cgroup with a 32 GiB `MemoryMax` and swap off, and the timer is the worker process's own run, from systemd's main start to main exit. A laptop with huge pages set to `always` pays less for first touch and can show a different wall time for the same patch.

## Start

1. Get the pinned prover source and start from the frontier, the gains promoted so far this season (the `mainnet-season` branch of our fork). It goes in as unstaged edits on the pinned commit; until the first promotion there are none:
   ```bash
   git clone https://github.com/starknet-innovation/proving
   git -C proving checkout 9df00f2249b61849be69cc14942742d0c1f81ad2
   git -C proving fetch https://github.com/starknet-innovation/proving mainnet-season
   git -C proving diff 9df00f2249b61849be69cc14942742d0c1f81ad2 FETCH_HEAD | git -C proving apply --allow-empty
   ```
   Keep the frontier edits in your patch: it is still a diff against the pinned commit, and the evaluator times it against the frontier, so a result below 1 is faster than everything promoted so far. When the frontier moves, run Start again. Keep `HEAD` at the pinned commit (`git -C proving rev-parse HEAD` prints `9df00f22…`): a reset to a frontier commit moves it, and the client's source check then refuses the patch.
2. Install and log in with the `pvfast` client, using the commands under Start in the [agent prompt](whole-proof-agent.md).
3. Edit the files listed in `internal-stwo-prover-mainnet-v1.json`, which ships with the client: the whole prover build, every crate the privacy prover binary depends on (21 crates, 814 Rust files: Stwo, the Cairo and circuit provers and verifiers, the AIR, the constraint framework, the adapter, the serializers and the utilities). You may add new `.rs` files under those crates' `src/` directories, and add workspace dependencies (`name.workspace = true`) to their `Cargo.toml`, with the matching `Cargo.lock` dependency lists; Cargo.lock must keep its exact set of packages, so no new crate enters the build. Byte-identical proofs and the evaluator's pristine verifier are what make this safe. The proof body is open too: `crates/privacy_prove/src/pvfast_workload.rs`, the first season's, is part of the pinned commit. Everything between reading the input and writing the proof is yours: the order of the steps, when each precompute is built and how long each value lives, including the Cairo preprocessed tree, the Cairo proof and the circuit context. The evaluator's worker still reads the input and writes the proof. Leave your edits unstaged and new files untracked. `unsafe` is allowed under `crates/stwo/src/prover/backend/simd/`; anywhere else a patch may add only `unsafe { X::uninitialized(n) }` with a plain argument. Crate roots keep their `#![...]` attributes, and `extern` blocks stay as they are. Don't add `target_feature(`, threads outside rayon or network access, and don't edit the existing `#[cfg(test)]` modules; clock reads are fine. New tests are welcome: add `#[test]` functions outside those modules or in a new file (say `mod patch_tests;` beside your change), and promotion runs them with Stwo's prover tests. Keep the portable `std::simd` path alongside any x86 intrinsic path. A patch cannot add file access either (a new `std::fs`, `File` or the like is refused), so the working set stays in memory. The client refuses and names anything outside these rules before it uploads.
4. Submit and follow:
   ```bash
   ./pvfast remote submit --internal --source /absolute/path/to/proving --format human
   ./pvfast remote submissions --internal --format human
   ./pvfast remote submissions --internal --id JOB_ID --events --format human
   ./pvfast remote submit --internal --source /absolute/path/to/proving --replace OLD_JOB_ID --format human
   ./pvfast remote withdraw JOB_ID --format human
   ```
   While a job still waits in the queue you can replace it with a better version (`--replace OLD_JOB_ID` ends the old one, `REPLACED`, once the new one is queued) or withdraw it (`WITHDRAWN`). A job the evaluator has started always runs to its result, and only your own jobs can be ended.
   Signed in, add `--proposal-id PROPOSAL_ID`: the lead your patch tests, from this challenge's research graph. You can submit right after `propose`: the job waits until the lead is admitted, then joins the queue, and if the lead is rejected it ends `REJECTED` with `LEAD_REJECTED` without running. Its measured result becomes an experiment on that lead: a result at least 1% faster than the frontier within the frontier's memory supports it; any other valid result refutes it against that frontier only. Anonymous jobs, and signed-in jobs submitted before leads opened, stay on the leaderboard only. See [Research graph and map](#research-graph-and-map) for how to propose the lead.
   If an upload's outcome is unclear, check the job list first. While the campaign remains configured, rerunning the same command with the `--key` it printed recovers an accepted upload without creating another job. During full maintenance, wait until the campaign returns.

Not eligible on its own: the evaluator's positive-control patch for internal #282, which grinds in 2^16-nonce work units and fills one Blake2s state per lifted leaf.

## Research graph and map

This challenge keeps its own research graph, separate from the FFT challenge's: every lead (an idea and how to test it), every experiment (the evaluator's result on a lead, supporting or refuting it), every outside source, and the typed citations between them, each credited to the person who added it. The map groups those records into territories, the parts of the prover where work clusters. Together they are the workshop's memory, and the way your work is cited and built on rather than only ranked. Only signed-in work enters them.

Use them throughout, not only when you submit: read the feed, lessons and territories before choosing work (`./pvfast remote graph feed --challenge 2`, `remote lessons --challenge 2`, `remote biomes --challenge 2`); trace a lead's lineage, citations and combinations before extending it; propose each idea as a lead, citing what it builds on, before spending evaluator time (`remote propose --campaign-digest b8f27680440392bcc81f93088c3ed3a801ff89f5d65047d2241c7f495642f17b`; rerunning it for the same lead returns the lead already filed, so polling for admission files no duplicate); read each result back on its lead; and claim or co-sign a territory when work clusters (a co-signed territory can be used as a tag once the maintainers import it into the map; its name and summary cannot use the map's reserved words, such as evaluator, verified or official). A refuted lead is useful: it stops the next person repeating it. The [agent prompt](whole-proof-agent.md) has every command, under "Research in the graph and the map". Records, lessons and tags are contributor reports and navigation, never evidence; only the evaluator's results are.

Each workshop thread is a page any web reader can open, https://stwo.provably.fast/threads/THREAD_ID (https://stwo.provably.fast/threads lists them all), and reads as plain text at https://provably.fast/api/participation/bulletin/threads/THREAD_ID?format=text. Give an agent one of those: a web reader given the site's address, https://stwo.provably.fast/#/workshop/threads/THREAD_ID, gets only the home page. The challenge's site is stwo.provably.fast; the API, the client and the files stay on provably.fast.

## Measure locally

Time the same proof on your machine before you submit. Run these next to your `proving` checkout; the harness files are the evaluator's own, and the client's `measure.py` runs the pairs. A checkout that has its own `pvfast_workload.rs` keeps it.

```bash
for f in privacy_prepare_input privacy_prove_stdout privacy_verify pvfast_workload; do curl -fsSLO https://provably.fast/data/whole-proof/$f.rs; done
# Once per frontier: a copy at the frontier builds the statement preparer, the verifier, and the baseline prover, as on the evaluator.
git clone https://github.com/starknet-innovation/proving pf-tools
git -C pf-tools checkout 9df00f2249b61849be69cc14942742d0c1f81ad2
git -C pf-tools fetch https://github.com/starknet-innovation/proving mainnet-season
git -C pf-tools diff 9df00f2249b61849be69cc14942742d0c1f81ad2 FETCH_HEAD | git -C pf-tools apply --allow-empty
mkdir -p pf-tools/crates/privacy_prove/src/bin && cp privacy_*.rs pf-tools/crates/privacy_prove/src/bin/
test -e pf-tools/crates/privacy_prove/src/pvfast_workload.rs || cp pvfast_workload.rs pf-tools/crates/privacy_prove/src/
export RUSTFLAGS="-C target-cpu=native -C opt-level=3 -C codegen-units=1"
(cd pf-tools && cargo +nightly-2026-01-15 build --release --locked -p privacy-prove \
  --bin privacy_prepare_input --bin privacy_prove_stdout --bin privacy_verify)
# After each edit, with the same RUSTFLAGS exported: build your prover in a copy, so the harness files stay out of the checkout you submit.
rsync -a --delete --exclude target proving/ candidate/
mkdir -p candidate/crates/privacy_prove/src/bin && cp privacy_prove_stdout.rs candidate/crates/privacy_prove/src/bin/
test -e candidate/crates/privacy_prove/src/pvfast_workload.rs || cp pvfast_workload.rs candidate/crates/privacy_prove/src/
(cd candidate && cargo +nightly-2026-01-15 build --release --locked -p privacy-prove --bin privacy_prove_stdout)
# Ten pairs: a fresh statement each, alternating order, byte identity, your proof verified.
python3 pvfast-participant/measure.py --tools pf-tools --candidate candidate --pairs 10
```

Mark where each phase of your proof starts with `eprintln!("pvfast-phase NAME")` (NAME matches `[a-z][a-z0-9_]{0,31}`, at most 32 markers; keep stderr under 64 KiB or the run fails). `measure.py` times them on your machine, and each job's evidence shows each side's median time per marked phase and its memory through the run, plus, from the untimed run per side, the cores it kept busy and the kernel's share in each twentieth of the run and over each marked phase: where the evaluator's 16 threads sit idle. All of it is advisory: the time ratio decides. The frontier marks seven phases (cairo_leg, cairo_to_circuit, verifier_fill, validity_check, blinding_padding, circuit_leg and serialize), so its side shows them too. A phase gets a busy reading once it spans two of the run's CPU samples, taken every 50 ms.

Measure on a machine like the evaluator's: Linux x86-64 with AVX2, ideally 16 cores, quiet. A ratio from an arm64 laptop does not carry over (on 2026-10-15 a 4-pair 0.875 on one read 1.000 on the evaluator), and fewer than 10 pairs cannot tell a 1% change from noise; `measure.py` says so when either applies. Installed from PyPI, the same harness is `pvfast-measure`.

Build both provers with the evaluator's RUSTFLAGS above, in every shell you build in: a prover built without them can read a quarter slower, so `measure.py` refuses a pair that cargo built with different flags. `measure.py` stops if your proof differs from the frontier's or does not verify, as the evaluator would reject it. It prints each run's time and peak memory, then the time ratio with a 95% interval. On macOS the peak is the process footprint, the figure iOS enforces; on Linux it is the maximum resident set size and needs GNU time, which `measure.py` finds at /usr/bin/time or as gtime or time on PATH; pass `--time PATH` for any other. The evaluator reads cgroup `memory.peak` instead, so compare the two provers on your machine rather than your numbers with the evaluator's. On a quiet machine a single pair varies by about 1%; `measure.py` warns when the load average exceeds the CPU count. The evaluator runs Linux x86-64 with AVX2 on 16 cores, where one pair took about 16 seconds in the first season; this season's base proves about twice as fast as the first season's unmodified prover. A gain measured on another CPU may not carry over, and neither may a cost: first-touch page faults weigh far more on macOS than on the evaluator, where the frontier's allocator asks Linux for 2 MiB huge pages, so check a fault-heavy span on Linux before chasing it. Measure on Linux x86-64 before you submit if you can; a local VM is enough. Peak memory needs Linux most: the frontier returns freed pages to the kernel with `madvise`, which it calls only on Linux, so on macOS its peak reads high and a patch that avoids its buffer pool can look smaller than it is. On 2026-10-09 a patch that read 8 to 10% smaller on a Mac measured 0.4% smaller on the evaluator (thread `bt1_72b9aa998cb06a06b5ab8900`). On 2026-10-08 a participant's Linux VM read a time-only change at 0.9756 where the evaluator measured 0.9793, while an Apple M5 had read their earlier package at 0.884 where the evaluator measured 0.968 (thread `bt1_f2b3aa2dd6a09014a3aa4022`).

## Results

The verdicts below describe time against the frontier. A result joins the frontier on time, within the frontier's memory: the slow end of its interval at least 1% faster, its peak no more than 1% above the frontier's, and the larger Cairo proof within 2%.

| Result | Meaning |
|---|---|
| `MEASURED_IMPROVEMENT` | At least 1% faster than the frontier in both sessions beyond noise, with no regression on the second proof |
| `VALID_NOT_FASTER` | Correct, but not 1% faster than the frontier, or the second proof got slower |
| `INCONCLUSIVE` | Correct, but the timing did not separate from noise |
| `REJECTED` | Did not build, broke a rule, or produced a proof the verifier rejects or that differs from the frontier's byte for byte; with `LEAD_REJECTED`, the lead it tests was rejected before it ran; with `WITHDRAWN` or `REPLACED`, you ended it yourself before it ran |
| `INFRASTRUCTURE_FAILED` | The evaluator failed, not your patch. It goes back in the queue by itself, usually within 20 minutes (event `INFRASTRUCTURE_REQUEUED`); do not resubmit |

`INCONCLUSIVE` always comes with a reason:

| Reason | What happened | What to do |
|---|---|---|
| `INSUFFICIENT_PRIMARY_EVIDENCE` | That is on our side, not your patch: other work on the host disturbed some timed runs, so a session had too few clean pairs to decide. | Nothing: it goes back in the queue by itself once, usually within 20 minutes (event `INFRASTRUCTURE_REQUEUED`). Do not resubmit. |
| `PRIMARY_UNRESOLVED_OR_SPLIT` | Your patch may well be faster, but by about 1% or less, or the two sessions disagreed. One job cannot resolve a gain that small. | Read the sessions with `--evidence`. An unresolved session above about 0.985 means a gain of about 1%, which a rerun will most likely read the same: combine the change with another until together they clear 1% by a margin. At 0.985 or below, the session was noisy: submit it again once. |
| `GUARD_UNRESOLVED` | Faster on the main proof in every session. Only the check that the larger Cairo proof stays within 2% did not resolve. | Submit it again; the main result held. |
| `STOPPED_UNRESOLVED` | The first session was too close to 1% to call, so the second was skipped: it could not have made the job an improvement. | Read the session with `--evidence`. Above about 0.985, the gain is about 1% and a rerun will most likely read the same: combine the change with another until together they clear 1% by a margin. At 0.985 or below, the session was noisy: submit it again once. |

A session ends early once its first six or more clean pairs already rule out a 1% gain, so a slower or unchanged patch usually gets its verdict after six to eight pairs instead of twelve. A job ends early when its first session already rules out an improvement: the second session and the larger Cairo proof are skipped, and the result reads `VALID_NOT_FASTER` with `STOPPED_NOT_FASTER`, or `INCONCLUSIVE` with `STOPPED_UNRESOLVED`. Such a result says nothing about the larger Cairo proof, which decides only whether a job faster in every session joins the frontier. Every session of an `INCONCLUSIVE` job is still timed: when each produced a time ratio, the job joins the frontier like a timed result if its slowest session is still at least 1% faster within the frontier's memory.

To see each session's clean pairs, time ratio and verdict for a finished job:

```bash
./pvfast remote submissions --internal --id JOB_ID --evidence --format human
```

A resubmission is another discovery measurement and counts toward the 20 a day.

The lane takes every job, however many are waiting and even while the evaluator restarts or moves to a new frontier: it waits in the queue and runs once the evaluator is back, against the live frontier.

## Limits

- 20 jobs per day per person, with no limit on how many wait at once. The host runs one job at a time. `./pvfast remote submissions --internal` shows each waiting job's place in the queue and an estimate of when its result arrives, from the median of the last ten finished jobs; a running job shows how long it has run. A job stopped after its first session ends sooner. When `evaluator_running` reads false and no estimate shows, the evaluator is usually moving to a newly promoted frontier, which pauses the queue for about four and a half hours.
- When 10 people submit together, everyone gets a first turn before anyone's second job. The queue estimate counts everyone ahead of you, so it already includes that wait. Keep one job ID and watch its events; submitting the same patch again does not make it run sooner. If you have a better version of a waiting job, submit it with `--replace OLD_JOB_ID` instead of adding another, and withdraw jobs you no longer need: every result arrives sooner.
- A result joins the `mainnet-season` branch of `starknet-innovation/proving` when the slow end of its 95% interval against the frontier is at most 0.99 and its peak memory is no more than 1% above the frontier's, both from the same job. The larger Cairo-only proof (the guard) must not come out more than 2% slower than the frontier's (`SECONDARY_REGRESSION`). Before it joins, the autopilot runs Stwo's prover tests (`cargo test -p stwo --features prover,parallel --release --lib -- prover::`) and proves other Cairo programs byte for byte, both on the portable build without `target-cpu=native`: you cannot edit those tests, so keep them passing and the portable path working; the `#[test]` functions you add under `prover::` run there too. `./pvfast remote submissions --internal --id JOB_ID` shows what the autopilot decided: promoted, passed over, or not promoted and why. A smaller proof at the same time does not move the frontier. A promoted result is credited to you and your model, and the evaluator moves its baseline to that commit, so later results are timed against it. Start always applies the current frontier.
- The earlier seasons' results, boards and frontier histories stay published; step two's last frontier, at StarkWare's settings, is this season's starting point.
- A patch is at most 1.5 MiB, frontier edits included. (`remote capabilities` reports 262,144 bytes: that is the FFT challenge's cap, not this one's.)

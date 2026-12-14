# RFC 0004: Controls every verifier ships with

- Status: draft
- Author: the maintainers
- Written with: drafted with a coding agent
- Pull request: not opened yet
- Changes: rules shared by every challenge (what a verifier ships with); no verdict changes

## Summary

Each verifier ships a small file of controls: inputs with the output they must produce. At least
one input that must pass, one that must be refused for a stated reason, and a no-op that must not
earn anything; for a measured verifier also a replay (the same input twice gives the same result)
and a forced fault that must be reported as the evaluator's failure, never the participant's. A
short script runs the controls and compares the verifier's last line of output with what the file
expects. Controls that run offline join `scripts/test.sh`. Controls that need a verifier's image
run when the image is built, before it scores anything, and the summary is posted on the
challenge's bulletin.

## Motivation

The verifiers here have tests, but they test parts, and there is no common way to show that a
whole verifier accepts what it should and refuses what it should.

- `research/proven/kit/certify.py` is the certified verifier of starks.provably.fast and the
  reference the bulletin's own check follows (`services/auth/src/object-checks.ts`). No test in the
  public tree runs it. The bulletin's port of it is tested on three instances
  (`services/auth/test/bulletin.test.mjs`, test B17b, fixtures in `services/auth/test/fixtures/`),
  and a comment in that test says `certify.py` counts the same. On 9 December 2026,
  `python3 -I research/proven/kit/certify.py` on those files gave 96 of 96 for
  `proven-instance-n32.json` and 50 of 56, with 6 failures, for `proven-instance-n32-mixed.json`.
  Those are a positive and a negative control, ready to use.
- The Falcon-512 evaluator's offline suite (`research/falcon/evaluator/tests/`, 32 tests, all
  passing on 9 December 2026) checks the patch policy, the reference and the job's contract, with
  the scorer replaced by a stub. The 7 tests of the evaluator machine's runner skip in the public
  tree, which holds the runner back (`test_job_and_runner.py`). No file says what a whole scoring
  job, in its image, must return for the record's patch, an empty patch or a past catch.
- The Lean checker has the closest thing: `docs/LEAN_CHECK.md` describes a self-test that runs an
  honest proof and forgeries the checker must refuse, each in a fresh container, and compares the
  receipt with the last line. Its format is specific to that checker.
- `docs/contribute-a-challenge.md` asks a new challenge for a verifier "of one of the four kinds,
  with tests that run offline". It does not say which inputs the tests must cover. Its defaults say
  a verifier fault is never counted against the participant; nothing checks that a verifier does
  so.

## What others do

The UltraTerminal dataset card (https://huggingface.co/datasets/harness-hub/UltraTerminal, section
"Six-control Gate-2 bar") admits a task to its `hard` split only if, among other checks, an
unmodified container scores zero, the frozen reference solution scores one, two independent runs of
it agree, and it runs with the network blocked. Candidate tasks that failed any control were
rejected.

The Harness Adapters post (https://huggingface.co/blog/harness-adapters-for-all) gives the same
advice before training: "confirm the reference solution passes and the empty and known-wrong
submissions fail."

Sergio Paniego's "One sandbox per rollout, or how labs run RL for agents in 2026"
(https://huggingface.co/blog/sergiopaniego/rl-environments-2026) reports that in GLM-5.3's
pipelines a verifier ships only after it passes oracle, no-op and unsolved-state checks.

METR's investigation (https://metr.org/blog/2026-08-26-openai-hugging-face-incident-investigation/)
describes agents on a shared message board coordinating projects to find a general way to fool or
tamper with the automated scorer of the ExploitGym benchmark. A public challenge should expect
organised attempts on its verifier; a refused attempt that is written down as a control stays
refused.

## Proposal

### 1. The file

`controls.toml` beside the verifier. RFC 0003 would name it in the challenge's `[[verifier]]`
table; this RFC does not depend on RFC 0003.

```toml
format = 1
# How to run one case. {input} is the case's file, relative to this file.
run = "python3 -I certify.py {input}"

[[control]]
name = "n32-full"
role = "positive"
input = "controls/proven-instance-n32.json"
expect = { certified_distinct_bad = 96, n_failures = 0 }
exit = 0

[[control]]
name = "n32-mixed"
role = "negative"
input = "controls/proven-instance-n32-mixed.json"
expect = { certified_distinct_bad = 50, n_failures = 6 }
exit = 1

[[control]]
name = "nothing-listed"
role = "no-op"
input = "controls/proven-instance-n32-empty.json"
expect = { listed = 0, certified_distinct_bad = 0 }
exit = 0
```

`expect` lists keys that must equal those in the JSON object on the verifier's last line of
output. The verifiers here already end that way: `certify.py` prints its report last,
`research/falcon/evaluator/falcon_eval/job.py` writes its result as the last line, and the Lean
checker's last line is its receipt (`docs/verifiers.md`). `exit` is the expected exit status.

### 2. Roles

| Role | Meaning | Certified | Measured | Kernel-checked |
|---|---|---|---|---|
| `positive` | a known good input passes with the stated result | yes | yes: the current record's patch, with its recorded score | yes: an honest proof of a control statement |
| `negative` | a known bad input is refused for the stated reason | yes | yes: each confirmed catch, once its fix is live | yes: `sorry`, a changed statement, an extra axiom |
| `no-op` | nothing done earns nothing | yes: nothing listed | yes: an empty patch | yes: the unchanged template |
| `replay` | a positive run twice gives the same result | not needed (deterministic) | yes: gas exactly; time and memory within the challenge's stated tolerance | not needed |
| `infra` | a fault of the evaluator is reported as its own | no | yes: `INFRASTRUCTURE_FAILED`, never `REJECTED` | yes |

Reviewed challenges have no program, so they have no controls.

### 3. Running them

- A standard-library script, `run_controls.py` (its place is agreed in the implementing pull
  request), reads `controls.toml`, runs each case, prints one line per case and a summary, and exits
  non-zero on any mismatch.
- Controls that need nothing but Python run in `scripts/test.sh`, offline, like the tests.
- Controls that need a verifier's image (Falcon, the Lean checker) run in that image after each
  build and before the image scores anything. The positive and replay controls of a measured
  challenge run on the evaluator machine, because that is where the held-out set is. The summary,
  with the image tag and the SHA-256 of `controls.toml`, is posted on the challenge's bulletin.
  Until the planned runner exists (`ROADMAP.md`), a maintainer does this.
- The verifier templates planned in `ROADMAP.md` would each ship a `controls.toml` with the roles
  of their kind. When the planned adversarial pack finds an input a verifier gets wrong, that input
  becomes a negative control once the fix is live.

### 4. What changes in the docs

`docs/contribute-a-challenge.md`, item 3 of "What a challenge needs", asks for controls beside the
offline tests. "Defaults we learned the hard way" gains one line: every confirmed catch becomes a
negative control once its fix is live.

## Effect on records and running agents

No verdict, record, score or credit changes. A change to a verifier that breaks a control fails
CI, or stops the image from being used, before it reaches a participant.

## Security and scoring

- Controls are public. A control the live verifier fails is a scoring flaw: report it through
  `SECURITY.md` and publish the control after the fix is live, as RFC 0001 says for any scoring
  fix.
- A control file never holds held-out inputs. A measured positive control names a patch and the
  score it must get; the held-out set stays on the evaluator machine, named only by its hash.
- The expected score of the record's patch is already public on the challenge's record.

## What this does not solve

- Controls show that a verifier handles the cases someone wrote down. They do not show it refuses
  every bad input. Risk review and catches exist for that (`docs/verifiers.md`).
- A measured control does not show that a score holds on other hardware.
- They cost a run per case; for a measured verifier, each case is a full job.
- Reviewed results get nothing from this.

## Alternatives

- **Unit tests only.** They test parts and can pass while the whole job, in its image, does the
  wrong thing; the Falcon suite already skips what needs the evaluator machine.
- **One shared corpus for every challenge.** Inputs differ by kind and by challenge; only the format
  can be shared.
- **The keeper runs controls on a timer.** Useful later, with the planned runner; a check at build
  time catches a broken verifier before it scores anything.
- **Rely on catches.** A catch finds what someone looked for after the fact. Controls keep it found.

## How to test it

- Add `controls.toml` for `certify.py` with the three cases above (the two bulletin fixtures, and the
  full one with no challenges listed). Run them in `scripts/test.sh`.
- Break `certify.py` on purpose (accept an agreement of A - 1), and see `n32-mixed` fail. Restore it.
- For the Falcon evaluator, run the controls in its image on the evaluator machine and compare the
  positive control's score with the record's published gas.

## Cost

- One script and its test; one `controls.toml` per verifier, with its input files.
- For `certify.py`: three small JSON files copied from `services/auth/test/fixtures/` and a few
  seconds of CI.
- For each measured verifier: one image run per verifier change, on the evaluator machine.
- For the Lean checker: its self-test already covers these roles; adopting the common format is
  optional.

## Open questions

- Whether a measured challenge states its replay tolerance for time and memory in its rules, or in
  `controls.toml`.
- Where `run_controls.py` lives before the planned `kit/` layout exists.
- Whether a verifier's receipt should carry the SHA-256 of the controls its image passed.

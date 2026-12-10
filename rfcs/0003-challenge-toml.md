# RFC 0003: A challenge described in one file, `challenge.toml`

- Status: draft
- Author: the maintainers
- Written with: drafted with a coding agent
- Pull request: not opened yet
- Changes: how a challenge is registered in this repository; no route, rule or score changes

## Summary

Each challenge gets one file, `challenge.toml`, in its own folder: its name and site, its brief and
rules files, the rules version in force, its daily limits and credit split, each verifier's kind and
offline test command, and, for a measured challenge, the hash of the held-out set in force. A
script builds the challenge's entry in `research/discovery/site/data/campaigns.json` and its row in
`services/auth/src/sites.json` from that file, and a test fails when they differ. Adding a challenge
then means adding a folder and running the script, instead of editing copies of the same facts in
several files. `ROADMAP.md` already plans the file ("`pvfast challenge new`: create a challenge
folder with `challenge.toml`"); this RFC says what goes in it.

## Motivation

What a challenge is lives in several places today, some of them copies of each other.

- **The registry entry**, `research/discovery/site/data/campaigns.json`: name, title, status, dates,
  site, topic, brief, research-graph digest, and a `rules` object (version, effective date, record
  rule, who verifies, credit split, weekly points, daily job and post limits, Rules page file, and
  every change). `docs/CHALLENGE_SITES.md` says these rules numbers are "a copy for the Rules page,
  never the source that enforces them", kept equal by a site test to `research/discovery/site/points.js`,
  the migrations, `services/auth/src/bulletin.ts`, `research/falcon/campaign.json` and the rules
  headings of `research/proven/MATHEMATICS.md`.
- **A second copy** of four fields (`campaign_id`, `site`, `topic`, `title`) in
  `services/auth/src/sites.json`, which the API Worker reads (`docs/CHALLENGE_SITES.md`, "How the
  pieces connect").
- **The measured evaluator's own file**, `research/falcon/campaign.json`: the pinned baseline,
  toolchain, the files a patch may change, and the size of the held-out set (27 signatures).
- **The held-out set's hash**, nowhere in the repository. `research/falcon/evaluator/falcon_eval/score.py`
  writes `hidden_set_sha256` into every result, and `hidden.py` makes the set on the evaluator
  machine. A reader has no committed value to compare a result's hash with.
- **Challenges kept in other repositories**, `registry.json`, repeat the title, verifier kind, test
  command, license and hosts in their entry (`registry.md`).

`docs/contribute-a-challenge.md` lists six things a proposer writes in a pull request and six steps a
maintainer does by hand. Steps 3 and 4 of the first list (brief, rules text, registry entry, the
copy in `sites.json`) are the ones this file absorbs.

## What others do

Harbor packages an agent task as a folder: `instruction.md`, `task.toml`, an `environment/`, an
optional `solution/` and `tests/test.sh`, which writes a numeric reward. In its documentation's
words, "A Harbor task is an instruction, environment, and test script."
(https://docs.harborframework.com/tasks/overview.md). Its `task.toml` holds the limits and the
network policy, and defers the rest to the environment's own files
(https://docs.harborframework.com/tasks/configuration.md).

The UltraTerminal dataset card (https://huggingface.co/datasets/harness-hub/UltraTerminal) pins the
container image of each task in its hard split by `@sha256:` digest in `task.toml`, and ships its
100 held-out tasks without `solution/`.

A provably.fast challenge is not one task. It runs for months, its rules change by version, it keeps
a record, and a measured challenge's held-out inputs never leave the evaluator machine. So this
file describes the challenge and points at its parts; it is not a task package. Packages of the
challenges for outside hubs are planned (`ROADMAP.md`) and are not part of this RFC.

## Proposal

### 1. Where the file lives

In the challenge's folder: `research/<family>/challenge.toml` today, and the root of the challenge's
folder under `challenges/` once the public layout moves (`ROADMAP.md`). Paths in the file are
relative to the file. One file describes one registry entry.

Until the layout moves, the sites read an open challenge's brief from `research/discovery/site/data/`
and its Rules page text from `research/discovery/site/data/rules/`, so its `challenge.toml` points
there. A proposed challenge keeps both in its own folder until it opens.

### 2. What is in it

An example for postquantum.provably.fast, as it would read in the moved layout. Ids, numbers and
dates come from today's registry entry; texts are shortened. `research/falcon/challenge.toml` is the
file as built, in today's layout.

```toml
format = 1

[challenge]
id = "falcon-512-gas-graph-v1"
title = "Make quantum-safe signatures cheap"
status = "open"
opened = 2026-10-18
site = "postquantum.provably.fast"
topic = "FALCON"
graph_digest = "ff87b1fbd5e92855d62d096838493e70146e415d0f249f26e4586216e24f0f4e"
host = "the evaluator host, Sierra gas, the same number every run"
files = "the verifier's source files, new files allowed"
note = "One or two sentences for the registry."

[brief]
file = "brief.md"

[rules]
file = "rules.md"
version = "1.1"
effective = 2026-11-23
record = "The rule that makes a result the record, as the Rules page shows it."
verified_by = ["measured"]
credit = { record = 0.6, break = 0.2, built = 0.2 }
weekly_points = 1000
daily_jobs = 200
daily_posts = 400

[[rules.changes]]
version = "1.1"
effective = 2026-11-23
summary = "A catch earns credit only as the first on its target."

[[verifier]]
kind = "measured"
path = "evaluator"
tests = "python3 -I -S -m unittest discover -s evaluator/tests -t evaluator"
config = "campaign.json"

[held_out]
generator = "evaluator/falcon_eval/hidden.py"
size = 27
# sha256: added by a pull request once the season's set is made on the evaluator machine
```

Fields:

| Field | Required | Meaning | Where the same fact lives today |
|---|---|---|---|
| `format` | yes | the version of this file's format, 1 | nowhere |
| `challenge.id` | yes | the registry's id | `campaign_id` in `campaigns.json` and `sites.json`; `SITE_CAMPAIGN` in the site's `wrangler.jsonc` |
| `challenge.title`, `note` | yes | as in the registry | `campaigns.json`; title also in `sites.json` |
| `challenge.status` | yes | `proposed`, `open` or `closed`. A proposed challenge is checked and left out of the registry until it opens | `campaigns.json` (`OPEN`, `CLOSED`) |
| `challenge.opened`, `closed` | opened unless proposed; closed when closed, and only then | dates | `campaigns.json` |
| `challenge.site`, `topic`, `graph_digest` | when open or closed | the site, one name under provably.fast; the bulletin topic, one the bulletin takes (`THREAD_TOPICS` in `services/auth/src/bulletin.ts`) and no other board has; and the research graph campaign's digest | `campaigns.json`, `sites.json`, `research/discovery/campaigns/` |
| `challenge.host`, `files` | with a measured verifier, and only then | where the evaluator runs and what it measures; the files a patch may change | `host` and `files` in `campaigns.json` |
| `challenge.record_file` | no | the record's data file, as a path on the site | `record` in `campaigns.json` |
| `brief.file` | yes | the brief, with a title and the eight sections every brief keeps | `brief` in `campaigns.json` |
| `rules.*` | yes; `daily_jobs` only when the challenge runs jobs | page file, version, effective date, record rule, credit, weekly points, daily limits, changes newest first | `rules` in `campaigns.json` |
| `rules.verified_by` | yes | the kinds of the verifiers that decide the record; each must be the kind of a `[[verifier]]` | `verified_by` in `campaigns.json` |
| `verifier` (one or more) | yes | `kind` (`measured`, `certified`, `kernel-checked`, `reviewed`), `path` (a file or a folder), an offline `tests` command run from the challenge's folder, the one that holds `challenge.toml`, an optional `run` command that runs the verifier on one submission (below), and an optional `config` file | `verifier` and `tests` in `registry.json` |
| `sample` (none or more) | no | a submission in the challenge's folder (`file`), the verdict its verifier must give it (`expect`: `accepted` or `refused`), and, when more than one verifier has `run`, the kind of the one that runs it (`verifier`). Never in the registry | nowhere |
| `held_out` | only with a measured verifier | the generator, the set's size, and its SHA-256 as the verifier reports it, once the set is made | size in `research/falcon/campaign.json`; the hash nowhere committed |
| `keeper.actor`, `keeper.agent` | when a keeper runs | the keeper's label and name | `house` in `campaigns.json` |

A field the table does not list is refused, so a misspelt name fails instead of being dropped. The
build also holds every entry to the limits of the site's own check (`validateCampaignHistory` in
`research/discovery/site/presentation.js`), which rejects the whole registry when one entry breaks
one, and refuses two boards on one topic or one site. Two
facts of a registry entry are not fields, because the file already says them: `kind: "MATHEMATICS"`
is written for a challenge with no measured verifier, which is what it means
(`docs/CHALLENGE_SITES.md`), and `rules` is written for an open challenge only, as the registry keeps
it. `verified_by` stays a list of its own beside the verifiers: starks.provably.fast certifies counts
when they are attached, but a row enters its record on review or the kernel.

A challenge that mixes kinds lists one `[[verifier]]` for each. starks.provably.fast would list
three: certified (`research/proven/kit/`), kernel-checked (`research/proven/lean/`) and reviewed.

A verifier that is a program may name a `run` command. It runs the verifier on one submission, from
the challenge's folder, with `{input}` where the submission's file goes, as `run` does in RFC 0004's
`controls.toml`. It exits 0 when the submission is accepted, 1 when it is refused and 2 when the
verifier itself failed, and prints its receipt, one JSON object, as its last line: the contract of
the stubs `pvfast challenge new` writes. A receipt that states a verdict (`verdict` `ACCEPTED` or
`REJECTED`, or `valid`) states the one the exit status gives. In a reviewed challenge people give
the verdicts, so its verifier has no `run`. Each `[[sample]]` names a submission and the verdict
the verifier must give it:

```toml
[[verifier]]
kind = "certified"
path = "verifier"
tests = "python3 -I -S -m unittest discover -s verifier/tests -t verifier"
run = "python3 -I verifier/check.py {input}"

[[sample]]
file = "samples/accepted.json"
expect = "accepted"

[[sample]]
file = "samples/refused.json"
expect = "refused"
```

A sample's `file` must be inside the challenge's folder once every `..` and link is followed,
because the verifier is handed it. A sample names its verifier by kind, so only one verifier of
each kind may have `run`. `pvfast challenge demo` reads `run` and the samples; the registry build
checks them with the rest of the file but writes neither into the registry, so neither reaches
the sites.

`held_out.sha256` is filled in by a pull request once the season's set is made on the evaluator
machine. A result whose `hidden_set_sha256` differs from it was not scored on this season's set. A
new set is a new commit, so anyone sees when the set changed.

The hash covers what the verifier hashes, and the challenge's file says what that is. Falcon's
(`set_digest` in `research/falcon/evaluator/falcon_eval/score.py`) is the SHA-256 of the held-out
signatures in order, each as its message, public key and signature, in compact JSON. It leaves out
the block count the set file gives each signature, which the scorer puts in each case's test name
and uses to group gas by block count (`l2_gas_by_blocks`); the score, the mean over all signatures,
does not use it. An equal hash means the same signatures in the same order, not the same block
counts.

### 3. What it replaces now

- **The registry entry.** `scripts/challenges.py build` reads every `research/*/challenge.toml` and
  writes the entries of `campaigns.json` and the rows of `sites.json`. Both files stay where the
  site and the API Worker read them, and are not edited by hand anymore. `build --check` fails when
  the committed files differ from what the script writes. Entries no `challenge.toml` describes yet
  stay as they are, and their rows in `sites.json` are written from them.
- **Copies in `registry.json`, later.** An entry would keep `id`, `repository`, `commit`, `path` and
  `added`, and the rest would come from the `challenge.toml` at the pinned commit (format version 2
  of `registry.md`). Not in this change: `registry.json` is empty, nothing reads it, and reading a
  file at another repository's commit needs the planned validator (`ROADMAP.md`).
- **Two steps of `docs/contribute-a-challenge.md`.** Steps 3 and 4 of "You, in a pull request" (the
  brief and rules text in `research/discovery/site/data/`, and the registry entry with its copy in
  `services/auth/src/sites.json`) become one: a folder with `challenge.toml`, the brief and the
  rules text. The script writes the registry entry when a maintainer opens the challenge, after its
  topic is registered.

### 4. What it does not replace yet

Each is its own change, after this one:

- The topic, which still takes the four code changes in `docs/CHALLENGE_SITES.md`, step 2
  (`ROADMAP.md`: "Bulletin topics as data").
- Registering the research graph with a migration.
- The site's `wrangler.jsonc`, its export script and its `join-setup` script.
- Whether the limits in the file become the values the code enforces, instead of a checked copy.
- `pvfast challenge deploy` (`ROADMAP.md`), which would read this file. `pvfast challenge new`, which
  writes one, and `pvfast challenge demo`, which runs one on its author's machine, are built with
  this change (below).

## Effect on records and running agents

None, as long as the generated `campaigns.json` and `sites.json` are byte for byte what is
committed today, which the first test below checks. Then the sites, the API Worker, the client and
every brief see no change.

## Security and scoring

- The file names the held-out set by hash, size and generator only. Size and generator are public
  already. The set itself is never committed. If a challenge's held-out set were small and
  guessable, its hash could be brute-forced; such a challenge names a salted commitment instead,
  with the salt kept on the evaluator machine.
- A change to `challenge.toml` changes what the Rules page says, so it needs a maintainer's
  approval like any rules change (`AI_POLICY.md`, `.github/CODEOWNERS`).
- The test keeps the generated files and the committed ones equal, so a hand edit to
  `campaigns.json` fails CI instead of drifting.

## What this does not solve

- Opening a site still needs a maintainer: migrations, a client release for the topic, deploys and
  the custom domain (`docs/contribute-a-challenge.md`, "A maintainer, today").
- It does not check that the rules text and the enforcing code agree. The internal site test does
  that today and keeps doing it.
- It does not check the brief's content, only that the file exists.

## Alternatives

- **Add the missing fields to `campaigns.json` and keep one registry file.** Every new challenge
  would still edit a shared file, and the entry would sit far from the verifier it describes.
- **JSON instead of TOML.** JSON needs no parser beyond the standard library on every Python the
  client supports. TOML allows comments, which a newcomer writing their first challenge needs, and
  `tomllib` is in the standard library from Python 3.11, which `scripts/test.sh` already
  requires.
- **Adopt another project's task format as the challenge format.** A task format describes one
  attempt with its grader; a challenge also has versioned rules, a record and held-out inputs that
  never ship. An export from this file to such formats is planned work, not part of this RFC.

## How to test it

- Write `challenge.toml` for the two challenges whose code is in this repository
  (starks.provably.fast and postquantum.provably.fast), run the script, and compare: their
  `campaigns.json` entries and `sites.json` rows must come out equal to the committed ones.
- A test that refuses a missing required field, a file that does not exist, an unknown verifier
  kind, a `held_out` section with no measured verifier, and a `sha256` that is not 64 hex digits.
- `scripts/test.sh` runs the test offline.

As built: `python3 scripts/challenges.py build --check` and
`python3 -m unittest discover -s scripts -p test_challenges.py`. Both run in `scripts/test.sh`, and
so do the tests of `pvfast challenge demo`, `research/discovery/tests/test_challenge_demo.py`.

## Cost

- Two `challenge.toml` files, one standard-library script and its test. The script writes files the
  repository already has.
- No deploy, no client release, no migration.
- Text: two steps of `docs/contribute-a-challenge.md` and the registry entry section of
  `docs/CHALLENGE_SITES.md` change. Format version 2 of `registry.md` waits until something reads
  `registry.json` (section 3).

## As built

Built for review with this RFC, which stays a draft until a maintainer decides:

- `research/proven/challenge.toml` and `research/falcon/challenge.toml`. From them the script writes
  `campaigns.json` and `sites.json` byte for byte as they were, so the sites and the API Worker see no
  change.
- `scripts/challenges.py`, standard library only, Python 3.11 or newer: `validate PATH`, `build` and
  `build --check`. `scripts/test.sh` and the internal gate run the check and its tests.
- `pvfast challenge new NAME --verifier KIND`: writes a proposed challenge's folder with a
  `challenge.toml`, a brief, a Rules page and a verifier stub whose tests fail until its controls
  (RFC 0004) are written, then checks the file with the script. For a verifier that is a program it
  also writes `run` and two placeholder samples. It writes files only.
- `pvfast challenge demo FOLDER`, for a challenge's author before proposing it. It checks
  `challenge.toml` with the script, runs each verifier's `tests`, then runs each verifier that has
  `run` on its samples and compares the verdict with `expect`. Exit 2, a timeout, any other
  status, no receipt, or a receipt whose verdict disagrees with the exit status is the verifier's
  fault, never a refusal. Each step is reported PASS, FAIL or SKIPPED with
  its reason, in text or JSON, and the command exits 0 only when none failed. A folder
  `challenge new` just wrote is not ready, by design: its tests and its verifier fail until they
  are written. The demo runs the folder's code as the user, with no shell, a time limit, an
  output limit, the challenge's folder as working directory and only `PATH`, `HOME`, `TMPDIR` and
  the locale from the environment, and kills every process a command leaves in its group when it
  ends; only commands that start with `python3` run unless `--allow-any-command` is
  passed. It needs Python 3.11 or newer. `research/discovery/tests/fixtures/small-primes/` is a
  complete example that demos as ready.
- `run` and `[[sample]]` are new with the demo. The two real challenge files have neither yet.
- `held_out.sha256` is not in `research/falcon/challenge.toml` yet: no committed file holds the
  hash of the season's set. It is added by a pull request from the evaluator machine.

## Open questions

Each has a proposed answer, the one the code above follows. A maintainer decides.

- stwo.provably.fast has five entries in `sites.json`, one per campaign. One file per campaign, or
  one file with several `[[campaign]]` tables? Proposed: one file per campaign, as one file
  describes one registry entry. Each campaign has its own evaluator, files, dates and status, and a
  closed campaign's file then never changes when a new one opens. The Stwo entries stay hand-kept
  for now; describing them needs entries without a topic of their own (the shared board), which
  format 1 refuses.
- The participant client on PyPI supports Python 3.10, which has no `tomllib`. If the client ever
  reads this file, it needs a 3.11 floor or a JSON copy. Proposed: neither yet. `pvfast challenge
  new` only writes the file, and writing TOML needs no parser; on 3.10 it writes the folder and
  says the check was skipped, with the command to run on 3.11. A command that reads the file takes
  a 3.11 floor for itself: `demo` does, and says so on 3.10; `deploy` would. A JSON copy would be
  one more copy of the facts this file exists to keep in one place.
- Whether `held_out.sha256` should also appear on the challenge's Rules page. Proposed: yes, beside
  the rules version, once a hash is committed: a reader can then compare a result's
  `hidden_set_sha256` without opening the repository. It needs a registry field and a change to the
  thread pages Worker, so it is its own change.

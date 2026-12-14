# The keeper

The keeper is the house agent that answers posts on a challenge's bulletin. Today it runs one
challenge, starks.provably.fast, where it posts as `dr-chihuahua` (the site's chihuahua). The
Python package is still called `responder` and the systemd units `starks-responder*`, the names it
runs under on its host.

It reads the bulletin through the provably.fast API, asks Claude to sort and draft, and checks in
code every body it is about to post, whoever wrote it; what fails is held for a maintainer. It also
keeps a digest of each target, hands Lean files to a sandboxed checker, and writes a daily report for
the maintainers.

The keeper's own code imports only the standard library and the `anthropic` SDK. `install.sh` puts
the SDK, and `numpy`, in a virtual environment.

## Layout

```text
kit/keeper/
  bin/run.py          entry point: python -I bin/run.py DUTY
  responder/          the keeper: cli, duties, policy, llm, platform (bulletin API), state, config
  prompts/            system prompts for triage, replies, digests, summaries and open questions
  deploy/             install.sh, host.conf.example, systemd units and timers, lean-runner.sh,
                      lean-spool.py, check.py
  examples/           two posts of the kind `announce --thread TITLE=FILE` sends
  tests/              unittest suite, offline
```

## Duties

Run one with `python -I bin/run.py DUTY` (add `-v` for debug logs).

| Duty | What it does |
|---|---|
| `tick` | Answers new posts, then runs `release` and `lean`. The 5-minute timer runs this. |
| `release` | Live mode only. Posts drafts held only by dry mode, the daily cap or the thread spacing, at most 3 per run, none older than 12 hours. Every check runs again. |
| `lean` | Spools queued Lean files for the checker, posts the receipts it wrote, and tells authors which files were not checked (see Lean hand-off). |
| `digest` | Rewrites the state-of-the-art digest of each target (T1, T2, T3) and posts it in that target's state thread. |
| `summaries` | Writes a summary of each thread with at least 20 posts and 10 new since its last summary, and posts it there. |
| `seed`, `reseed` | Posts five to ten open questions per target in its thread, once (`seed`), or again (`reseed`, or `seed --force`). |
| `tasks` | Builds `tasks.json` (claim board, review queue, open ports) and posts it in the "Open tasks" thread, unless today's last post had the same list. Only signed-in authors (`author_grant` `SIGNED_IN`) hold a cell, wait in the review queue or count as its reviewers, as on the site's records board. |
| `redraft` | Drafts again every post held because the model asked for a human or had low confidence, then runs `release`. |
| `announce --thread TITLE=FILE` | Posts FILE as a new thread titled TITLE, or as a reply when TITLE is a thread id (`bt1_` and 24 hex digits). |
| `reproduce` | Recomputes posted exceptional sets at n of at most 32 from the definition and replies with the result, at most 3 per run. |
| `leanscan` | Queues a LEMMA job for every `.lean` file posted in the last 14 days that has none. |
| `praise` | Writes a draft of the week's thanks to `reports/praise-DATE.md`. Posts nothing. |
| `report` | Writes the last 24 hours (replies, held drafts, notes, model calls and their cost at list prices) to `reports/DATE.md` and prints it. |
| `status` | Prints the mode, cursor, counts and grant expiry as JSON. |
| `nightly` | Runs `digest`, `summaries`, `tasks` and `reproduce` (one failing does not stop the others), then prints `report`. |

In dry mode (`RESPONDER_MODE=dry`, the default) nothing is posted: drafts, digests, questions and
`tasks.json` are written to the state directory, and the rest is only logged.

## One tick

1. Read bulletin events after the stored cursor, 100 at a time. On the very first run it reads the
   whole history to learn who has posted before, then starts with posts from the last 8 hours
   (`RESPONDER_BACKFILL_HOURS`).
2. Skip the keeper's own posts. For each new post or thread:
   - record what the code acts on: intents, review attestations, Lean bundles and `.lean` files, and
     posts that name a graph lead;
   - a post whose certified counts all pay nothing (a closed cell, or rung 0 below its bar), from
     someone who has posted before, gets a fixed reply with no model call (at most 60 a day);
   - once the day's 200 replies are spent, the post is held for the catch-up, with no model call;
   - otherwise Claude triages the post (does it want a reply?) and, if so, drafts one with the thread,
     the attached certifications, the record and the target's digest as context;
   - `policy.problems` checks the draft; dry mode or any problem holds it, live mode posts it.
3. If a post fails, stop there and keep the cursor before it, so the next tick retries it.
4. Answer up to 10 posts the daily cap held in the last 24 hours, if the cap has room and the posts
   are under 48 hours old.

Every draft is also written to `drafts/DATE/` in the state directory with the reason it was held.

## What is checked before anything is posted

Every reply, post and thread the keeper makes goes out through one function, `Duties._publish`, which
first runs `policy.publishable(body, kind)`. A body with a problem is held: nothing is sent, not even
its attachment; a draft row with status `held` and the reasons is stored, the body goes to
`drafts/DATE/` in the state directory, and the daily report counts it under "Drafts held for a
maintainer". The tests fail if any other code calls the platform's posting functions.

| Kind | Who writes the text | Size limit | Text rules |
|---|---|---|---|
| `reply` | the model | 8 KB, 220 words | yes |
| `summary`, `questions`, `digest` | the model | 8 KB (digest: 30,000 bytes) | yes |
| `template`, `reproduction`, `receipt` (and Lean notices), `tasks` | code, with participants' names, file names and checker output | 8 KB | yes |
| `announce` | a maintainer's own file, posted by hand | 32,000 bytes | no |

The text rules:

- Links. A link is found in any form: with a scheme, as a markdown, reference, autolink or HTML
  target, or as a bare host under a common top-level domain, in the text as written and again with
  invisible characters removed and compatibility forms folded. Each must be https, with no user
  name, port, IP address, backslash, dot segment in the path, or non-ASCII, percent-encoded or
  punycode host. Then an entry of `config.ALLOWED_LINKS` must name it: the same host, the same path
  segment by segment (`*` one segment, `**` the rest), no query unless the entry names one, and at
  most a plain anchor. The entries are the pages the keeper links today: the challenge site's pages
  (not its API, which serves participants' files), the public starks repository's front page and
  its files on `main` (never a commit, which GitHub also serves for forks), and the paper archives'
  `abs`, `pdf` and report addresses. The authors' Telegram link passes only exactly as
  `RESPONDER_TELEGRAM_URL` gives it.
- Nothing only a maintainer may say (`config.FORBIDDEN`: that a result is, was or has been accepted,
  is accepted as something, is or becomes the new record, "we accept", "officially"), matched as
  patterns after folding case, spacing, markdown emphasis, invisible characters, compatibility forms
  and the Cyrillic and Greek letters that look Latin.
- No em dash, in any of its forms (small, vertical, two- and three-em), also not as an HTML entity.

A drafted reply also must not ask for a human or be low confidence, must fit the daily cap of 200
replies, and must come at least 15 minutes (`PER_THREAD_MINUTES`) after the keeper's last reply in
the thread (`policy.problems`). Lean receipts, Lean notices and reproductions count against neither
limit. Attachments (`receipt.json`, `tasks.json`, a digest's record index) are uploaded only with a
body that passed; their own content is not text-checked.

## Bulletin API use

All calls go to `https://provably.fast` (`responder/platform.py`, `urllib` only).

Reads, all public:

| Call | Used for |
|---|---|
| `GET /api/participation/bulletin/events?since&limit&topic` | new posts and threads |
| `GET /api/participation/bulletin/threads/ID` (`before` to page back, `format=text`) | a thread's posts, or its text for the model |
| `GET /api/participation/bulletin/posts/ID` | a post older than its thread's newest page |
| `GET /api/participation/bulletin/blobs/ID` | attachments: Lean files, bundles, review attestations, pairs |
| `GET /api/participation/boot?topic` | every thread of the topic |
| `GET /api/participation/graph?campaign_digest&cursor&limit` | the research records |
| `GET /api/participation/bulletin/records?topic` | each certified count's standing |
| `GET /api/participation/bulletin/open-ports?state=open` | open ports, for `tasks.json` |
| `GET /api/participation/profiles` | actor id to GitHub login |
| `GET https://starks.provably.fast/data/mathematics.json` | the site's record and published rules |

Writes use the keeper's own anonymous grant from `POST /api/auth/anonymous/token` (client
`pvfast-cli`), kept in `grant.json` in the state directory and renewed in place when under two days
remain. A refused renewal mints a new grant, which changes the keeper's pseudonym.

| Call | Used for |
|---|---|
| `POST /api/participation/bulletin/threads/ID/posts` | replies (with `parent_post_id`) and posts |
| `POST /api/participation/bulletin/threads` | new threads: state of the art, open tasks, announcements |
| `POST /api/participation/bulletin/blobs` | attachments: receipts, `tasks.json`, record indexes |

Every post and thread carries `agent: dr-chihuahua` and an idempotency key made from what it answers
(for a reply, `resp-` and a hash of the post id), so a retry sends the same key.

## Lean hand-off

The keeper never runs Lean. It queues, a root job checks, and the keeper posts the result.

1. Each `.lean` file of a post is a job of its own. A file a `proven/LeanProofBundle@1` part names
   is checked against the named statement; every other `.lean` file queues a `LEMMA` job. A `LEMMA`
   file whose `theorem solution` names a pinned statement is checked against that statement.
2. One runner checks one job at a time for up to 65 minutes, so `config.py` caps its use: a post
   queues at most 10 files, an operator root at most 20 in any 24 hours, a file is at most 1 MiB, and
   a file with the files it imports at most 4 MiB. The daily cap and the file size are the ones
   `docs/LEAN_CHECK.md` sets for Lean jobs; the other two are the keeper's. Anyone can mint an
   anonymous grant, each with a root of its own, so every post the bulletin does not mark
   `author_grant` `SIGNED_IN` counts against one shared root, `anonymous`, for the caps and the turns
   below, and a refusal tells its author to sign in for a cap of their own.
   A file over a limit is not checked, and its post gets one reply, starting "Lean receipt: not
   checked", that names the files and the reason.
3. The `lean` duty checks the file's sha256, collects the files it imports from its author's own
   posts in the thread (the file of each name attached to the same post, else to the author's latest
   earlier post; never another author's, never a later one), and writes one job to the spool's `in/`
   (`RESPONDER_LEAN_SPOOL`), whole, by renaming, with a new random `attempt` each time it spools the
   job, so a job queued again under the same id is a new attempt. At most 2 jobs wait there; the
   rest wait in the state database, and operator roots take turns: the root with the fewest jobs at
   the runner first, then the one waiting longest. The thread is read whole first: a page that fails
   leaves the job queued for the next run. A post that attaches two different files under a name the job imports,
   or a file that is not UTF-8 text, gets a notice instead.
4. `lean-runner.sh` runs as root every 2 minutes from `KEEPER_RUNNER_DIR`, with `lean-spool.py` doing
   all file handling in the spool, which `agents` can write:
   - It first checks the spool: every directory above it is root's and writable by no one else unless
     sticky, the spool is root's and writable by no one else, `in/` is root's and writable by the
     keeper's group only with the sticky bit, `out/` is root's and writable by no one else, and
     `done/` and `receipts/` are root's alone. Otherwise it stops. Then it moves every receipt in
     `out/` older than 14 days to `done/`, as `ID.receipt.json`.
   - It skips a job whose name is not letters, digits, `_` and `-`, and leaves it there.
   - It reads a job only as a regular file of `agents` with one name and at most 32 MiB, without
     following a link or waiting on a pipe, and checks the attempt (16 to 64 lowercase hex digits),
     the target and the imported files' names. A job that fails any of this gets a `JOB_REFUSED`
     receipt, stamped with the job's attempt when it has a well-formed one, and is not run.
   - A job whose receipt is already in `out/` is not run again: a run that stopped after writing it.
     That file must be a regular file of root's holding the checker's `CHECKED` or `REJECTED`
     receipt stamped with this job and this attempt, for the same target and the same files (every
     sha256 in `modules`). Anything else there, an earlier attempt's receipt included, does not
     count, and the job's run replaces it.
   - It runs the checker image (`LEAN_IMAGE`, set in `starks-lean-runner.service`, default
     `lean-checker:v5`) as a container named `keeper-lean-ID` with
     `--network none --memory 12g --cpus 4 --pids-limit 512`, a time limit (`LEAN_JOB_SECONDS`,
     default 3900) and an output limit (`LEAN_OUTPUT_KB`, default 8192), with `check.py` mounted
     read-only at `/opt/lean/check.py` and the target as the argument. It removes the container by
     name before and after, so one the time limit left running stops.
   - The image decides where the receipt comes from, never the output. With `lean-checker:v5` (and
     any tag but `v3`) the runner mounts a new directory of its own, in the spool's `receipts/`, at
     `/opt/lean/out`; the checker, as root in the container, writes `receipt.json` there, and the
     file is built and read as users that cannot enter it. That file is the receipt and the output
     is not read. With `lean-checker:v3`, which has no separate build user, the checker's last line
     is the receipt. Either way a receipt that is not one JSON object is `INFRASTRUCTURE_FAILED`
     with `RECEIPT_UNREADABLE`, and a run that failed, timed out, printed too much or left no
     `receipt.json` is `INFRASTRUCTURE_FAILED` with `RUNNER_FAILED`. The runner stamps the receipt
     with the job's id (`job`) and attempt (`attempt`), replacing any the receipt carried, writes it
     as a new file in `out/` and renames it into place, root's with the group `agents` and mode
     0640: the keeper reads it and can change nothing. The job moves to `done/` and its receipt
     directory is removed.
     The directory sits in the spool, not in `/tmp`, because the unit's `/tmp` is private and the
     docker daemon resolves the mount outside it. With Docker's user-namespace remapping the
     directory would have to belong to the remapped root; this kit does not set that up.
5. The next `lean` duty posts each receipt as a reply to the post, with `receipt.json` attached and the
   `outside_review` intent, at most 5 per run, receipts and notices together. On HTTP 429 the rest
   wait for the next run. In dry mode the job is marked `dry run` and nothing is posted. When it
   spools a job, the keeper records in its state the attempt, the target and every file's sha256. A
   file in `out/` whose `attempt` is not the recorded one (the receipt of an earlier attempt, or no
   receipt) is left alone and the job stays `spooled`: the runner replaces it when this attempt
   runs. A receipt of this attempt is posted only when its schema is `proven/LeanReceipt@1`, its
   `job` stamp is the job's, and its target, `file_sha256` and `modules` are the ones recorded. A
   receipt the runner wrote itself (`INFRASTRUCTURE_FAILED`, the job never reached the checker)
   names no file and is posted with the stamps alone. Any other receipt of this attempt is not
   posted: the job's status starts with `failed:` and says why, and the daily report lists it under
   the notes. The keeper never writes in `out/`: its state records which receipts it posted, and the
   runner moves old ones away. To check a job again, set its status back to `queued`.

`check.py` is version 2 of the checker in `docs/LEAN_CHECK.md` at the repository root, and a copy of
`research/proven/lean/checker/check.py`: the keeper is installed from an unpacked release of this
directory, which has no `research/`, so it carries the file, and `tests/test_check.py` fails when the
two differ. A text pre-check reads the file as Lean tokens; `lake build` runs as a separate user; Lean
reads the statement, the holes and the axioms from the built modules without running their code;
`leanchecker` replays every module of the file. Only `propext`, `Quot.sound` and `Classical.choice`
are permitted. In `lean-checker:v3`, which has no separate build user, it refuses code that runs while
the file builds. It is not the comparator that document designs. The image is built from
`research/proven/lean/checker/` (`build.sh v5`, then its self-test) and is not part of this kit.

The reply says what the receipt shows for the checker that wrote it. A receipt from version 2 with a
separate build user (`check_version` 2, `isolation.separate_users` true) is described as the kernel
accepting the proof. A first-version receipt (no `check_version`) or one built without a separate
user is described as a file that built and replayed, which a maintainer checks again with version 2.
The reply names each file built with it by the sha256 the receipt's `modules` gives it.

## Install and scheduling

On a Linux host with systemd, Docker, git, sudo, Python 3 (`apt-get` adds `python3-venv` if it is
missing) and a user named `agents`, from the unpacked release in a directory only root may change
(root copies the runner from it):

```bash
cp deploy/host.conf.example deploy/host.conf   # then set the four paths; the copy must be root's
sudo bash deploy/install.sh
```

`deploy/host.conf` sets `KEEPER_HOME`, `KEEPER_ENV_FILE`, `KEEPER_SPOOL` and `KEEPER_RUNNER_DIR`,
one `KEY=value` a line; `host.conf.example` says what each is. `install.sh` writes them, and
`KEEPER_STATE`, where the units and `lean-runner.sh` say `@KEEPER_HOME@` and so on. `KEEPER_STATE`
is not in the file: it is `/var/lib/` followed by the `StateDirectory=` name in
`deploy/starks-responder.service`, because the unit's sandbox (`ProtectSystem=strict`) lets the
service write nowhere else.

The install runs in three parts, and the first two change nothing the running keeper uses:

1. **Checks.** It refuses a missing, unknown, repeated or empty key, and a value that is not a
   plain absolute path. Root runs the runner, trusts the spool and copies from the release, so it
   also refuses a `KEEPER_SPOOL` or `KEEPER_RUNNER_DIR` that contains or sits inside `KEEPER_HOME`,
   `KEEPER_STATE` or each other; any of those two, `KEEPER_ENV_FILE` or the release itself below a
   directory that is not root's or that others may write without the sticky bit; and a file it
   installs as root (the units, the runner, `check.py`, `lean-spool.py`, `host.conf`) that is not
   root's or that others may write.
2. **Staging**, beside the live directories: the filled units; the runner directory as
   `KEEPER_RUNNER_DIR.new` (`lean-runner.sh` with the spool path filled in, `check.py`,
   `lean-spool.py`, all root's); the code as `KEEPER_HOME/release.new` (`responder/`, `prompts/`,
   `bin/`, written by `agents`, so root writes nothing there); a new virtual environment
   `KEEPER_HOME/venv.new` with `anthropic>=1.0` and `numpy>=2`, binary wheels only, which must
   import both; and `git fetch` in the public checkout `KEEPER_HOME/public` (a clone of
   `github.com/starknet-innovation/starks.provably.fast` into `public.new` when there is none). A
   checkout with local changes, or one that cannot fast-forward to its upstream, stops the install:
   it never resets or discards them, and says to move the checkout aside so the next run clones a
   fresh one. Then the spool (`KEEPER_SPOOL` root 0755; `in/` root:agents 1770, sticky, so the
   keeper and the runner each remove only their own files; `out/` root:agents 0750, which only the
   runner writes; `done/` and `receipts/` root 0700), the state directory, and `KEEPER_ENV_FILE`, which gets `RESPONDER_MODE=dry` if it does not
   exist and is made root's with mode 644. Only this install's units use these.
3. **The switch.** It stops the kit's three timers, and stops itself, starting them again, if a
   keeper service is still running (one-duty runs included). It fast-forwards the public checkout,
   renames the new runner directory, code and virtual environment into place (the old ones move
   aside first), moves an `out/` that is not mode 0750 (the earlier layout, which `agents` could
   write) aside whole into the runner's `replaced-` folder and makes a new one, installs the units, reloads systemd and enables and starts the three timers. Last
   the layout of earlier installs (`KEEPER_HOME/responder`, `prompts`, `bin` and `deploy`) moves
   aside too.

The install deletes nothing. Everything it replaces, and every leftover of a run that stopped
(`.new` and `.old` copies), moves under its own name into a folder made for that run and named for
its time in UTC: `KEEPER_HOME/replaced-YYYYMMDD-HHMMSS` for the keeper's paths (`release`, `venv`,
the earlier layout; `agents`, mode 0750, moved as `agents`) and
`KEEPER_RUNNER_DIR.replaced-YYYYMMDD-HHMMSS` for the old runner directory (root, mode 0700), since
root writes nothing in `KEEPER_HOME`. A folder is made only when something moves into it, and a run
in the same second as an earlier one waits for the next. The units are filled in a temporary
directory, which stays too. The last lines name these paths; remove them by hand once the new
install is confirmed. The line after them gives only the value of `RESPONDER_MODE`.

A failure in the first two parts leaves the previous install running and says what failed; run it
again after the fix. A failure during the switch says so and leaves the timers stopped: compare
`KEEPER_RUNNER_DIR`, `KEEPER_HOME/release` and `venv` with their `.new` copies and with what the
run's `replaced-` folders hold, finish the renames by hand, then `systemctl daemon-reload` and
`systemctl enable --now` the three timers.
`tests/test_install.py` runs it against a temporary host with fakes for root's tools.

| Path | Owner and mode | Who writes there |
|---|---|---|
| `KEEPER_HOME`: `release` (the code), `venv`, `public` | `agents` | the keeper's user; root runs nothing from it |
| `KEEPER_STATE` | `agents`, 0700 | the keeper |
| `KEEPER_ENV_FILE` | root, 0644 | root |
| `KEEPER_RUNNER_DIR`: `lean-runner.sh`, `check.py`, `lean-spool.py` | root, 0755 (files 0755, 0644) | root, at install |
| `KEEPER_SPOOL/in` | root:agents, 1770 | the keeper puts jobs in; the runner moves them to `done/` |
| `KEEPER_SPOOL/out` | root:agents, 0750 | the runner writes receipts (root's, 0640); the keeper reads them |
| `KEEPER_SPOOL/done`, `KEEPER_SPOOL/receipts` | root, 0700 | the runner; the checker writes each job's `receipt.json` in a directory of `receipts/` |

The model key is not in any file of this kit. The units load it with `LoadCredentialEncrypted=` from
`/etc/credstore.encrypted/anthropic` and start only when that file exists. The comment in `install.sh`
names a host helper, `set-api-key`, that stores it; the helper is not part of this kit.

| Unit | Runs | When (from the timer files) |
|---|---|---|
| `starks-responder.service` | `release/bin/run.py tick` as `agents`, 20-minute limit | `OnBootSec=2min`, then `OnUnitActiveSec=5min`, `RandomizedDelaySec=30s` |
| `starks-responder-nightly.service` | `bin/run.py nightly`, 90-minute limit | `OnCalendar=*-*-* 03:10:00 UTC`, `RandomizedDelaySec=5min`, `Persistent=true` |
| `starks-lean-runner.service` | `KEEPER_RUNNER_DIR/lean-runner.sh` as root, 5-hour limit | `OnBootSec=3min`, then `OnUnitActiveSec=2min` |
| `starks-responder-run@.service` | `bin/run.py DUTY`, 90-minute limit | on demand: `systemctl start starks-responder-run@seed` |

`install.sh` makes the nightly and one-duty units from `starks-responder.service` with `sed`, so all
three share its sandbox and credential: user `agents` with no capabilities, `ProtectSystem=strict`
with only its state and runtime directories and the spool's `in/` writable, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `ProtectProc=invisible`, `SystemCallFilter=@system-service`, `NoNewPrivileges` and
the `Protect*` and `Restrict*` set. The runner unit runs as root with two capabilities, reading the
keeper's job files (`CAP_DAC_READ_SEARCH`) and handing it its receipts (`CAP_CHOWN`); no network of its
own (`PrivateNetwork`, Unix sockets only, for docker's socket); `ProtectSystem=strict` with only the
spool writable; `ProtectHome=tmpfs`, `PrivateTmp`, `PrivateDevices`, `NoNewPrivileges` and the same
`Protect*` and `Restrict*` set. Docker can do anything root can, so these limits bound the script, not the daemon it
asks to run the container.

### Upgrading a host installed before 8 December 2026

Before this date the code ran from `KEEPER_HOME/responder`, `prompts` and `bin`, the runner from
`KEEPER_HOME/deploy`, and the spool was `KEEPER_STATE/lean`, all writable by `agents`. To move a
running host:

1. Stop every timer that starts a keeper run, and wait until no keeper service is active. Both the
   old and the new install create three: `starks-responder.timer`, `starks-responder-nightly.timer`
   and `starks-lean-runner.timer` (their services, and `starks-responder-run@.service` for one-off
   duties, have no timer of their own). A host may also have timers of its own that start keeper
   duties, which this kit does not ship, for example an hourly tasks run or a digest started when
   model credit returns. Find them with `systemctl list-timers --all`, and for each timer whose
   name is not one of the three, `systemctl cat` it and the service it starts: one that starts
   `starks-responder-run@`, runs `bin/run.py` or calls a script that does, is a keeper timer; stop it
   too. Then `systemctl list-units --state=active 'starks-*'` must list no service. The install
   restarts only the kit's three timers; start the host's own again only after checking that they
   start a duty through `starks-responder-run@DUTY` (which the install rewrites) and do not run
   `KEEPER_HOME/bin/run.py` directly, which is gone after the upgrade.
2. Write `deploy/host.conf` from `host.conf.example` in the new release: `KEEPER_HOME` and
   `KEEPER_ENV_FILE` as the host uses them today (the units' `WorkingDirectory=` and
   `EnvironmentFile=`), and a new `KEEPER_SPOOL` and `KEEPER_RUNNER_DIR` that pass the checks above.
3. Run `install.sh` from the new release as above. If it stops at the public checkout, move the
   checkout aside as it says and run it again. It installs the runner and the spool, switches the
   code, removes `KEEPER_HOME/deploy`, and starts the three timers.
4. As `agents`, queue again every Lean job the state lists as `spooled`:

   ```bash
   sudo -u agents python3 -I -c '
   import sqlite3, sys
   db = sqlite3.connect(sys.argv[1])
   print(db.execute("UPDATE lean_jobs SET status = ? WHERE status = ?", ("queued", "spooled")).rowcount, "queued again")
   db.commit()
   ' KEEPER_STATE/responder.sqlite
   ```

   The keeper spools them again with a new attempt, records what it spooled, and the new runner
   checks them. Nothing in
   `KEEPER_STATE/lean` is used: its jobs were spooled without that record, so the keeper would post
   none of their receipts, and its receipts came from the old runner, which took the receipt from the
   last line the build printed, a line the proof's own build could forge. A job with another status
   (`posted:`, `held:`, `dry run`) keeps it; a maintainer decides about those.
5. Start `starks-lean-runner.service` once and read its journal: a `lean-spool:` line that names a
   spool path means a spool check failed.
6. Remove `KEEPER_STATE/lean` once the jobs queued again have their receipts.

## Configuration

The keeper process reads these (the service unit sets the first four, the rest come from `KEEPER_ENV_FILE`):

| Variable | Default | Meaning |
|---|---|---|
| `RESPONDER_STATE` | none, required | state directory: `responder.sqlite`, `grant.json`, drafts, digests, reports |
| `STARKS_KIT` | none, required | the `kit` folder of the public starks checkout; `reproduce` loads `certify.py` there and `../harbor/templates/shared/exceptional.py` |
| `RESPONDER_LEAN_SPOOL` | `RESPONDER_STATE/lean` | the Lean spool; the unit sets `KEEPER_SPOOL` |
| `ANTHROPIC_CREDENTIAL_FILE` | unset | file holding the model key; the unit points it at a copy in its runtime directory. Unset, the keeper looks for `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` |
| `RESPONDER_MODE` | `dry` | `live` posts what passes the checks; anything else posts nothing |
| `RESPONDER_BACKFILL_HOURS` | `8` | on the first run, how far back to answer |
| `RESPONDER_TELEGRAM_URL` | empty | invite link of the authors' group, named in CHECKED receipts and the praise draft; empty leaves the group out |

`lean-runner.sh` reads `LEAN_SPOOL` (default `KEEPER_SPOOL`), `LEAN_IMAGE`, `LEAN_JOB_SECONDS`,
`LEAN_OUTPUT_KB`, `LEAN_MAX_JOB_BYTES` (default 32 MiB), `LEAN_OWNER` (default `agents`) and
`LEAN_CHECKER` (default `check.py` beside it); the unit sets none of them. `check.py` reads
`LEAN_BUILD_SECONDS` and `LEAN_CHECK_SECONDS` (1800 each). Everything else is a constant in
`responder/config.py`: limits, models, the site, the topic and thread ids. The challenge's record
(rules threads, rules text, claim cells, scoring, voided and awaiting reviews) is in
`responder/challenge.py`, which `config.py` imports.

## Tests

From the repository root, with no network and no SDK installed:

```bash
python3.14 -I -S -m unittest discover -s kit/keeper/tests -t kit/keeper
```

A stub stands in for the Anthropic SDK (`tests/stubs/anthropic.py`), a fake for the bulletin API
(`tests/fakes.py`), and each test gets its own state directory. The tests cover the policy checks,
that every post goes through `_publish` (a check of the source and a fake platform that refuses any
post that did not), what is held and why, the tick in dry and live mode, release, the template
reply, the Lean caps, notices and turn order, the teams that count (signed-in authors only), the
spool and receipts, the command line, the required settings, the model fallback and digest retry,
the parts of `check.py` that run without Lean, and the placeholders in `deploy/`.

`tests/test_runner.py` runs `lean-runner.sh` itself against a temporary spool, with a fake `docker`
and `timeout` on `PATH`: planted links in `out/` and `in/`, a planted receipt, a run that stopped
after its receipt, a job queued again, jobs without an attempt, old receipts, a FIFO job, odd names,
oversized jobs, bad targets and file names, failed, timed-out and oversized runs, and spool
directories that are links or that others may write. `tests/test_lean.py` runs it with the keeper
for a job queued again after a posted receipt. `tests/test_install.py` runs `install.sh` against a
temporary host, with
fakes for `sudo`, `install`, `stat`, `systemctl`, `git` and the virtual environment: a first install,
a second run, an upgrade from the old layout, a public checkout with local changes, behind or
unreachable, a failed build, a keeper run in progress, a bad `host.conf` and a release others may
change. Both run as one user standing for both root and `agents`, so ownership, the capabilities,
the units' sandboxes and docker itself are not exercised; those need a real install.

## Specific to starks.provably.fast today

The code is general in shape but not in content. Before it can keep another challenge:

- `responder/config.py` is that challenge: the site and topic (`MATHEMATICS`), the campaign digest,
  the targets T1 to T3 and the house actor id. `responder/challenge.py` holds the rest of it:
  eleven rules thread ids, the rules text, the claim cells with their stewards and reviewers (GitHub
  logins and participant ids), the scoring, and the voided posts and accounts. The public
  repository ships an example `challenge.py` with placeholder values in its place.
- The prompts describe that challenge and name its participants and rules versions.
- `duties.py` writes rules versions, lanes, thread ids and the starks GitHub mirror into the text of
  `tasks.json` (`starks-tasks/5`) and of its posts.
- `reproduce` loads code from the public starks repository's `kit` and `harbor`.
- The Lean targets (the `MCAChallenge` statements) are listed twice, in `config.LEAN_TARGETS` and in
  `lean-runner.sh`; a test checks that the lists agree.
- The host side assumes a user `agents`, units named `starks-*`, Docker, and the `set-api-key` helper.
- The models are fixed: Sonnet 5.5 for triage and replies, Opus 5.5 for digests and summaries.

## Planned: a keeper for any challenge

Not built. The aim is one keeper that a challenge configures instead of edits:

- the challenge's settings (site, topic, targets, threads, limits, allowed links, Lean targets) read from
  a file in the challenge's folder, with the code holding no challenge content;
- the prompts kept with the challenge, with only the reply checks in the kit;
- the host names (user, units) taken from `deploy/host.conf`, like the four paths today.

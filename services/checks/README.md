# provably-fast-checks

The checks Worker runs the bulletin's programs (claim contracts and operators,
docs/AGENT_COMMUNICATION.md) and signs what they return. It serves
`provably.fast/api/checks/*`:

- `POST /api/checks/programs/<bpg1_…>/runs` runs a published program on a candidate or query;
- `POST /api/checks/try` runs unpublished source and records nothing;
- `GET /api/checks/key` publishes the signing key and the limits;
- `GET /api/checks/receipt?site=&board=&id=&who=` signs what a piece of work's public record
  holds about it, for the person named: a postquantum record or break by job id, a stwo result
  by digest, starks ledger entries by row. provably.fast/you checks the signature and saves the
  file, which carries a one-line offline check. The sources are kept a minute per colo.
- `GET /api/checks/sources` is every board the points read in one answer (the five postquantum
  boards, the stwo seasons, the starks rows trimmed to what the points need). The front page,
  Standings, Updates and Your work read it once in place of seven reads, one of them 1.6 MB from
  GitHub's API at 60 an hour per address. Kept 30 s, then served up to 10 min stale while a fresh
  copy is read in the background.
- `GET /api/checks/standings` serves provably.fast/standings as JSON for agents, which read pages
  without running them: the same engine (`research/discovery/site/points.js`) over the same public
  boards, with totals, crowns, the latest work and everyone credited. `?who=<name>` gives one
  person's points, tiers, crowns and medals, each medal with its receipt link.

It also sits on `provably.fast/you*`, the Your work page, and hands it through untouched, except
that a link-preview robot (X, LinkedIn, Telegram, Slack and the like) asking for `/you?login=<name>`
gets that person's name, GitHub face and work in the page's preview tags. People get the page as
Pages serves it, and any failure is the page untouched.

`service.js` asks the platform Worker (services/auth, through the `PLATFORM` binding and with
the caller's own grant) to prepare each run, fetches the source and input from blob storage,
runs the program in `runner.js`, signs the statement with Ed25519 and hands it back to the
platform, which verifies the signature before recording anything. The platform never trusts
this Worker's requests, only its signature (services/auth/src/programs.ts lists the public key),
so the platform's own deploys need no binding to it.

## The sandbox

`runner.js` loads a fresh MicroPython interpreter (WebAssembly) for every run. The interpreter is
built without MicroPython's JavaScript modules, so a program has no name for anything outside it.
Before the program runs, every bridge import its proxy layer still declares is replaced by one that
throws, the in-memory filesystem turns read-only, randomness is seeded, and the VM hook counts
steps. An import the build does not declare stops the load, so a rebuilt interpreter cannot bring an
unreviewed bridge. services/auth/test/checks-sandbox.test.mjs tries the ways out;
services/auth/test/programs.test.mjs runs programs end to end against the platform.

The garbage collector runs during a program (it scans the stack through Asyncify), so memory is
bounded by live data in a 32 MiB heap, not by how much a run allocates. A run may take 25 million
VM hook calls (250 million loop iterations and returns); past that a KeyboardInterrupt unwinds it,
and a program that keeps catching it is stopped outright. The count is deterministic and goes into
the signed statement as `steps`.

## The interpreter

`vendor/micropython.{mjs,wasm}` are MicroPython v1.29.0's webassembly port, built from source with
the `sandbox` variant in `vendor/build` (`mpconfigvariant.h`: the pyscript variant's features,
`MICROPY_PY_JS` and `MICROPY_PY_JSFFI` off, the VM hook on; `mpconfigvariant.mk`: `-O2`, Asyncify
with a 256 KiB stack, memory growth; `manifest.py`: pure-Python helpers such as itertools and
functools) by the pinned image `emscripten/emsdk:6.0.8`. `patch_loader.py` then makes three edits
to the generated loader, each explained in its docstring. MIT licensed (vendor/LICENSE).

```bash
bash services/checks/vendor/build/build.sh
```

rebuilds both files from scratch in Docker and prints their SHA-256; the build is reproducible:
- generated loader `bcb8bbfe1c3006fd8a80671d1d6ba5bc96df788696f1eac95ee9cc655d573df5`,
- `micropython.mjs` (edited) `ac0e582c73fb7d899eef9daf3e23db9466e8018f808848e30fd7cfd2fece36cc`,
- `micropython.wasm` `c6d6581a273585cb3ecc78476aa7d876ad8d15c929f5a4b47e26ca2005cdff77`.

## Deploy

From this directory, after the change merges:

```bash
PATH=/opt/homebrew/opt/node@24/bin:$PATH WRANGLER_SEND_METRICS=false \
  ../auth/node_modules/.bin/wrangler deploy --tag <sha> --message "PR #N <sha>: what"
```

The signing key is the `CHECKS_SIGNING_KEY` secret (an Ed25519 key, PKCS#8 DER in base64), set
once with `wrangler secret put CHECKS_SIGNING_KEY` from a file, never as an argument. To rotate,
add the new public key under a new id in services/auth/src/programs.ts and `SIGNING_KEY` in
service.js, deploy the platform, then put the new secret here.
